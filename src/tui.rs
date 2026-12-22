// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

//! Live view of a run: where each worker is, the statistics of all of them, what the
//! run writes. A view only: the logs and the results are written as without it.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use std::{fs, io, thread};

use clap::ValueEnum;
use iced_x86::{Decoder, DecoderError, DecoderOptions, Formatter, IntelFormatter};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyModifiers};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Paragraph, Row, Table};
use ratatui::Frame;
use vmsifter::config::{Config, FuzzerMode};
use vmsifter::fuzzer::tunnel::Entries;
use vmsifter::worker::{End, Snapshot, Status};

/// 10 frames per second.
const FRAME: Duration = Duration::from_millis(100);
/// A worker silent for that long is waiting on its injector.
const STALE: Duration = Duration::from_secs(1);
/// A worker under that share of the median speed stands out.
const SLOW: f64 = 0.7;

/// What does not change at every frame: sampled once per second.
#[derive(Default)]
struct Slow {
    /// Size of the CSV files of the workdir, and how fast it grows, in bytes per second.
    results: u64,
    growth: f64,
    disk_free: Option<u64>,
}

/// Draw until `finished` says the workers are. `q` and CTRL-C set `stop`.
/// `entries`: the list the workers share, when they do.
pub fn run(
    cfg: &Config,
    seed: u64,
    slots: &[u32],
    statuses: &[Status],
    entries: Option<&Entries>,
    stop: &'static AtomicBool,
    finished: impl Fn() -> bool,
) -> io::Result<()> {
    let mut terminal = ratatui::try_init()?;
    // Keys are read by a thread nobody waits for: once the terminal is gone, crossterm
    // spins in its reader instead of returning, and the run still has to be torn down.
    thread::spawn(move || {
        while let Ok(event) = event::read() {
            if let Event::Key(key) = event {
                // the terminal is in raw mode: CTRL-C is a key, not a signal
                let ctrl_c = key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
                if ctrl_c || key.code == KeyCode::Char('q') {
                    stop.store(true, Ordering::Relaxed);
                }
            }
        }
    });
    // the seed only for the fuzzers that draw from it
    let seed = match cfg.fuzzer_mode {
        FuzzerMode::Random | FuzzerMode::Drizzler => format!(" · seed {seed}"),
        FuzzerMode::Tunnel | FuzzerMode::Csv => String::new(),
    };
    let header = format!(
        " {} · {}-bit · {} · {}{seed} · {}",
        name(cfg.fuzzer_mode).to_uppercase(),
        name(cfg.exec_mode),
        name(cfg.injector_mode).to_uppercase(),
        name(cfg.core_type),
        cfg.workdir.display()
    );

    let begin = Instant::now();
    let mut slow = Slow::default();
    let mut sampled = None;
    let first_results = csv_size(&cfg.workdir);
    let mut frames = || -> io::Result<()> {
        loop {
            let over = finished();
            // a copy of each worker's state: no lock is held while drawing
            let workers: Vec<Snapshot> = statuses.iter().map(|s| s.lock().unwrap().clone()).collect();
            if sampled.is_none_or(|at: Instant| at.elapsed() >= Duration::from_secs(1)) {
                sampled = Some(Instant::now());
                slow.results = csv_size(&cfg.workdir);
                slow.growth = slow.results.saturating_sub(first_results) as f64 / begin.elapsed().as_secs_f64();
                slow.disk_free = disk_free(&cfg.workdir);
            }
            let stopping = stop.load(Ordering::Relaxed);
            terminal.draw(|frame| {
                let bitness = cfg.exec_mode.bitness();
                draw(
                    frame,
                    &header,
                    bitness,
                    slots,
                    &workers,
                    entries,
                    &slow,
                    begin.elapsed(),
                    stopping,
                )
            })?;
            if over {
                return Ok(());
            }
            thread::sleep(FRAME);
        }
    };
    let outcome = frames();
    // nothing to restore, and nowhere to say so, when the terminal is gone
    let _ = ratatui::try_restore();
    outcome
}

/// A setting as it is written on the command line.
fn name(value: impl ValueEnum) -> String {
    value
        .to_possible_value()
        .map(|value| value.get_name().to_string())
        .unwrap_or_default()
}

fn running(workers: &[Snapshot]) -> impl Iterator<Item = &Snapshot> {
    workers.iter().filter(|worker| worker.end.is_none())
}

/// Bytes of the results written so far.
fn csv_size(workdir: &Path) -> u64 {
    fs::read_dir(workdir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "csv"))
        .filter_map(|entry| Some(entry.metadata().ok()?.len()))
        .sum()
}

/// Bytes an unprivileged process can still write where `path` is.
fn disk_free(path: &Path) -> Option<u64> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` is NUL-terminated, and `stat` is only read once statvfs has filled it
    unsafe {
        (libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) == 0).then(|| {
            let stat = stat.assume_init();
            stat.f_bavail * stat.f_frsize
        })
    }
}

/// 1234567 as 1,234,567
fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// 1536 as 1.5 KB
fn bytes(n: f64) -> String {
    let mut n = n;
    let mut unit = "B";
    for next in ["KB", "MB", "GB", "TB"] {
        if n < 1024.0 {
            break;
        }
        n /= 1024.0;
        unit = next;
    }
    format!("{n:.1} {unit}")
}

/// 93784 s as 1d 2h
fn duration(secs: f64) -> String {
    let secs = secs as u64;
    match secs {
        86400.. => format!("{}d {}h", secs / 86400, secs % 86400 / 3600),
        3600.. => format!("{}h {}m", secs / 3600, secs % 3600 / 60),
        _ => format!("{}m {}s", secs / 60, secs % 60),
    }
}

/// `[0x000000000000000000000000000000-0x3f]` as `[0x0000…-0x3f]`
fn shorten(range: &str) -> String {
    let chars: Vec<char> = range.chars().collect();
    if chars.len() <= 20 {
        return range.to_string();
    }
    let head: String = chars[..7].iter().collect();
    let tail: String = chars[chars.len() - 6..].iter().collect();
    format!("{head}…{tail}")
}

/// What a CPU would read in these bytes: a clue of where the worker is in the instruction
/// set, not a result. Decoded here, for the few workers on screen, never in a worker.
fn disasm(insn: &[u8], bitness: u32) -> String {
    let mut decoder = Decoder::new(bitness, insn, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return String::new();
    }
    let decoded = decoder.decode();
    if decoded.is_invalid() {
        // the search also runs the first bytes of longer instructions
        return match decoder.last_error() {
            DecoderError::NoMoreBytes => "(incomplete)",
            _ => "(invalid)",
        }
        .to_string();
    }
    let mut text = String::new();
    IntelFormatter::new().format(&decoded, &mut text);
    text
}

/// The bytes of an instruction, the one the search is moving standing out.
fn insn_line(worker: &Snapshot) -> Line<'static> {
    const SHOWN: usize = 15;
    let mut spans: Vec<Span> = Vec::new();
    for (i, byte) in worker.insn.iter().take(SHOWN).enumerate() {
        let text = format!("{byte:02x} ");
        spans.push(if worker.marker == Some(i) {
            text.yellow().bold()
        } else {
            text.into()
        });
    }
    if worker.insn.len() > SHOWN {
        spans.push(format!("… {} bytes", worker.insn.len()).dim());
    }
    Line::from(spans)
}

#[allow(clippy::too_many_arguments)]
fn draw(
    frame: &mut Frame,
    header: &str,
    bitness: u32,
    slots: &[u32],
    workers: &[Snapshot],
    entries: Option<&Entries>,
    slow: &Slow,
    elapsed: Duration,
    stopping: bool,
) {
    let mut general: BTreeMap<&str, u64> = BTreeMap::new();
    for (exit_type, count) in workers.iter().flat_map(|worker| &worker.general) {
        *general.entry(exit_type).or_default() += count;
    }
    let mut exits: Vec<(&str, u64)> = general.into_iter().collect();
    exits.sort_by_key(|&(_, count)| std::cmp::Reverse(count));

    // one line per worker or exit type, in their borders; the entries at the bottom
    let [top, table, middle, _, space] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(workers.len() as u16 + 3),
        Constraint::Length(exits.len().max(6) as u16 + 2),
        Constraint::Fill(1),
        Constraint::Length(if entries.is_some() { 3 } else { 0 }),
    ])
    .areas(frame.area());
    let [run, exit_types] = Layout::horizontal([Constraint::Length(46), Constraint::Fill(1)]).areas(middle);

    if let Some(entries) = entries {
        let done = entries.done();
        let width = space.width.saturating_sub(2) as usize;
        // how many entries, and what share of them is done, depends on the prefixes worker 0 is finding
        let (total, filled) = match entries.count() {
            Some(total) => (thousands(total), (done as f64 / total as f64 * width as f64) as usize),
            None => ("? (prefix discovery)".to_string(), 0),
        };
        let title = format!(" Entries · {} / {total} ", thousands(done));
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                "█".repeat(filled).cyan(),
                "░".repeat(width - filled).dim(),
            ]))
            .block(Block::bordered().title(title)),
            space,
        );
    }

    let state = if stopping {
        " stopping ".black().on_yellow()
    } else {
        " q: stop ".dim()
    };
    frame.render_widget(
        Line::from(vec![
            " VMSifter ".bold().reversed(),
            header.to_string().into(),
            "  ".into(),
            state,
        ]),
        top,
    );

    // Workers
    let mut speeds: Vec<u64> = running(workers).map(|worker| worker.speed).collect();
    speeds.sort_unstable();
    let median = speeds.get(speeds.len() / 2).copied().unwrap_or(0);
    let now = Instant::now();
    let rows = workers.iter().zip(slots).enumerate().map(|(id, (worker, slot))| {
        let stale = worker.updated.is_none_or(|updated| now - updated > STALE);
        let (state, color) = match &worker.end {
            None if worker.waiting => ("waiting", Color::Reset),
            None if stale => ("stalled", Color::Red),
            None => ("running", Color::Reset),
            Some(End::Complete) => ("complete", Color::Green),
            Some(End::MaxInsn) => ("max-insn", Color::Green),
            Some(End::Stopped) => ("stopped", Color::Yellow),
            Some(End::InjectorGone) => ("injector gone", Color::Red),
            Some(End::Failed(_)) => ("failed", Color::Red),
        };
        let speed = match &worker.end {
            Some(_) => "".into(),
            // three workers at least: a median of two says nothing
            None if speeds.len() > 2 && (worker.speed as f64) < median as f64 * SLOW => {
                thousands(worker.speed).yellow()
            }
            None => thousands(worker.speed).into(),
        };
        let insn = match &worker.end {
            Some(End::Failed(error)) => Line::from(error.clone().red()),
            _ => insn_line(worker),
        };
        let row = Row::new(vec![
            Cell::from(id.to_string()),
            Cell::from(slot.to_string()),
            Cell::from(state.fg(color)),
            Cell::from(Line::from(speed).right_aligned()),
            Cell::from(Line::from(thousands(worker.nb_insn)).right_aligned()),
            Cell::from(insn),
            Cell::from(disasm(&worker.insn, bitness).cyan()),
            Cell::from(match entries {
                Some(_) => vmsifter::hex_spaced(worker.entry.as_deref().unwrap_or_default()).into(),
                None => shorten(&worker.range).dim(),
            }),
        ]);
        if worker.end.is_some() {
            row.dim()
        } else {
            row
        }
    });
    let widths = [
        Constraint::Length(2),
        Constraint::Length(4),
        Constraint::Length(13),
        Constraint::Length(10),
        Constraint::Length(15),
        Constraint::Length(46),
        Constraint::Fill(1),
        Constraint::Length(15),
    ];
    let header_row = Row::new(vec![
        Cell::from("id"),
        Cell::from("slot"),
        Cell::from("state"),
        Cell::from(Line::from("exec/s").right_aligned()),
        Cell::from(Line::from("insn").right_aligned()),
        Cell::from("current insn"),
        Cell::from("disassembly"),
        Cell::from(if entries.is_some() { "entry" } else { "range" }),
    ])
    .bold();
    frame.render_widget(
        Table::new(rows, widths)
            .column_spacing(2)
            .header(header_row)
            .block(Block::bordered().title(" Workers ")),
        table,
    );

    // Run
    let total: u64 = workers.iter().map(|worker| worker.nb_insn).sum();
    let speed: u64 = running(workers).map(|worker| worker.speed).sum();
    let average = (total as f64 / elapsed.as_secs_f64().max(0.001)) as u64;
    let secs = elapsed.as_secs();
    let full = match slow.disk_free {
        Some(free) if slow.growth > 0.0 => format!(" · full in {}", duration(free as f64 / slow.growth)),
        _ => String::new(),
    };
    let rows = [
        (
            "elapsed",
            format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60),
        ),
        (
            "workers",
            format!("{} / {} running", running(workers).count(), workers.len()),
        ),
        ("insn", thousands(total)),
        ("exec/s", format!("{} · avg {}", thousands(speed), thousands(average))),
        (
            "results",
            format!("{} · {}/h", bytes(slow.results as f64), bytes(slow.growth * 3600.0)),
        ),
        (
            "disk free",
            format!(
                "{}{full}",
                slow.disk_free.map(|free| bytes(free as f64)).unwrap_or_default()
            ),
        ),
    ]
    .map(|(label, value)| Row::new([Cell::from(label.dim()), Cell::from(value)]));
    frame.render_widget(
        Table::new(rows, [Constraint::Length(10), Constraint::Fill(1)]).block(Block::bordered().title(" Run ")),
        run,
    );

    // Exit types
    const BAR: usize = 30;
    let executed: u64 = exits.iter().map(|&(_, count)| count).sum();
    let rows = exits.iter().map(|&(exit_type, count)| {
        let share = count as f64 / executed.max(1) as f64;
        // retries: not a result, and a sign that something disturbs the cores when it grows
        let color = if exit_type == "interrupted" {
            Color::Yellow
        } else {
            Color::Cyan
        };
        Row::new(vec![
            Cell::from(exit_type.to_string()),
            Cell::from(Line::from(thousands(count)).right_aligned()),
            Cell::from(Line::from(format!("{:.1}%", share * 100.0)).right_aligned()),
            Cell::from("█".repeat((share * BAR as f64).round() as usize).fg(color)),
        ])
    });
    let widths = [
        Constraint::Length(62),
        Constraint::Length(15),
        Constraint::Length(6),
        // what is cut on a narrow terminal is the bar, not the name
        Constraint::Fill(1),
    ];
    frame.render_widget(
        Table::new(rows, widths)
            .column_spacing(2)
            .block(Block::bordered().title(" Exit types ")),
        exit_types,
    );
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    use super::*;

    /// A worker running `insn` in the search of `entry`.
    fn searching(entry: &[u8], insn: &[u8]) -> Snapshot {
        Snapshot {
            range: "2940 entries".to_string(),
            nb_insn: 1_000,
            insn: insn.to_vec(),
            entry: Some(entry.to_vec()),
            updated: Some(Instant::now()),
            ..Default::default()
        }
    }

    /// The list of 48,840 entries, `done` of them searched to their end.
    fn entries(done: u64) -> Entries {
        let entries = Entries::new(&Config::parse_from(["vmsifter", "--max-prefix-count", "1"])).unwrap();
        (0..done).for_each(|_| entries.finish());
        entries
    }

    /// The lines of a screen of 160 columns.
    fn screen(workers: &[Snapshot], entries: Option<&Entries>) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(160, 30)).unwrap();
        let slots: Vec<u32> = (0..workers.len() as u32).collect();
        let elapsed = Duration::from_secs(60);
        terminal
            .draw(|frame| {
                draw(
                    frame,
                    "",
                    32,
                    &slots,
                    workers,
                    entries,
                    &Slow::default(),
                    elapsed,
                    false,
                )
            })
            .unwrap();
        let buffer = terminal.backend().buffer();
        buffer
            .content
            .chunks(buffer.area.width as usize)
            .map(|line| line.iter().map(|cell| cell.symbol()).collect())
            .collect()
    }

    /// The line under the one holding `title`.
    fn under<'a>(lines: &'a [String], title: &str) -> &'a str {
        let at = lines.iter().position(|line| line.contains(title)).unwrap();
        &lines[at + 1]
    }

    /// What is in the column `title` of the table of the workers, for the first of them.
    fn first_worker<'a>(lines: &'a [String], title: &str) -> &'a str {
        let header = lines.iter().find(|line| line.contains("current insn")).unwrap();
        under(lines, "current insn")[header.find(title).unwrap()..].trim_end_matches(['│', ' '])
    }

    #[test]
    fn one_bar_for_the_run_entries_done_out_of_the_total() {
        let workers: Vec<Snapshot> = [[0x26, 0x0F], [0x2E, 0x0F], [0x36, 0x0F], [0x3E, 0x0F]]
            .iter()
            .map(|entry| searching(entry, entry))
            .collect();
        let lines = screen(&workers, Some(&entries(24_420)));
        assert!(
            lines.iter().any(|line| line.contains(" Entries · 24,420 / 48,840 ")),
            "{lines:#?}"
        );
        // half of the 158 columns between the borders
        let bar = under(&lines, " Entries ");
        assert_eq!((bar.matches('█').count(), bar.matches('░').count()), (79, 79), "{bar}");

        let workers = vec![
            Snapshot {
                end: Some(End::Complete),
                ..Default::default()
            };
            4
        ];
        let lines = screen(&workers, Some(&entries(48_840)));
        assert!(
            lines.iter().any(|line| line.contains(" Entries · 48,840 / 48,840 ")),
            "{lines:#?}"
        );
        let bar = under(&lines, " Entries ");
        assert_eq!((bar.matches('█').count(), bar.matches('░').count()), (158, 0), "{bar}");
    }

    #[test]
    fn each_worker_line_shows_its_entry() {
        let lines = screen(&[searching(&[0x26, 0x01], &[0x26, 0x01, 0xC0])], Some(&entries(246)));
        assert_eq!(first_worker(&lines, "entry"), "26 01");
    }

    #[test]
    fn no_time_left_and_no_completion_of_a_worker() {
        let lines = screen(&[searching(&[0x80], &[0x80, 0x00])], Some(&entries(128)));
        let text = lines.join("\n");
        assert!(!text.contains("left"), "{text}");
        // the only percentages are the shares of the exit types
        assert!(!text.split("Exit types").next().unwrap().contains('%'), "{text}");
        assert!(!under(&lines, " Entries ").contains('%'), "{text}");
    }

    /// While worker 0 finds the prefixes, a worker with no entry to take yet waits for it, and
    /// nobody knows how many entries the list has.
    #[test]
    fn a_worker_that_waits_for_worker_0_is_not_stalled() {
        let entries = Entries::shared(&Config::parse_from(["vmsifter"])).unwrap().unwrap();
        (0..3).for_each(|_| entries.finish());
        // nothing published for more than a second
        let waiting = Snapshot {
            waiting: true,
            ..Default::default()
        };
        let lines = screen(&[waiting], Some(&entries));
        assert!(first_worker(&lines, "state").starts_with("waiting "), "{lines:#?}");
        assert!(
            lines
                .iter()
                .any(|line| line.contains(" Entries · 3 / ? (prefix discovery) ")),
            "{lines:#?}"
        );
        let bar = under(&lines, " Entries ");
        assert_eq!((bar.matches('█').count(), bar.matches('░').count()), (0, 158), "{bar}");
    }

    /// A fixed split, RANDOM, CSV, DRIZZLER: the range of each worker, and no bar.
    #[test]
    fn search_without_entries() {
        let worker = Snapshot {
            range: "[0x00-0x3f]".to_string(),
            entry: None,
            ..searching(&[], &[0x0F, 0x0B])
        };
        let lines = screen(&[worker], None);
        assert_eq!(first_worker(&lines, "range"), "[0x00-0x3f]");
        let text = lines.join("\n");
        assert!(!text.contains("Entries") && !text.contains('░'), "{text}");
        assert!(!text.split("Exit types").next().unwrap().contains('%'), "{text}");
    }
}
