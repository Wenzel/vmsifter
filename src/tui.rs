// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

//! Live view of a run: where each worker is, and the statistics of all of them.
//! A view only: the logs and the results are written as without it.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{self, Event, KeyCode, KeyModifiers};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::Stylize;
use ratatui::widgets::{Block, Row, Table};
use ratatui::Frame;
use vmsifter::worker::{Snapshot, Status};

/// 10 frames per second.
const FRAME: Duration = Duration::from_millis(100);
/// A worker silent for that long is waiting on its injector, or gone.
const STALE: Duration = Duration::from_secs(1);

/// Draw until `finished` says the workers are. `q` and CTRL-C set `stop`.
pub fn run(
    slots: &[u32],
    statuses: &[Status],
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
    let begin = Instant::now();
    let mut frames = || -> io::Result<()> {
        loop {
            let over = finished();
            // a copy of each worker's state: no lock is held while drawing
            let workers: Vec<Snapshot> = statuses.iter().map(|s| s.lock().unwrap().clone()).collect();
            terminal.draw(|frame| draw(frame, slots, &workers, begin.elapsed(), stop.load(Ordering::Relaxed)))?;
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

fn draw(frame: &mut Frame, slots: &[u32], workers: &[Snapshot], elapsed: Duration, stopping: bool) {
    // header and borders around one line per worker; the statistics take what is left
    let [top, bottom] =
        Layout::vertical([Constraint::Length(workers.len() as u16 + 3), Constraint::Fill(1)]).areas(frame.area());

    let now = Instant::now();
    let rows = workers.iter().zip(slots).enumerate().map(|(id, (worker, slot))| {
        let speed = if worker.done {
            "done".to_string()
        } else {
            thousands(worker.speed)
        };
        let row = Row::new([
            id.to_string(),
            slot.to_string(),
            speed,
            worker.progress.clone(),
            worker.range.clone(),
        ]);
        if worker.done || worker.updated.is_none_or(|updated| now - updated > STALE) {
            row.dim()
        } else {
            row
        }
    });
    let title = if stopping {
        " Workers: stopping "
    } else {
        " Workers: q to stop "
    };
    let widths = [
        Constraint::Length(2),
        Constraint::Length(4),
        Constraint::Length(10),
        Constraint::Min(62),
        Constraint::Fill(1),
    ];
    let table = Table::new(rows, widths)
        .header(Row::new(["id", "slot", "exec/s", "current insn | done", "range"]).bold())
        .block(Block::bordered().title(title));
    frame.render_widget(table, top);

    let total: u64 = workers.iter().map(|worker| worker.nb_insn).sum();
    let speed: u64 = workers
        .iter()
        .filter(|worker| !worker.done)
        .map(|worker| worker.speed)
        .sum();
    let mut general: BTreeMap<&str, u64> = BTreeMap::new();
    for (exit_type, count) in workers.iter().flat_map(|worker| &worker.general) {
        *general.entry(exit_type).or_default() += count;
    }
    let mut exits: Vec<(&str, u64)> = general.into_iter().collect();
    exits.sort_by_key(|&(_, count)| std::cmp::Reverse(count));
    let executed: u64 = exits.iter().map(|&(_, count)| count).sum();

    let secs = elapsed.as_secs();
    let running = workers.iter().filter(|worker| !worker.done).count();
    let mut rows = vec![
        Row::new([
            "elapsed".to_string(),
            format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60),
            String::new(),
        ]),
        Row::new([
            "workers".to_string(),
            format!("{running} / {}", workers.len()),
            String::new(),
        ]),
        Row::new(["insn".to_string(), thousands(total), String::new()]),
        Row::new(["exec/s".to_string(), thousands(speed), String::new()]),
    ];
    rows.extend(exits.into_iter().map(|(exit_type, count)| {
        Row::new([
            exit_type.to_string(),
            thousands(count),
            format!("{:.1}%", count as f64 * 100.0 / executed.max(1) as f64),
        ])
    }));
    let widths = [Constraint::Length(64), Constraint::Length(15), Constraint::Length(6)];
    frame.render_widget(
        Table::new(rows, widths).block(Block::bordered().title(" Stats ")),
        bottom,
    );
}
