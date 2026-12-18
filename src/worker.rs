// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufWriter, ErrorKind, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::fuzzer::Fuzzer;
use crate::hex;
use crate::injector::Injector;
use crate::output::CsvOutput;

/// What a worker last said of itself, for the display. Overwritten in place: a reader
/// gets the latest state, and neither side waits for the other longer than a copy takes.
#[derive(Clone, Default)]
pub struct Snapshot {
    pub range: String,
    pub nb_insn: u64,
    /// The instruction being run, and the byte of it the search is moving.
    pub insn: Vec<u8>,
    pub marker: Option<usize>,
    /// The entry being searched, `None` when the worker has none: another search space, or the list is over.
    pub entry: Option<Vec<u8>>,
    /// Nothing to run before worker 0 has found what the next entry is made of.
    pub waiting: bool,
    /// Executions per second since the previous snapshot.
    pub speed: u64,
    pub general: BTreeMap<String, u64>,
    pub updated: Option<Instant>,
    /// Why the worker is over, `None` while it runs.
    pub end: Option<End>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum End {
    /// The fuzzer has nothing left to run.
    Complete,
    MaxInsn,
    /// CTRL-C, SIGTERM.
    Stopped,
    InjectorGone,
    Failed(String),
}

pub type Status = Mutex<Snapshot>;

/// Twice the rate of the display.
const PUBLISH_EVERY: Duration = Duration::from_millis(50);

#[derive(Debug)]
pub struct Stats {
    pub nb_insn: u64,
    pub total_seconds: f64,
    /// Executions per `exit-type`.
    pub general: BTreeMap<String, u64>,
}

impl Stats {
    pub fn exec_speed(&self) -> u64 {
        (self.nb_insn as f64 / self.total_seconds) as u64
    }
}

/// A line of the log for an entry: `Entry 660f: 1179524 executions, 0.707 s`
fn entry_line(what: &str, entry: &[u8], executions: u64, since: Instant) -> String {
    format!(
        "{what} {}: {executions} executions, {:.3} s",
        hex(entry),
        since.elapsed().as_secs_f64()
    )
}

/// Feed the injector with the fuzzer's instructions until the fuzzer is done, the
/// injector is gone, `cfg.max_insn` is reached or `stop` is set.
/// Logs to `worker_{id}.log`, results go to the CSV files of the worker.
pub fn run(
    id: usize,
    cfg: &Config,
    fuzzer: &mut dyn Fuzzer,
    injector: &mut dyn Injector,
    stop: &AtomicBool,
    status: &Status,
) -> io::Result<Stats> {
    let mut log = BufWriter::new(File::create(cfg.workdir.join(format!("worker_{id}.log")))?);
    let mut csv = CsvOutput::create(&cfg.workdir, id)?;
    let mut stats = Stats {
        nb_insn: 0,
        total_seconds: 0.0,
        general: BTreeMap::new(),
    };

    writeln!(log, "Fuzzing range: {}", fuzzer.range_str())?;
    // the entry being searched, the executions of the worker before it and when it was taken
    let mut entry = fuzzer.entry().map(<[u8]>::to_vec);
    let mut before_entry = 0;
    {
        let mut snapshot = status.lock().unwrap();
        snapshot.range = fuzzer.range_str();
        snapshot.entry.clone_from(&entry);
    }
    let begin = Instant::now();
    let mut entry_begin = begin;
    let mut refresh_begin = begin;
    let mut published = begin;
    // not time spent running instructions: left out of the speed of the worker
    let mut waited = Duration::ZERO;
    let mut injector_gone = false;
    let mut fuzz = || -> io::Result<()> {
        while !stop.load(Ordering::Relaxed) && cfg.max_insn.is_none_or(|max| stats.nb_insn < max) {
            if fuzzer.waiting() {
                writeln!(log, "Waiting for the prefix discovery of worker 0")?;
                log.flush()?;
                {
                    let mut snapshot = status.lock().unwrap();
                    snapshot.waiting = true;
                    snapshot.nb_insn = stats.nb_insn;
                    snapshot.speed = 0;
                    snapshot.insn.clear();
                    snapshot.entry = None;
                    snapshot.general.clone_from(&stats.general);
                }
                let waiting = Instant::now();
                let ended = fuzzer.wait();
                waited += waiting.elapsed();
                if let Err(e) = ended {
                    // worker 0 ends when the run is stopped, and so does who waits for it: not a failure
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    return Err(e);
                }
                entry = fuzzer.entry().map(<[u8]>::to_vec);
                entry_begin = Instant::now();
            }
            let Some(insn) = fuzzer.current() else { break };
            stats.nb_insn += 1;
            let index = stats.nb_insn;
            if index.is_multiple_of(cfg.refresh_frequency) {
                let speed = (cfg.refresh_frequency as f64 / refresh_begin.elapsed().as_secs_f64()) as u64;
                writeln!(log, "[{index}]insn: {} | {speed} exec/sec", fuzzer.progress())?;
                log.flush()?;
                refresh_begin = Instant::now();
            }
            // on a timer, not every so many instructions: the display is as fresh at any speed
            let since = published.elapsed();
            if since >= PUBLISH_EVERY {
                let mut snapshot = status.lock().unwrap();
                snapshot.speed = ((index - snapshot.nb_insn) as f64 / since.as_secs_f64()) as u64;
                snapshot.nb_insn = index;
                snapshot.insn.clear();
                snapshot.insn.extend_from_slice(insn);
                snapshot.marker = fuzzer.marker();
                snapshot.entry.clone_from(&entry);
                snapshot.waiting = false;
                snapshot.general.clone_from(&stats.general);
                published = Instant::now();
                snapshot.updated = Some(published);
            }
            if cfg.debug {
                writeln!(log, "[{index}]Sending buffer {}", hex(insn))?;
            }
            let res = match injector.exec(insn) {
                Ok(res) => res,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                    ) =>
                {
                    writeln!(log, "[{index}]Injector has closed the communication")?;
                    injector_gone = true;
                    break;
                }
                // the run is being stopped, and the injector was not answering
                Err(e) if e.kind() == ErrorKind::Interrupted => {
                    writeln!(log, "[{index}]Stopped while waiting for the injector")?;
                    break;
                }
                Err(e) => return Err(e),
            };
            if cfg.debug {
                writeln!(log, "[{index}]Recv msg {res:?}")?;
            }
            *stats.general.entry(res.type_str()).or_default() += 1;
            fuzzer.feedback(&res, &mut csv)?;
            if let Some(line) = fuzzer.report() {
                writeln!(log, "{line}")?;
            }
            if fuzzer.entry() != entry.as_deref() {
                if let Some(finished) = &entry {
                    let line = entry_line("Entry", finished, index - before_entry, entry_begin);
                    writeln!(log, "{line}")?;
                }
                entry = fuzzer.entry().map(<[u8]>::to_vec);
                before_entry = index;
                entry_begin = Instant::now();
            }
        }
        Ok(())
    };
    let outcome = fuzz();
    // an entry cut short has its line as well: the lines add up to the executions of the worker
    if let Some(unfinished) = &entry {
        let line = entry_line(
            "Unfinished entry",
            unfinished,
            stats.nb_insn - before_entry,
            entry_begin,
        );
        writeln!(log, "{line}")?;
    }
    {
        let mut snapshot = status.lock().unwrap();
        snapshot.nb_insn = stats.nb_insn;
        snapshot.general.clone_from(&stats.general);
        snapshot.entry = entry;
        snapshot.end = Some(match &outcome {
            Err(e) => End::Failed(e.to_string()),
            Ok(()) if injector_gone => End::InjectorGone,
            Ok(()) if fuzzer.current().is_none() && !fuzzer.waiting() => End::Complete,
            Ok(()) if cfg.max_insn.is_some_and(|max| stats.nb_insn >= max) => End::MaxInsn,
            Ok(()) => End::Stopped,
        });
    }

    // the statistics and what was logged so far are kept, even after an error
    stats.total_seconds = (begin.elapsed() - waited).as_secs_f64();
    match &outcome {
        Ok(()) => writeln!(log, "Fuzzing complete.")?,
        // the rest of the search space is lost: say where a new run has to start from
        Err(e) => writeln!(
            log,
            "Worker stopped on instruction: {}: {e}",
            fuzzer.current().map(hex).unwrap_or_default()
        )?,
    }
    writeln!(log, "Sifter Stats: {:#?}", stats.general)?;
    writeln!(log, "Speed: {} insn/sec", stats.exec_speed())?;
    log.flush()?;
    csv.flush()?;
    outcome.map(|()| stats)
}

#[cfg(test)]
mod tests {
    use std::{env, fs, process, thread};

    use clap::Parser;

    use super::*;
    use crate::fuzzer::tunnel::Entries;
    use crate::{fuzzer, injector};

    /// What the live view counts the entries done on: a worker says which entry it searches,
    /// and has none once the list is over.
    #[test]
    fn snapshot_has_the_entry_being_searched() {
        static STOP: AtomicBool = AtomicBool::new(false);
        let dir = env::temp_dir().join(format!("vmsifter-test-worker-entry-{}", process::id()));
        fs::create_dir_all(&dir).unwrap();
        let end = |args: &[&str]| {
            let mut cfg = Config::parse_from([&["vmsifter", "--injector-mode", "DISASM"], args].concat());
            cfg.workdir = dir.clone();
            let mut injector = injector::backend(&cfg, &STOP).unwrap().injector(0).unwrap();
            let entries = Entries::shared(&cfg).unwrap();
            let mut fuzzer = fuzzer::new(&cfg, 0, 0, 1, entries.as_ref()).unwrap();
            let status = Status::default();
            run(0, &cfg, &mut *fuzzer, &mut *injector, &STOP, &status).unwrap();
            let snapshot = status.lock().unwrap();
            (snapshot.end.clone(), snapshot.entry.clone())
        };
        // 00 alone is incomplete: the search of this entry goes on
        assert_eq!(
            end(&["--prefix", "[]", "--max-insn", "1"]),
            (Some(End::MaxInsn), Some(vec![0x00]))
        );
        // one byte and no more: each entry is one execution
        assert_eq!(end(&["--insn-buf-size", "1"]), (Some(End::Complete), None));
        assert_eq!(end(&["--tunnel-fixed-split", "--max-insn", "1"]).1, None);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Worker 1 of a run whose entries all have a prefix: it has nothing to run before the end
    /// of the discovery of worker 0. Once it has said that it waits, worker 0 ends, with the
    /// run stopped first or not: what worker 1 returns, its end and its log.
    fn waits_for_a_worker_0_that_ends(
        test: &str,
        stop: &'static AtomicBool,
        stopped: bool,
    ) -> (io::Result<Stats>, Option<End>, String) {
        let dir = env::temp_dir().join(format!("vmsifter-test-worker-{test}-{}", process::id()));
        fs::create_dir_all(&dir).unwrap();
        let args = ["--min-prefix-count", "1", "--max-prefix-count", "1"];
        let mut cfg = Config::parse_from([&["vmsifter", "--injector-mode", "DISASM"], &args[..]].concat());
        cfg.workdir = dir.clone();
        let entries = Entries::shared(&cfg).unwrap();
        let first = fuzzer::new(&cfg, 0, 0, 2, entries.as_ref()).unwrap();
        let status = Status::default();
        let result = thread::scope(|s| {
            let worker = s.spawn(|| {
                let mut injector = injector::backend(&cfg, stop).unwrap().injector(1).unwrap();
                let mut fuzzer = fuzzer::new(&cfg, 0, 1, 2, entries.as_ref()).unwrap();
                run(1, &cfg, &mut *fuzzer, &mut *injector, stop, &status)
            });
            // what the live view shows of it
            let deadline = Instant::now() + Duration::from_secs(20);
            while !status.lock().unwrap().waiting {
                assert!(Instant::now() < deadline, "worker 1 does not say that it waits");
                thread::sleep(Duration::from_millis(1));
            }
            let log = fs::read_to_string(dir.join("worker_1.log")).unwrap();
            assert!(
                log.ends_with("\nWaiting for the prefix discovery of worker 0\n"),
                "{log}"
            );
            stop.store(stopped, Ordering::Relaxed);
            drop(first);
            worker.join().unwrap()
        });
        let end = status.lock().unwrap().end.clone();
        let log = fs::read_to_string(dir.join("worker_1.log")).unwrap();
        fs::remove_dir_all(dir).unwrap();
        (result, end, log)
    }

    #[test]
    fn a_worker_that_waits_says_so_and_fails_when_worker_0_ends_before_the_end_of_its_discovery() {
        static STOP: AtomicBool = AtomicBool::new(false);
        let (result, end, log) = waits_for_a_worker_0_that_ends("waits-fails", &STOP, false);
        let error = result.unwrap_err().to_string();
        assert_eq!(error, "Tunnel: worker 0 ended before the end of its prefix discovery");
        assert_eq!(end, Some(End::Failed(error)));
        assert!(!log.contains("Fuzzing complete."), "{log}");
    }

    /// Worker 0 ends when the run is stopped: that is what ends who waits for it, not a failure.
    #[test]
    fn a_worker_that_waits_is_stopped_with_the_run() {
        static STOP: AtomicBool = AtomicBool::new(false);
        let (result, end, _) = waits_for_a_worker_0_that_ends("waits-stopped", &STOP, true);
        assert_eq!(result.unwrap().nb_insn, 0);
        assert_eq!(end, Some(End::Stopped));
    }
}
