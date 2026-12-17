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
    /// Share of the range covered so far, in percent.
    pub completion: Option<f64>,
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
    status.lock().unwrap().range = fuzzer.range_str();
    let begin = Instant::now();
    let mut refresh_begin = begin;
    let mut published = begin;
    let mut injector_gone = false;
    let mut fuzz = || -> io::Result<()> {
        while !stop.load(Ordering::Relaxed) && cfg.max_insn.is_none_or(|max| stats.nb_insn < max) {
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
                snapshot.completion = fuzzer.completion();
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
            if let Some(line) = fuzzer.finished() {
                writeln!(log, "{line}")?;
            }
        }
        Ok(())
    };
    let outcome = fuzz();
    {
        let mut snapshot = status.lock().unwrap();
        snapshot.nb_insn = stats.nb_insn;
        snapshot.general.clone_from(&stats.general);
        snapshot.completion = fuzzer.completion();
        snapshot.end = Some(match &outcome {
            Err(e) => End::Failed(e.to_string()),
            Ok(()) if injector_gone => End::InjectorGone,
            Ok(()) if fuzzer.current().is_none() => End::Complete,
            Ok(()) if cfg.max_insn.is_some_and(|max| stats.nb_insn >= max) => End::MaxInsn,
            Ok(()) => End::Stopped,
        });
    }

    // the statistics and what was logged so far are kept, even after an error
    stats.total_seconds = begin.elapsed().as_secs_f64();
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
