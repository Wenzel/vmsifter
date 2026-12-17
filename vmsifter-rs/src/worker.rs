// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufWriter, ErrorKind, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::config::Config;
use crate::fuzzer::Fuzzer;
use crate::hex;
use crate::injector::Injector;
use crate::output::CsvOutput;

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
) -> io::Result<Stats> {
    let mut log = BufWriter::new(File::create(cfg.workdir.join(format!("worker_{id}.log")))?);
    let mut csv = CsvOutput::create(&cfg.workdir, id)?;
    let mut stats = Stats {
        nb_insn: 0,
        total_seconds: 0.0,
        general: BTreeMap::new(),
    };

    writeln!(log, "Fuzzing range: {}", fuzzer.range_str())?;
    let begin = Instant::now();
    let mut refresh_begin = begin;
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
                    break;
                }
                Err(e) => return Err(e),
            };
            if cfg.debug {
                writeln!(log, "[{index}]Recv msg {res:?}")?;
            }
            *stats.general.entry(res.type_str()).or_default() += 1;
            fuzzer.feedback(&res, &mut csv)?;
        }
        Ok(())
    };
    let outcome = fuzz();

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
