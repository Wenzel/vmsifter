// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

//! The prefixes of the CPU, found by running instructions instead of read from the manual.
//!
//! A prefix is a byte after which the length of the instruction follows what comes next:
//! `01 c0` is 2 bytes and `26 01 c0` is 3, where `a2 ..` is 5 bytes and `0f a2` is 2.
//! Lengths only: the shortest complete instruction starting with each byte, then with each
//! byte before each of the others.

use std::fmt::Write;
use std::sync::Arc;
use std::time::Instant;
use std::{fs, io};

use super::tunnel::Entries;
use crate::config::Config;
use crate::hex_spaced;
use crate::result::{ExecResult, EPT_EXECUTE, EXIT_EPT};

/// The file of the workdir with the score of each byte.
const SCORES: &str = "prefix_scores.csv";

/// Past the last instruction to measure: `ff` behind `ff`.
const END: usize = 257 << 8;

/// What worker 0 runs before the campaign: at its end the list of entries has its prefixes.
/// Dropped before that, the workers that wait for them give up.
pub struct Discovery {
    cfg: Config,
    entries: Arc<Entries>,
    /// The instruction being measured: one or two bytes, then zeros.
    buf: Vec<u8>,
    len: usize,
    /// Which one: under 256 a byte alone, then that byte, the follower, behind the byte `at / 256 - 1`.
    at: usize,
    /// Length of the shortest complete instruction starting with each byte, 0 when the buffer has none.
    lengths: [usize; 256],
    /// For each byte, the followers whose instruction is exactly one byte longer behind it.
    one_more: [usize; 256],
    executions: u64,
    begin: Instant,
}

impl Discovery {
    pub fn new(cfg: &Config, entries: Arc<Entries>) -> Self {
        Self {
            cfg: cfg.clone(),
            entries,
            buf: vec![0; cfg.insn_buf_size as usize],
            len: 1,
            at: 0,
            lengths: [0; 256],
            one_more: [0; 256],
            executions: 0,
            begin: Instant::now(),
        }
    }

    pub fn current(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// A byte with a length, and room for one more byte in the buffer: what the bytes are scored on.
    fn follows(&self, byte: usize) -> bool {
        (1..self.buf.len()).contains(&self.lengths[byte])
    }

    /// Take the result of `current` and move on. After the last one, the list of entries is given
    /// its prefixes: returns what the log says of them.
    pub fn feedback(&mut self, res: &ExecResult) -> io::Result<Option<String>> {
        self.executions += 1;
        if res.is_interrupted() {
            return Ok(None);
        }
        // faults included: all that is known of an instruction that faults is that the CPU had all of it
        let complete = res.reason != EXIT_EPT || res.qualification & EPT_EXECUTE == 0;
        let byte = self.at & 0xFF;
        let prefix = (self.at >> 8).checked_sub(1);
        // behind a byte, nothing is learnt past one more byte than alone
        let longest = match prefix {
            Some(_) => self.lengths[byte] + 1,
            None => self.buf.len(),
        };
        if !complete && self.len < longest {
            // the bytes after it are zeros
            self.len += 1;
            return Ok(None);
        }
        match prefix {
            Some(prefix) => self.one_more[prefix] += usize::from(complete && self.len == longest),
            None => self.lengths[byte] = if complete { self.len } else { 0 },
        }
        loop {
            self.at += 1;
            if self.at < 256 || self.at == END || self.follows(self.at & 0xFF) {
                break;
            }
        }
        if self.at == END {
            return self.found().map(Some);
        }
        if let Some(prefix) = (self.at >> 8).checked_sub(1) {
            self.buf[0] = prefix as u8;
            self.buf[1] = self.at as u8;
            self.len = 2;
        } else {
            self.buf[0] = self.at as u8;
            self.len = 1;
        }
        Ok(None)
    }

    /// Every byte is scored: tell the prefixes from the opcodes, and give them to the list of entries.
    fn found(&self) -> io::Result<String> {
        let followers = (0..256).filter(|&byte| self.follows(byte)).count();
        // 75% or more. Under that, an opcode: a prefix taken for an opcode shows, its entry does not
        // end; an opcode taken for a prefix would be left out of the campaign without a trace
        let prefixes: Vec<u8> = (0..=0xFF)
            .filter(|&byte| followers != 0 && self.one_more[byte as usize] * 4 >= followers * 3)
            .collect();
        let mut scores = String::from("byte,length,followers,one_more,score,prefix\n");
        for byte in 0..=0xFF {
            let (length, one_more) = (self.lengths[byte as usize], self.one_more[byte as usize]);
            write!(scores, "{byte:02x},").unwrap();
            if length != 0 {
                write!(scores, "{length}").unwrap();
            }
            let score = one_more as f64 * 100.0 / followers.max(1) as f64;
            let prefix = if prefixes.contains(&byte) { "yes" } else { "no" };
            writeln!(scores, ",{followers},{one_more},{score:.1},{prefix}").unwrap();
        }
        fs::write(self.cfg.workdir.join(SCORES), scores)?;
        let mut report = format!(
            "Prefix discovery: {} prefix(es) found ({}), {} executions, {:.3} s",
            prefixes.len(),
            hex_spaced(&prefixes),
            self.executions,
            self.begin.elapsed().as_secs_f64()
        );
        if self.cfg.max_prefix_count == 0 && !prefixes.is_empty() {
            report += "; left out of the campaign: MAX_PREFIX_COUNT is 0";
        }
        self.entries.found(prefixes, &self.cfg)?;
        Ok(report)
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        // nothing changes when the list has its prefixes
        self.entries.abandon();
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{mpsc, Arc};
    use std::time::Duration;
    use std::{env, fs, process, thread};

    use clap::Parser;

    use super::SCORES;
    use crate::config::Config;
    use crate::fuzzer::tunnel::{Entries, Tunnel};
    use crate::fuzzer::Fuzzer;
    use crate::injector::disasm;
    use crate::output::CsvOutput;
    use crate::result::{ExecResult, EXIT_MTF};

    /// Worker 0 of a run of `args` with the disassembler, up to the end of its discovery:
    /// what it has for the log, its tunnel, the list of the run and the workdir.
    fn discover(test: &str, args: &[&str]) -> (String, Tunnel, Arc<Entries>, PathBuf) {
        let mut cfg = Config::parse_from([&["vmsifter"], args].concat());
        cfg.workdir = env::temp_dir().join(format!("vmsifter-test-prefixes-{test}-{}", process::id()));
        fs::create_dir_all(&cfg.workdir).unwrap();
        let entries = Entries::shared(&cfg).unwrap().unwrap();
        let mut tunnel = Tunnel::from_entries(&cfg, Arc::clone(&entries), 0);
        let mut out = CsvOutput::create(&cfg.workdir, 0).unwrap();
        loop {
            let res = disasm::exec(cfg.exec_mode.bitness(), tunnel.current().unwrap());
            tunnel.feedback(&res, &mut out).unwrap();
            if let Some(report) = tunnel.report() {
                out.flush().unwrap();
                return (report, tunnel, entries, cfg.workdir);
            }
        }
    }

    #[test]
    fn the_prefixes_of_the_manual_are_found_with_the_disassembler() {
        for (mode, found, count) in [
            ("32", "11 prefix(es) found (26 2e 36 3e 64 65 66 67 f0 f2 f3)", 245),
            (
                "64",
                "27 prefix(es) found (26 2e 36 3e 40 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f 64 65 66 67 f0 f2 f3)",
                229,
            ),
        ] {
            let (report, tunnel, entries, workdir) = discover(&format!("found-{mode}"), &["--exec-mode", mode]);
            assert!(report.starts_with(&format!("Prefix discovery: {found}, ")), "{report}");
            // the campaign is next, on a list made of what was found: every other byte is an opcode
            assert_eq!(entries.count(), count);
            assert_eq!(tunnel.entry(), Some(&[0x00][..]));
            assert_eq!(tunnel.current(), Some(&[0x00][..]));
            // nothing of the discovery in the results
            for file in ["results_0.csv", "invalid_instructions_0.csv"] {
                assert_eq!(fs::read_to_string(workdir.join(file)).unwrap().lines().count(), 1);
            }
            fs::remove_dir_all(workdir).unwrap();
        }
    }

    #[test]
    fn a_worker_waits_for_the_discovery_and_gives_up_when_worker_0_ends_before_its_end() {
        let cfg = Config::parse_from(["vmsifter"]);
        let entries = Entries::shared(&cfg).unwrap().unwrap();
        let first = Tunnel::from_entries(&cfg, Arc::clone(&entries), 0);
        let (sender, receiver) = mpsc::channel();
        let waiting = thread::spawn(move || {
            let tunnel = Tunnel::from_entries(&cfg, entries, 1);
            sender.send(tunnel.current().map(<[u8]>::to_vec)).unwrap();
        });
        // no entry without the prefixes
        assert!(receiver.recv_timeout(Duration::from_millis(200)).is_err());
        // worker 0 is over, whatever stopped it: nothing left to run for who waited
        drop(first);
        assert_eq!(receiver.recv_timeout(Duration::from_secs(20)), Ok(None));
        waiting.join().unwrap();
    }

    /// Not a CPU: every byte is an instruction of its own, so each one is one more byte before any other.
    #[test]
    fn a_discovery_that_leaves_no_opcode_fails_worker_0() {
        let mut cfg = Config::parse_from(["vmsifter"]);
        cfg.workdir = env::temp_dir().join(format!("vmsifter-test-prefixes-no-opcode-{}", process::id()));
        fs::create_dir_all(&cfg.workdir).unwrap();
        let entries = Entries::shared(&cfg).unwrap().unwrap();
        let mut tunnel = Tunnel::from_entries(&cfg, Arc::clone(&entries), 0);
        let mut out = CsvOutput::create(&cfg.workdir, 0).unwrap();
        let complete = ExecResult {
            reason: EXIT_MTF,
            ..Default::default()
        };
        let error = loop {
            assert!(tunnel.current().is_some());
            if let Err(error) = tunnel.feedback(&complete, &mut out) {
                break error;
            }
        };
        assert!(error.to_string().contains("nothing to search"), "{error}");
        // the scores say why
        let scores = fs::read_to_string(cfg.workdir.join(SCORES)).unwrap();
        assert!(
            scores.lines().skip(1).all(|line| line.ends_with(",100.0,yes")),
            "{scores}"
        );
        // the worker ends there, and who waited for it has nothing to run
        drop(tunnel);
        assert_eq!(Tunnel::from_entries(&cfg, entries, 1).current(), None);
        fs::remove_dir_all(cfg.workdir).unwrap();
    }

    /// `prefix_scores.csv`, with the figures of issue #11 for 32-bit: the lowest prefix is `66`
    /// at 90%, and the next byte is at 42%.
    #[test]
    fn the_score_of_every_byte_is_in_a_file_of_the_workdir() {
        let (_, _, _, workdir) = discover("scores", &[]);
        let scores = fs::read_to_string(workdir.join("prefix_scores.csv")).unwrap();
        let mut lines = scores.lines();
        assert_eq!(lines.next(), Some("byte,length,followers,one_more,score,prefix"));
        let rows: Vec<Vec<&str>> = lines.map(|line| line.split(',').collect()).collect();
        assert_eq!(rows.len(), 256);
        let score = |row: &Vec<&str>| row[4].parse::<f64>().unwrap();
        let (mut prefixes, mut lowest_prefix, mut highest_opcode) = (vec![], 100.0, 0.0);
        for (byte, row) in rows.iter().enumerate() {
            assert_eq!((row.len(), row[0]), (6, format!("{byte:02x}").as_str()), "{row:?}");
            // every byte is followed by the same ones
            assert_eq!(row[2], rows[0][2], "{row:?}");
            let share = row[3].parse::<f64>().unwrap() * 100.0 / row[2].parse::<f64>().unwrap();
            assert!((score(row) - share).abs() < 0.06, "{row:?}");
            match row[5] {
                "yes" => {
                    prefixes.push(row[0]);
                    lowest_prefix = score(row).min(lowest_prefix);
                }
                "no" => highest_opcode = score(row).max(highest_opcode),
                _ => panic!("{row:?}"),
            }
        }
        assert_eq!(
            prefixes,
            ["26", "2e", "36", "3e", "64", "65", "66", "67", "f0", "f2", "f3"]
        );
        assert_eq!(score(&rows[0x66]), lowest_prefix);
        assert!((89.0..91.0).contains(&lowest_prefix), "{lowest_prefix}");
        assert!((41.0..43.0).contains(&highest_opcode), "{highest_opcode}");
        // add [eax], al is 2 bytes, and 3 behind es
        assert_eq!((rows[0x00][1], rows[0x26][1]), ("2", "3"));
        fs::remove_dir_all(workdir).unwrap();
    }
}
