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

/// What worker 0 runs before its campaign: the list of entries has each opcode as soon as it
/// is told from a prefix, and its prefixes at the end. Dropped before that, the workers that
/// wait for more have an error.
pub struct Discovery {
    cfg: Config,
    entries: Arc<Entries>,
    /// The instruction being measured: one or two bytes, then zeros.
    buf: Vec<u8>,
    len: usize,
    /// Its first byte when it is measured alone, then its second one, the follower.
    byte: usize,
    /// The byte the follower is behind, once every byte was measured alone: the one being scored.
    scored: Option<usize>,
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
            byte: 0,
            scored: None,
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
    fn is_follower(&self, byte: usize) -> bool {
        (1..self.buf.len()).contains(&self.lengths[byte])
    }

    fn followers(&self) -> usize {
        (0..256).filter(|&byte| self.is_follower(byte)).count()
    }

    /// 75% or more, once every follower was tried behind `byte`. Under that, an opcode: a prefix
    /// taken for an opcode shows, its entry does not end; an opcode taken for a prefix would be
    /// left out of the campaign without a trace.
    fn is_prefix(&self, byte: usize) -> bool {
        let followers = self.followers();
        followers != 0 && self.one_more[byte] * 4 >= followers * 3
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
        // behind a byte, nothing is learnt past one more byte than alone
        let longest = match self.scored {
            Some(_) => self.lengths[self.byte] + 1,
            None => self.buf.len(),
        };
        if !complete && self.len < longest {
            // the bytes after it are zeros
            self.len += 1;
            return Ok(None);
        }
        match self.scored {
            Some(scored) => self.one_more[scored] += usize::from(complete && self.len == longest),
            None => self.lengths[self.byte] = if complete { self.len } else { 0 },
        }
        // the next byte alone, then the next follower
        loop {
            self.byte += 1;
            if self.byte == 256 {
                self.byte = 0;
                if let Some(scored) = self.scored.filter(|&scored| !self.is_prefix(scored)) {
                    // no need of the other bytes to tell an opcode: the other workers can take it
                    self.entries.add_opcode(scored as u8);
                }
                self.scored = Some(self.scored.map_or(0, |scored| scored + 1));
                if self.scored == Some(256) {
                    return self.give_prefixes().map(Some);
                }
            }
            if self.scored.is_none() || self.is_follower(self.byte) {
                break;
            }
        }
        match self.scored {
            Some(scored) => {
                self.buf[0] = scored as u8;
                self.buf[1] = self.byte as u8;
                self.len = 2;
            }
            None => {
                self.buf[0] = self.byte as u8;
                self.len = 1;
            }
        }
        Ok(None)
    }

    /// Every byte is scored: tell the prefixes from the opcodes, and give them to the list of entries.
    fn give_prefixes(&self) -> io::Result<String> {
        let followers = self.followers();
        let prefixes: Vec<u8> = (0..=0xFF).filter(|&byte| self.is_prefix(byte as usize)).collect();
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
        self.entries.set_prefixes(prefixes, &report, &self.cfg)?;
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
    use std::sync::atomic::AtomicBool;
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

    /// The stop flag of a run nobody stops.
    static STOP: AtomicBool = AtomicBool::new(false);

    /// The settings of a run of `args`, in a workdir of its own, and its list.
    fn run(test: &str, args: &[&str]) -> (Config, Arc<Entries>) {
        let mut cfg = Config::parse_from([&["vmsifter"], args].concat());
        cfg.workdir = env::temp_dir().join(format!("vmsifter-test-prefixes-{test}-{}", process::id()));
        fs::create_dir_all(&cfg.workdir).unwrap();
        let entries = Entries::shared(&cfg).unwrap().unwrap();
        (cfg, entries)
    }

    /// A worker of such a run, with the disassembler.
    struct Worker {
        tunnel: Tunnel,
        out: CsvOutput,
        bitness: u32,
    }

    fn worker(cfg: &Config, entries: &Arc<Entries>, id: usize) -> Worker {
        Worker {
            tunnel: Tunnel::from_entries(cfg, Arc::clone(entries), id),
            out: CsvOutput::create(&cfg.workdir, id).unwrap(),
            bitness: cfg.exec_mode.bitness(),
        }
    }

    /// Worker 0, once it has measured each byte alone, up to `ff`: what is left of its discovery
    /// is to try every follower behind each byte, in ascending order.
    fn first_worker(cfg: &Config, entries: &Arc<Entries>) -> Worker {
        let mut first = worker(cfg, entries, 0);
        first.run_to(|insn| insn[0] == 0xFF);
        first
    }

    impl Worker {
        /// Run its instruction: false when it has none.
        fn step(&mut self) -> bool {
            let Some(insn) = self.tunnel.current() else {
                return false;
            };
            let res = disasm::exec(self.bitness, insn);
            self.tunnel.feedback(&res, &mut self.out).unwrap();
            true
        }

        /// Run its instructions up to the first one `stop` holds for, or until it has none.
        fn run_to(&mut self, stop: impl Fn(&[u8]) -> bool) {
            while self.tunnel.current().is_some_and(|insn| !stop(insn)) {
                self.step();
            }
        }

        /// For worker 0: on with its discovery up to the first instruction behind `byte`. The
        /// bytes under it have their score.
        fn score_under(&mut self, byte: u8) {
            self.run_to(|insn| insn[0] == byte);
        }

        /// The entry it has once it has waited for it, in a thread of its own: whether it waits
        /// before or after worker 0 has told enough.
        fn waited(mut self) -> mpsc::Receiver<Result<Option<Vec<u8>>, String>> {
            let (sender, receiver) = mpsc::channel();
            thread::spawn(move || {
                let waited = self.tunnel.wait(&STOP).map_err(|error| error.to_string());
                sender
                    .send(waited.map(|()| self.tunnel.entry().map(<[u8]>::to_vec)))
                    .unwrap();
            });
            receiver
        }
    }

    /// With no prefix asked for, the entries are the opcodes, in the order worker 0 scores them.
    #[test]
    fn an_opcode_is_an_entry_as_soon_as_worker_0_has_told_it_from_a_prefix() {
        let (cfg, entries) = run("early", &[]);
        let mut first = first_worker(&cfg, &entries);
        first.score_under(0x01);
        // 00 is not a prefix: the first entry, for whoever takes it, while the list has no end yet
        assert_eq!(entries.count(), None);
        let second = worker(&cfg, &entries, 1);
        assert!(second.tunnel.waiting().is_none());
        assert_eq!(second.tunnel.current(), Some(&[0x00][..]));
        // what its log says of a list with no end
        assert_eq!(second.tunnel.range_str(), "entries, while worker 0 finds the prefixes");
        assert!(
            second.tunnel.progress().ends_with(" | ?%"),
            "{}",
            second.tunnel.progress()
        );
        // the next one is 01, or 02 if 01 is a prefix: not known before 01 has its score
        let third = worker(&cfg, &entries, 2);
        assert!(third.tunnel.waiting().is_some());
        assert_eq!((third.tunnel.current(), third.tunnel.entry()), (None, None));
        let third = third.waited();
        first.score_under(0x02);
        assert_eq!(entries.count(), None);
        assert_eq!(third.recv_timeout(Duration::from_secs(20)), Ok(Ok(Some(vec![0x01]))));
        fs::remove_dir_all(cfg.workdir).unwrap();
    }

    /// An entry with a prefix is not known before the list of the prefixes is: the opcodes worker 0
    /// has told so far are not enough.
    #[test]
    fn an_entry_with_a_prefix_waits_for_the_end_of_the_discovery() {
        let (cfg, entries) = run("late", &["--min-prefix-count", "1", "--max-prefix-count", "1"]);
        let mut first = first_worker(&cfg, &entries);
        first.score_under(0x30);
        let second = worker(&cfg, &entries, 1);
        assert!(second.tunnel.waiting().is_some());
        let second = second.waited();
        // up to the end of the discovery: worker 0 is on its own first entry
        first.run_to(|_| entries.count().is_some());
        // 245 first bytes behind each of the 11 prefixes, the 13 escapes cut: 765 more opcodes behind 0f, 255 behind the others
        assert_eq!(entries.count(), Some(11 * 4_070));
        assert_eq!(
            second.recv_timeout(Duration::from_secs(20)),
            Ok(Ok(Some(vec![0x26, 0x00])))
        );
        assert_eq!(first.tunnel.entry(), Some(&[0x26, 0x01][..]));
        fs::remove_dir_all(cfg.workdir).unwrap();
    }

    /// What the workers 0 to n of a run logged, sorted: whichever of them logged a row.
    fn rows(cfg: &Config, workers: Vec<Worker>) -> Vec<String> {
        let mut rows = vec![];
        for (id, mut worker) in workers.into_iter().enumerate() {
            worker.out.flush().unwrap();
            for file in ["results", "invalid_instructions"] {
                let csv = fs::read_to_string(cfg.workdir.join(format!("{file}_{id}.csv"))).unwrap();
                rows.extend(csv.lines().skip(1).map(str::to_string));
            }
        }
        rows.sort_unstable();
        fs::remove_dir_all(&cfg.workdir).unwrap();
        rows
    }

    /// An entry is the same search whenever it is taken: the rows of workers that take entries
    /// during the discovery are those of a worker alone, whose campaign starts at the end of it.
    #[test]
    fn the_rows_do_not_depend_on_what_is_searched_during_the_discovery() {
        // up to 1 prefix, in a buffer short enough for a whole campaign
        let args = ["--insn-buf-size", "3", "--max-prefix-count", "1"];
        let (cfg, entries) = run("rows-alone", &args);
        let mut alone = worker(&cfg, &entries, 0);
        alone.run_to(|_| false);
        // 2 bytes behind the chains: each of the 13 escapes is 256 entries
        assert_eq!((Some(entries.done()), entries.count()), (Some(42_720), Some(42_720)));
        let expected = rows(&cfg, vec![alone]);
        assert!(expected.len() > 10_000, "{} rows", expected.len());

        let (cfg, entries) = run("rows-early", &args);
        let mut first = first_worker(&cfg, &entries);
        first.score_under(0x30);
        // every opcode told so far is searched before the discovery goes on: 00 to 2f, but 26 and 2e,
        // and the 256 behind 0f
        let mut second = worker(&cfg, &entries, 1);
        second.run_to(|_| false);
        assert!(second.tunnel.waiting().is_some());
        assert_eq!((entries.done(), entries.count()), (46 + 255, None));
        let mut third = worker(&cfg, &entries, 2);
        first.run_to(|_| entries.count().is_some());
        // what they waited for is known: 30 and 31, when worker 0 is on 32
        second.tunnel.wait(&STOP).unwrap();
        third.tunnel.wait(&STOP).unwrap();
        assert_eq!(
            [&first, &second, &third].map(|worker| worker.tunnel.entry().unwrap()[0]),
            [0x32, 0x30, 0x31]
        );
        // to the end of the list, one instruction each in turn
        let mut workers = vec![first, second, third];
        while workers.iter_mut().fold(false, |ran, worker| worker.step() | ran) {}
        assert_eq!(Some(entries.done()), entries.count());
        // not assert_eq: thousands of rows
        assert!(rows(&cfg, workers) == expected);
    }

    /// Worker 0 of a run of `args` with the disassembler, up to the end of its discovery:
    /// what it has for the log, its tunnel, the list of the run and the workdir.
    fn discover(test: &str, args: &[&str]) -> (String, Tunnel, Arc<Entries>, PathBuf) {
        let (cfg, entries) = run(test, args);
        let mut first = worker(&cfg, &entries, 0);
        loop {
            assert!(first.step());
            if let Some(report) = first.tunnel.report() {
                first.out.flush().unwrap();
                return (report, first.tunnel, entries, cfg.workdir);
            }
        }
    }

    #[test]
    fn the_prefixes_of_the_manual_are_found_with_the_disassembler() {
        for (mode, found, count) in [
            ("32", "11 prefix(es) found (26 2e 36 3e 64 65 66 67 f0 f2 f3)", 4_070),
            (
                "64",
                "27 prefix(es) found (26 2e 36 3e 40 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f 64 65 66 67 f0 f2 f3)",
                4_054,
            ),
        ] {
            let (report, tunnel, entries, workdir) = discover(&format!("found-{mode}"), &["--exec-mode", mode]);
            assert!(report.starts_with(&format!("Prefix discovery: {found}, ")), "{report}");
            // the campaign is next, on a list made of what was found: every other byte starts an opcode
            assert_eq!(entries.count(), Some(count));
            assert_eq!(tunnel.entry(), Some(&[0x00][..]));
            assert_eq!(tunnel.current(), Some(&[0x00][..]));
            // nothing of the discovery in the results
            for file in ["results_0.csv", "invalid_instructions_0.csv"] {
                assert_eq!(fs::read_to_string(workdir.join(file)).unwrap().lines().count(), 1);
            }
            fs::remove_dir_all(workdir).unwrap();
        }
    }

    /// Worker 0 is over before the end of its discovery, whatever stopped it: a worker that waits
    /// for it has an error, not a search that is done.
    #[test]
    fn waiting_for_a_worker_0_that_ended_before_the_end_of_its_discovery_is_an_error() {
        const ENDED: &str = "Tunnel: worker 0 ended before the end of its prefix discovery";
        let (cfg, entries) = run("ended", &[]);
        let mut first = first_worker(&cfg, &entries);
        first.score_under(0x01);
        let mut second = worker(&cfg, &entries, 1);
        let third = worker(&cfg, &entries, 2);
        assert!(third.tunnel.waiting().is_some());
        let third = third.waited();
        drop(first);
        assert_eq!(third.recv_timeout(Duration::from_secs(20)), Ok(Err(ENDED.to_string())));
        // 00 was told: its entry is searched to its end, whenever it is taken, and the next one is not known
        assert_eq!(second.tunnel.entry(), Some(&[0x00][..]));
        second.run_to(|_| false);
        assert_eq!((entries.done(), entries.count()), (1, None));
        assert!(second.tunnel.waiting().is_some());
        assert_eq!(second.tunnel.wait(&STOP).unwrap_err().to_string(), ENDED);
        assert!(second.tunnel.waiting().is_some() && second.tunnel.current().is_none());
        fs::remove_dir_all(cfg.workdir).unwrap();
    }

    /// Whether a list can be made of the prefixes is known once they are found: 27 of them in
    /// 64-bit, and chains of up to 12 are more entries than can be counted. The error is the
    /// same for every worker, whether it found them, waits for them or comes later.
    #[test]
    fn too_many_entries_with_the_prefixes_found_is_the_error_of_every_worker() {
        const TOO_MANY: &str = "Tunnel: too many entries, decrease MAX_PREFIX_COUNT";
        // not too many with the 11 prefixes of the manual, which the settings are checked with
        let args = [
            "--exec-mode",
            "64",
            "--min-prefix-count",
            "1",
            "--max-prefix-count",
            "12",
        ];
        let (cfg, entries) = run("too-many", &args);
        let mut first = first_worker(&cfg, &entries);
        let waiting = worker(&cfg, &entries, 1);
        assert!(waiting.tunnel.waiting().is_some());
        let waiting = waiting.waited();
        let error = loop {
            let res = disasm::exec(first.bitness, first.tunnel.current().unwrap());
            if let Err(error) = first.tunnel.feedback(&res, &mut first.out) {
                break error;
            }
        };
        assert_eq!(error.to_string(), TOO_MANY);
        assert_eq!(
            waiting.recv_timeout(Duration::from_secs(20)),
            Ok(Err(TOO_MANY.to_string()))
        );
        let mut late = worker(&cfg, &entries, 2);
        assert_eq!(late.tunnel.current(), None);
        assert_eq!(late.tunnel.wait(&STOP).unwrap_err().to_string(), TOO_MANY);
        fs::remove_dir_all(cfg.workdir).unwrap();
    }

    /// Not a CPU: every byte is an instruction of its own, so each one is one more byte before any other.
    #[test]
    fn a_discovery_that_leaves_no_opcode_fails_worker_0() {
        let (cfg, entries) = run("no-opcode", &[]);
        let Worker {
            mut tunnel, mut out, ..
        } = worker(&cfg, &entries, 0);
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
        // the worker ends there, and who waited for it will have nothing to run
        drop(tunnel);
        let mut waiting = Tunnel::from_entries(&cfg, entries, 1);
        assert!(waiting.waiting().is_some() && waiting.wait(&STOP).is_err());
        fs::remove_dir_all(cfg.workdir).unwrap();
    }

    /// `prefix_scores.csv`, with the figures of issue #11 for 32-bit: the lowest prefix is `66`
    /// at 90%, and the next byte is at 42%.
    #[test]
    fn the_score_of_every_byte_is_in_a_file_of_the_workdir() {
        let (_, _, _, workdir) = discover("scores", &[]);
        let scores = fs::read_to_string(workdir.join(SCORES)).unwrap();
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
