// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

use std::fs::File;
use std::io::{self, BufRead, BufReader, Lines};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::config::{Config, FuzzerMode};
use crate::hex_spaced;
use crate::output::CsvOutput;
use crate::result::ExecResult;

#[cfg(feature = "drizzler")]
pub mod drizzler;
pub mod prefixes;
pub mod tunnel;

/// An instruction generator driven by the result of the previous execution.
/// One instance per worker.
pub trait Fuzzer: Send {
    /// Instruction to run next, `None` when the search space is exhausted.
    fn current(&self) -> Option<&[u8]>;
    /// Take the result of `current` and move on. Whatever is final goes to `out`.
    fn feedback(&mut self, res: &ExecResult, out: &mut CsvOutput) -> io::Result<()>;
    /// The search space, for the log.
    fn range_str(&self) -> String {
        "Undefined".to_string()
    }
    /// Index in `current` of the byte the search is moving, for the display.
    fn marker(&self) -> Option<usize> {
        None
    }
    /// The entry being searched, for the log and the display: `None` when the search space is not a list of them.
    fn entry(&self) -> Option<&[u8]> {
        None
    }
    /// A line for the log, given once: what the fuzzer found besides its results.
    fn report(&mut self) -> Option<String> {
        None
    }
    /// `current` has nothing to run before another worker has found what it depends on: what
    /// it waits for, for the log.
    fn waiting(&self) -> Option<&'static str> {
        None
    }
    /// Block until it has, until it is known to have nothing left to run, or until `stop` is
    /// set. An error when the other worker ended first.
    fn wait(&mut self, _stop: &AtomicBool) -> io::Result<()> {
        Ok(())
    }
    /// Where the search is, for the log.
    fn progress(&self) -> String {
        // the bytes, padded to the 15 of the longest x86 instruction
        format!("{:<44}", hex_spaced(self.current().unwrap_or_default()))
    }
}

/// The fuzzer of `worker`, one of `nb_workers` sharing the search space. `entries` is what
/// `tunnel::Entries::shared` gave for the run: the list its tunnels take from.
pub fn new(
    cfg: &Config,
    seed: u64,
    worker: usize,
    nb_workers: usize,
    entries: Option<&Arc<tunnel::Entries>>,
) -> io::Result<Box<dyn Fuzzer>> {
    Ok(match cfg.fuzzer_mode {
        FuzzerMode::Tunnel => match entries {
            Some(entries) => Box::new(tunnel::Tunnel::from_entries(cfg, Arc::clone(entries), worker)),
            None => Box::new(tunnel::Tunnel::for_worker(cfg, worker, nb_workers)?),
        },
        FuzzerMode::Random => Box::new(Random::new(seed, worker, cfg.insn_buf_size)),
        FuzzerMode::Csv => {
            let path = cfg
                .fuzzer_param
                .first()
                .ok_or_else(|| io::Error::other("The CSV fuzzer requires a CSV file: -e <csv_file>"))?;
            Box::new(Csv::new(Path::new(path), cfg)?)
        }
        #[cfg(feature = "drizzler")]
        FuzzerMode::Drizzler => Box::new(drizzler::Drizzler::new(cfg, seed)?),
        #[cfg(not(feature = "drizzler"))]
        FuzzerMode::Drizzler => {
            return Err(io::Error::other(
                "The DRIZZLER fuzzer is not in this build: it needs the `drizzler` feature, and keystone with it",
            ))
        }
    })
}

/// Random length, random bytes. Reproducible for a given seed and worker.
pub struct Random {
    state: u64,
    buf: Vec<u8>,
    len: usize,
}

impl Random {
    pub fn new(seed: u64, worker: usize, insn_buf_size: u32) -> Self {
        let state = seed ^ (worker as u64 + 1).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        let mut fuzzer = Self {
            state,
            buf: vec![0; insn_buf_size as usize],
            len: 1,
        };
        fuzzer.roll();
        fuzzer
    }

    // splitmix64
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn roll(&mut self) {
        self.len = 1 + (self.next_u64() % self.buf.len() as u64) as usize;
        for i in (0..self.len).step_by(8) {
            let bytes = self.next_u64().to_le_bytes();
            let end = self.len.min(i + 8);
            self.buf[i..end].copy_from_slice(&bytes[..end - i]);
        }
    }
}

impl Fuzzer for Random {
    fn current(&self) -> Option<&[u8]> {
        Some(&self.buf[..self.len])
    }

    fn feedback(&mut self, res: &ExecResult, out: &mut CsvOutput) -> io::Result<()> {
        if res.is_interrupted() {
            return Ok(());
        }
        out.log(&self.buf[..self.len], res)?;
        self.roll();
        Ok(())
    }
}

/// Every sequence of `min` to `max` prefixes: the shortest first, then in the order of the prefixes.
struct PrefixSequences {
    prefixes: Vec<u8>,
    min: usize,
    max: usize,
    /// The current sequence, as indexes in `prefixes`. Empty before the first one.
    current: Vec<usize>,
}

impl PrefixSequences {
    /// Move to the next sequence. False after the last one: the next call starts over.
    fn advance(&mut self) -> bool {
        if self.current.is_empty() {
            self.current.resize(self.min, 0);
            return true;
        }
        for index in self.current.iter_mut().rev() {
            if *index + 1 < self.prefixes.len() {
                *index += 1;
                return true;
            }
            *index = 0;
        }
        if self.current.len() < self.max {
            self.current.push(0);
            return true;
        }
        self.current.clear();
        false
    }
}

/// Replays the `insn` column of a CSV file, in the order of the file: a results
/// file of this program or of the Python version.
///
/// With `min_prefix_count`, each instruction also runs behind every sequence of
/// prefixes that fits in the buffer. With `extra_byte`, that many bytes are added
/// to each of them, the last one taking its 256 values.
// shortcut: rows are split on commas, quoted fields are not understood. No file we write
// has any; use a CSV parser if inputs from elsewhere have to be read.
pub struct Csv {
    path: PathBuf,
    lines: Lines<BufReader<File>>,
    line_no: u64,
    insn_col: usize,
    /// `exit-type` and `reg-delta` columns, set to log only the results that differ from them.
    expected_cols: Option<(usize, usize)>,
    /// The row being replayed.
    row: String,
    /// What runs: prefixes, the instruction of the row, extra bytes. Empty once the file is exhausted.
    insn: Vec<u8>,
    max_len: usize,
    prefix_len: usize,
    extra_byte: usize,
    sequences: Option<PrefixSequences>,
}

impl Csv {
    pub fn new(path: &Path, cfg: &Config) -> io::Result<Self> {
        let (insn_buf_size, diff_only) = (cfg.insn_buf_size, cfg.csv_log_diff_only);
        let named = |e| io::Error::other(format!("{}: {e}", path.display()));
        if cfg.min_prefix_count != 0 && cfg.min_prefix_count > cfg.max_prefix_count {
            return Err(io::Error::other("MIN_PREFIX_COUNT is greater than MAX_PREFIX_COUNT"));
        }
        if cfg.min_prefix_count != 0 && cfg.prefixes().is_empty() {
            return Err(io::Error::other("CSV: prefixes asked for, none in the list"));
        }
        let mut lines = BufReader::new(File::open(path).map_err(named)?).lines();
        let header = lines.next().transpose().map_err(named)?.unwrap_or_default();
        let column = |name: &str| {
            header
                .split(',')
                .position(|c| c == name)
                .ok_or_else(|| named(io::Error::other(format!("no {name} column"))))
        };
        let mut fuzzer = Self {
            path: path.to_path_buf(),
            insn_col: column("insn")?,
            expected_cols: if diff_only {
                Some((column("exit-type")?, column("reg-delta")?))
            } else {
                None
            },
            lines,
            line_no: 1,
            row: String::new(),
            insn: Vec::with_capacity(insn_buf_size as usize),
            max_len: insn_buf_size as usize,
            prefix_len: 0,
            extra_byte: cfg.extra_byte,
            // as in Python, no prefix at all unless at least one is asked for
            sequences: (cfg.min_prefix_count != 0).then(|| PrefixSequences {
                prefixes: cfg.prefixes().to_vec(),
                min: cfg.min_prefix_count,
                max: cfg.max_prefix_count,
                current: vec![],
            }),
        };
        fuzzer.next_row()?;
        // as in Python, only the first instruction has to fit with its prefixes: the others run without
        if fuzzer.sequences.is_some() && !fuzzer.insn.is_empty() && fuzzer.prefix_len == 0 {
            return Err(named(io::Error::other(
                "first instruction too long with its prefixes, increase INSN_BUF_SIZE",
            )));
        }
        Ok(fuzzer)
    }

    /// Put the next sequence of prefixes before the instruction. False when there is none left, or no room for it.
    fn next_prefix(&mut self) -> bool {
        let Some(sequences) = &mut self.sequences else {
            return false;
        };
        if !sequences.advance() {
            return false;
        }
        let len = sequences.current.len();
        if len != self.prefix_len {
            if self.insn.len() - self.prefix_len + len > self.max_len {
                sequences.current.clear();
                return false;
            }
            self.insn.splice(..self.prefix_len, std::iter::repeat_n(0, len));
            self.prefix_len = len;
        }
        let extra_at = self.insn.len() - self.extra_byte;
        self.insn[extra_at..].fill(0);
        for (byte, &index) in self.insn.iter_mut().zip(&sequences.current) {
            *byte = sequences.prefixes[index];
        }
        true
    }

    fn field(&self, col: usize) -> &str {
        self.row.split(',').nth(col).unwrap_or("")
    }

    fn next_row(&mut self) -> io::Result<()> {
        self.insn.clear();
        for line in self.lines.by_ref() {
            self.line_no += 1;
            self.row = line?;
            if self.row.is_empty() {
                continue;
            }
            let field = self.row.split(',').nth(self.insn_col).unwrap_or("");
            let why = if !unhex(field, &mut self.insn) || self.insn.is_empty() {
                format!("{field:?} is not an instruction in hexadecimal")
            } else if self.insn.len() + self.extra_byte > self.max_len {
                format!(
                    "instruction of {} bytes, INSN_BUF_SIZE is {}",
                    self.insn.len() + self.extra_byte,
                    self.max_len
                )
            } else {
                self.insn.resize(self.insn.len() + self.extra_byte, 0);
                break;
            };
            return Err(io::Error::other(format!(
                "{}:{}: {why}",
                self.path.display(),
                self.line_no
            )));
        }
        self.prefix_len = 0;
        if !self.insn.is_empty() {
            self.next_prefix();
        }
        Ok(())
    }
}

impl Fuzzer for Csv {
    fn current(&self) -> Option<&[u8]> {
        (!self.insn.is_empty()).then_some(&self.insn)
    }

    fn feedback(&mut self, res: &ExecResult, out: &mut CsvOutput) -> io::Result<()> {
        if res.is_interrupted() {
            return Ok(());
        }
        let differs = self.expected_cols.is_none_or(|(exit_type, reg_delta)| {
            res.type_str() != self.field(exit_type) || !same_tokens(&res.reg_delta_str(), self.field(reg_delta))
        });
        if differs {
            out.log(&self.insn, res)?;
        }
        // every value of the last extra byte, then the same behind the next prefixes, then the next row
        if let Some(last) = self
            .insn
            .last_mut()
            .filter(|last| self.extra_byte != 0 && **last < 0xFF)
        {
            *last += 1;
            return Ok(());
        }
        if self.next_prefix() {
            return Ok(());
        }
        self.next_row()
    }
}

/// Inverse of `crate::hex`, appended to `out`. False when `s` is not hexadecimal.
fn unhex(s: &str, out: &mut Vec<u8>) -> bool {
    let digit = |c: u8| (c as char).to_digit(16);
    s.len().is_multiple_of(2)
        && s.as_bytes()
            .chunks(2)
            .all(|pair| match (digit(pair[0]), digit(pair[1])) {
                (Some(high), Some(low)) => {
                    out.push((high << 4 | low) as u8);
                    true
                }
                _ => false,
            })
}

/// Same space separated tokens, in any order: the Python version writes `reg-delta` in no fixed order.
fn same_tokens(a: &str, b: &str) -> bool {
    fn sorted(s: &str) -> Vec<&str> {
        let mut tokens: Vec<_> = s.split_whitespace().collect();
        tokens.sort_unstable();
        tokens
    }
    sorted(a) == sorted(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_helpers() {
        let mut bytes = Vec::new();
        assert!(unhex("0F0b90", &mut bytes));
        assert_eq!(bytes, [0x0f, 0x0b, 0x90]);
        assert!(!unhex("0f0", &mut bytes) && !unhex("0g", &mut bytes) && !unhex("é", &mut bytes));
        assert!(same_tokens("rip:0x9fff rax:0x0", "rax:0x0 rip:0x9fff"));
        assert!(!same_tokens("rip:0x9fff", "rip:0x9fff rax:0x0"));
    }

    #[test]
    fn random_is_reproducible_per_worker() {
        let take = |seed, worker| {
            let mut f = Random::new(seed, worker, 15);
            (0..100)
                .map(|_| {
                    let insn = f.current().unwrap().to_vec();
                    f.roll();
                    insn
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(take(7, 0), take(7, 0));
        assert_ne!(take(7, 0), take(7, 1));
        let lens: Vec<usize> = take(7, 0).iter().map(Vec::len).collect();
        assert!(lens.iter().all(|l| (1..=15).contains(l)));
        assert!(lens.contains(&1) && lens.contains(&15), "{lens:?}");
    }
}
