// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

//! The tunnel algorithm: a systematic search of the instruction space.
//!
//! The workers take the entries of one list, each entry a search of its own: the rows of a
//! run do not depend on the number of workers. With no list of prefixes given, worker 0
//! finds those of the CPU first (`prefixes::Discovery`). The others take each opcode as soon
//! as it has told it from a prefix, and wait for it when their next entry needs more.
//!
//! With a fixed split (`--tunnel-fixed-split`), a port of vmsifter/fuzzer/tunnel.py, kept
//! decision for decision: given the same results, it sends the same instructions and logs
//! the same rows.

use std::io;
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use super::prefixes::Discovery;
use super::Fuzzer;
use crate::config::{Config, FuzzerMode};
use crate::output::CsvOutput;
use crate::result::{ExecResult, EPT_EXECUTE, EXIT_EPT};
use crate::{hex, hex_spaced};

/// Results that look the same before the search skips ahead in the marker byte.
const SIMILAR_RESULTS: u32 = 0xA;

/// How often a thread that waits for worker 0 reads the stop flag.
const STOP_POLL: Duration = Duration::from_millis(50);

/// `[start, end]` first bytes shared between `nb_parts` workers: no worker gets
/// more than one first byte more than another.
pub fn partition(nb_parts: usize, start: u8, end: u8) -> io::Result<Vec<(u8, u8)>> {
    let span = (end as usize + 1).saturating_sub(start as usize);
    if nb_parts == 0 || nb_parts > span {
        return Err(io::Error::other(format!(
            "Cannot split {span} first-byte values into {nb_parts} ranges"
        )));
    }
    let bound = |i: usize| start as usize + i * span / nb_parts;
    Ok((0..nb_parts)
        .map(|i| (bound(i) as u8, (bound(i + 1) - 1) as u8))
        .collect())
}

/// How many opcodes start with `start` in at most `room` bytes: 1 unless the manual says
/// `start` is not an opcode alone, the opcode is then the byte behind it. The two-byte and
/// three-byte maps, EVEX, XOP, VEX, the x87.
/// Only where the list is cut: a byte missing here is one long entry, nothing is left out of
/// the search, and a byte that should not be here is 256 short ones.
fn nb_opcodes(start: &[u8], room: usize) -> u64 {
    match start {
        _ if start.len() >= room => 1,
        [0x0F] => 254 + 2 * nb_opcodes(&[0x0F, 0x38], room),
        [0x0F, 0x38 | 0x3A] | [0x62 | 0x8F | 0xC4 | 0xC5 | 0xD8..=0xDF] => 256,
        _ => 1,
    }
}

/// What a run searches, in the order the workers take it: every chain of `min_prefix_count`
/// to `max_prefix_count` prefixes followed by an opcode, one byte that is not a prefix and
/// the bytes of the opcode behind it when it is an escape (`nb_opcodes`): `01`, `0f a2`, `0f 38 00`.
/// Shorter chains first, then chains and opcodes in ascending order.
/// The list is not stored: entry `n` is computed from `n`. The workers share two counters and,
/// behind a lock taken once per entry, the prefixes and the opcodes.
pub struct Entries {
    /// What the entries are made of: given, or what worker 0 has found of it so far.
    lists: Mutex<Lists>,
    /// Worker 0 has told one more opcode, has found the prefixes, or is over.
    changed: Condvar,
    /// Number of the next entry to take: past the count once each worker has asked for more.
    next: AtomicU64,
    /// Entries searched to their end.
    done: AtomicU64,
}

/// Where worker 0 is with the prefixes of a list.
#[derive(Clone, Debug, Default, PartialEq)]
enum Discovered {
    /// Finding them.
    #[default]
    NotYet,
    /// Given, or found: how many entries the list has.
    All(u64),
    /// It ended before, or no list can be made of them: why. Nothing more will be known.
    Never(String),
}

/// The prefixes and the opcodes of a run, 256 bytes together, and the entries they make.
#[derive(Default)]
struct Lists {
    prefixes: Vec<u8>,
    /// Every byte that is not a prefix. While worker 0 is finding the prefixes: the bytes it
    /// has told from one so far, in ascending order.
    opcodes: Vec<u8>,
    /// Length of the shortest chains.
    min: usize,
    /// Bytes of the buffer behind the longest chains: no opcode is longer.
    room: usize,
    state: Discovered,
    /// What the discovery says of the prefixes it found, for the terminal.
    report: Option<String>,
}

impl Lists {
    fn new(mut prefixes: Vec<u8>, cfg: &Config) -> io::Result<Self> {
        prefixes.sort_unstable();
        prefixes.dedup();
        let opcodes: Vec<u8> = (0..=0xFF).filter(|byte| !prefixes.contains(byte)).collect();
        // no error for more: a chain is followed by its opcode in the buffer, which bounds the fixed split as well
        let max = cfg.max_prefix_count.min(cfg.insn_buf_size as usize - 1);
        let nb_prefixes = prefixes.len() as u64;
        let mut lists = Self {
            prefixes,
            opcodes,
            min: cfg.min_prefix_count,
            room: cfg.insn_buf_size as usize - max,
            ..Self::default()
        };
        let count = (cfg.min_prefix_count..=max)
            .try_fold(0u64, |chains, len| {
                chains.checked_add(nb_prefixes.checked_pow(len as u32)?)
            })
            .and_then(|chains| chains.checked_mul(lists.per_chain()))
            .ok_or_else(|| io::Error::other("Tunnel: too many entries, decrease MAX_PREFIX_COUNT"))?;
        if count == 0 {
            return Err(io::Error::other(format!(
                "Tunnel: nothing to search with {} to {} prefix(es) out of {nb_prefixes} in a buffer of {} bytes",
                cfg.min_prefix_count, cfg.max_prefix_count, cfg.insn_buf_size
            )));
        }
        lists.state = Discovered::All(count);
        Ok(lists)
    }

    /// How many entries have the same chain: the opcodes, those known so far.
    fn per_chain(&self) -> u64 {
        self.opcodes.iter().map(|&byte| nb_opcodes(&[byte], self.room)).sum()
    }

    /// How many entries are known so far, from the first one of the list.
    fn known(&self) -> u64 {
        match self.state {
            Discovered::All(count) => count,
            // with no prefix asked for, the first entries are the opcodes, in the order they are told
            _ if self.min == 0 => self.per_chain(),
            _ => 0,
        }
    }

    /// Write entry `n` at the start of `buf`: its prefixes, then its opcode. Returns its length.
    fn write(&self, n: u64, buf: &mut [u8]) -> usize {
        debug_assert!(n < self.known());
        let (nb_prefixes, per_chain) = (self.prefixes.len() as u64, self.per_chain());
        // the number of its chain among all of them, then among those of its length
        let mut chain = n / per_chain;
        let mut len = self.min;
        let mut same_len = nb_prefixes.pow(len as u32);
        while chain >= same_len {
            chain -= same_len;
            len += 1;
            same_len *= nb_prefixes;
        }
        // chains are in the order of their bytes: the prefixes are the digits of that number
        for byte in buf[..len].iter_mut().rev() {
            *byte = self.prefixes[(chain % nb_prefixes) as usize];
            chain /= nb_prefixes;
        }
        // the number of its opcode among those behind the chain, then among those behind each byte it has so far
        let mut opcode = n % per_chain;
        let mut end = len;
        let mut bytes = self.opcodes.clone();
        loop {
            for &byte in &bytes {
                buf[end] = byte;
                let behind = nb_opcodes(&buf[len..=end], self.room);
                if opcode < behind {
                    break;
                }
                opcode -= behind;
            }
            end += 1;
            if nb_opcodes(&buf[len..end], self.room) == 1 {
                return end;
            }
            // behind an escape, any byte
            bytes = (0..=0xFF).collect();
        }
    }
}

impl Entries {
    /// The list of the prefixes of `cfg`: those given, or those of the manual.
    pub fn new(cfg: &Config) -> io::Result<Self> {
        Ok(Self {
            lists: Mutex::new(Lists::new(cfg.prefixes().to_vec(), cfg)?),
            changed: Condvar::new(),
            next: AtomicU64::new(0),
            done: AtomicU64::new(0),
        })
    }

    /// The list the tunnels of a run take from: `None` with a fixed split, or another fuzzer.
    pub fn shared(cfg: &Config) -> io::Result<Option<Arc<Self>>> {
        if cfg.fuzzer_mode != FuzzerMode::Tunnel || cfg.tunnel_fixed_split {
            return Ok(None);
        }
        // With no list given, the one of the manual is only what the settings are checked
        // with, before a VM is created for nothing: worker 0 finds the prefixes of the CPU.
        let mut entries = Self::new(cfg)?;
        if cfg.prefix.is_none() {
            let lists = entries.lists.get_mut().unwrap();
            *lists = Lists {
                min: lists.min,
                room: lists.room,
                ..Lists::default()
            };
        }
        Ok(Some(Arc::new(entries)))
    }

    /// How many entries the list has: `None` while worker 0 is finding the prefixes.
    pub fn count(&self) -> Option<u64> {
        match self.lists.lock().unwrap().state {
            Discovered::All(count) => Some(count),
            _ => None,
        }
    }

    /// One more byte worker 0 has told from a prefix, in ascending order: with no prefix
    /// asked for, one more entry to take.
    pub(super) fn add_opcode(&self, byte: u8) {
        self.lists.lock().unwrap().opcodes.push(byte);
        self.changed.notify_all();
    }

    /// The prefixes worker 0 found, and what it says of them: the list is the one they make, for
    /// the workers that wait and the others. When they make none, the error is for every worker:
    /// no entry is left to take.
    pub(super) fn set_prefixes(&self, prefixes: Vec<u8>, report: &str, cfg: &Config) -> io::Result<()> {
        let (lists, made) = match Lists::new(prefixes, cfg) {
            Ok(lists) => (
                Lists {
                    report: Some(report.to_string()),
                    ..lists
                },
                Ok(()),
            ),
            Err(error) => (
                Lists {
                    state: Discovered::Never(error.to_string()),
                    ..Lists::default()
                },
                Err(error),
            ),
        };
        *self.lists.lock().unwrap() = lists;
        self.changed.notify_all();
        made
    }

    /// Worker 0 is over: without the prefixes, nobody will find them, and who waits for more has an error.
    pub(super) fn abandon(&self) {
        let mut lists = self.lists.lock().unwrap();
        if lists.state == Discovered::NotYet {
            lists.state =
                Discovered::Never("Tunnel: worker 0 ended before the end of its prefix discovery".to_string());
        }
        self.changed.notify_all();
    }

    /// Block until worker 0 is over with its discovery, or `stop` is set: what it says of the
    /// prefixes it found, for the terminal. `None` when it found none, or had none to find.
    pub fn discovered(&self, stop: &AtomicBool) -> Option<String> {
        self.wait_until(stop, |lists| lists.state != Discovered::NotYet)
            .report
            .clone()
    }

    /// How many entries were searched to their end: not those being searched, nor those left unfinished.
    pub fn done(&self) -> u64 {
        self.done.load(Ordering::Relaxed)
    }

    /// An entry taken was searched to its end.
    pub fn finish(&self) {
        self.done.fetch_add(1, Ordering::Relaxed);
    }

    /// Write entry `n` at the start of `buf`: its length. Without an entry `n` so far, where
    /// worker 0 is: with all the prefixes, the list ends before it.
    fn get(&self, n: u64, buf: &mut [u8]) -> Result<usize, Discovered> {
        let lists = self.lists.lock().unwrap();
        if n < lists.known() {
            Ok(lists.write(n, buf))
        } else {
            Err(lists.state.clone())
        }
    }

    /// The lists once `enough` holds for them, or `stop` is set: the only place a thread waits
    /// for worker 0. The stop flag is set by a signal handler, which wakes nobody: it is read
    /// every `STOP_POLL`.
    fn wait_until(&self, stop: &AtomicBool, enough: impl Fn(&Lists) -> bool) -> MutexGuard<'_, Lists> {
        let mut lists = self.lists.lock().unwrap();
        while !enough(&lists) && !stop.load(Ordering::Relaxed) {
            lists = self.changed.wait_timeout(lists, STOP_POLL).unwrap().0;
        }
        lists
    }

    /// Wait until worker 0 has told enough for entry `n`, or `stop` is set.
    /// An error when worker 0 ended before that.
    fn wait(&self, n: u64, stop: &AtomicBool) -> io::Result<()> {
        let lists = self.wait_until(stop, |lists| n < lists.known() || lists.state != Discovered::NotYet);
        match &lists.state {
            // worker 0 ends when the run is stopped, and so does who waits for it: not a failure
            Discovered::Never(why) if n >= lists.known() && !stop.load(Ordering::Relaxed) => {
                Err(io::Error::other(why.clone()))
            }
            _ => Ok(()),
        }
    }
}

pub struct Tunnel {
    buf: Vec<u8>,
    len: usize,
    /// Index of the byte being incremented.
    marker: usize,
    /// Index of the leftmost byte the search changes: 0, or the last byte of an entry.
    root: usize,
    /// Last value of that byte in the search, included: the byte itself for an entry.
    last_root: u8,
    previous_length: usize,
    /// The marker byte is searched as two 4-bit columns, the "tunnels": how many times each was skipped ahead.
    split_left: u32,
    split_right: u32,
    /// A complete instruction ending with a zero may be longer than needed: it is
    /// shortened until it gets incomplete, to log its shortest form.
    backwards: bool,
    kind: Option<(u64, u64)>,
    /// Length and result of the last complete instruction of a backwards search.
    last_complete: Option<(usize, ExecResult)>,
    done: bool,
    mode_prefix: Vec<u8>,
    prefix_range: RangeInclusive<usize>,
    /// Leading bytes the completion rate is computed on, and its number of decimals.
    precision: usize,
    /// Their values at 0% and at 100%.
    completion: (u64, u64),
    /// The list the search takes its entries from, shared by the workers. `None`: a fixed split.
    entries: Option<Arc<Entries>>,
    /// Number in the list of the entry being searched.
    entry_number: u64,
    /// That number is taken, and worker 0 has not told enough to know its entry.
    waiting: bool,
    /// What worker 0 runs before it takes entries when no list of prefixes was given.
    discovery: Option<Discovery>,
    /// What the discovery found, until the log has it.
    report: Option<String>,
}

impl Tunnel {
    /// A search of nothing: `new` and `from_entries` say where it starts.
    fn idle(cfg: &Config) -> Self {
        Self {
            buf: vec![0; cfg.insn_buf_size as usize],
            len: 0,
            marker: 0,
            root: 0,
            last_root: 0,
            previous_length: 0,
            split_left: 0,
            split_right: 0,
            backwards: false,
            kind: None,
            last_complete: None,
            done: true,
            mode_prefix: cfg.prefixes().to_vec(),
            prefix_range: cfg.min_prefix_count..=cfg.max_prefix_count,
            precision: cfg.completion_rate_precision as usize,
            completion: (0, 0),
            entries: None,
            entry_number: 0,
            waiting: false,
            discovery: None,
            report: None,
        }
    }

    /// Search from the instruction `start` to the last one starting with `end_first_byte`.
    pub fn new(start: &[u8], marker: usize, end_first_byte: u8, cfg: &Config) -> io::Result<Self> {
        let size = cfg.insn_buf_size as usize;
        if start.len() <= cfg.min_prefix_count || start.len() > size || marker >= size {
            return Err(io::Error::other(format!(
                "Tunnel: cannot start from {:?} with {} prefix(es) in a buffer of {size} bytes",
                hex(start),
                cfg.min_prefix_count
            )));
        }
        if end_first_byte < start[0] {
            return Err(io::Error::other(format!(
                "Tunnel: first byte {:#x} is after the last one, {end_first_byte:#x}",
                start[0]
            )));
        }
        let precision = cfg.completion_rate_precision as usize;
        // As in Python, 100% is where the last first byte begins. With a single first byte to
        // search, that is where the search starts, if not before: 100% is then where it ends.
        let mut last = leading(&[end_first_byte], precision);
        if start[0] == end_first_byte {
            last += leading(&[1], precision);
        }
        let mut tunnel = Self {
            completion: (leading(start, precision), last),
            len: start.len(),
            marker,
            last_root: end_first_byte,
            previous_length: start.len(),
            done: false,
            ..Self::idle(cfg)
        };
        tunnel.buf[..start.len()].copy_from_slice(start);
        Ok(tunnel)
    }

    /// Search the entries of the list one after the other, each time the next one no worker has taken.
    /// When the list waits for its prefixes, worker 0 finds them first.
    pub fn from_entries(cfg: &Config, entries: Arc<Entries>, worker: usize) -> Self {
        let discovery = (worker == 0 && entries.count().is_none()).then(|| Discovery::new(cfg, Arc::clone(&entries)));
        let mut tunnel = Self {
            entries: Some(entries),
            discovery,
            ..Self::idle(cfg)
        };
        if tunnel.discovery.is_none() {
            tunnel.take_entry();
        }
        tunnel
    }

    /// The search is over: with a list, that is one entry done, and the next one to search.
    fn next_search(&mut self) {
        if let Some(entries) = &self.entries {
            entries.finish();
        }
        self.take_entry();
    }

    /// Start on an entry of the list, with no previous result: the next one, or the one the
    /// worker has waited for. Nothing to run without a list, at the end of it, and while
    /// worker 0 has not told enough to know the entry.
    fn take_entry(&mut self) {
        self.done = true;
        let Some(entries) = &self.entries else { return };
        if !self.waiting {
            self.entry_number = entries.next.fetch_add(1, Ordering::Relaxed);
        }
        let entry = entries.get(self.entry_number, &mut self.buf);
        self.waiting = matches!(entry, Err(Discovered::NotYet | Discovered::Never(_)));
        let Ok(len) = entry else { return };
        self.done = false;
        self.buf[len..].fill(0);
        self.len = len;
        self.marker = len - 1;
        self.root = len - 1;
        self.last_root = self.buf[len - 1];
        self.previous_length = len;
        self.split_left = 0;
        self.split_right = 0;
        self.kind = None;
    }

    /// The fixed split, the search of the Python version: the part of the whole search space
    /// that `worker` gets out of `nb_workers`.
    pub fn for_worker(cfg: &Config, worker: usize, nb_workers: usize) -> io::Result<Self> {
        let mut start = vec![0; cfg.insn_buf_size as usize];
        if cfg.min_prefix_count != 0 {
            let prefix = *cfg
                .prefixes()
                .first()
                .ok_or_else(|| io::Error::other("Tunnel: prefixes asked for, none in the list"))?;
            start.iter_mut().take(cfg.min_prefix_count).for_each(|b| *b = prefix);
        }
        let (first, last) = partition(nb_workers, start[0], 0xFF)?[worker];
        // As in Python, the first worker starts from the whole buffer and the others from one byte.
        if worker == 0 {
            Self::new(&start, 0, last, cfg)
        } else {
            Self::new(&[first], 0, last, cfg)
        }
    }

    /// The instruction was incomplete: give it one more byte.
    fn need_more_bytes(&mut self) {
        self.len += 1;
        if self.len > self.buf.len() {
            // no room left: this path is a dead end, and the last one when nothing follows
            self.len = self.buf.len();
            if self.increment_last_byte() {
                self.len = self.marker + 1;
            }
        } else {
            self.buf[self.len - 1] = 0;
        }
    }

    fn update_marker(&mut self, new_length: usize, res: &ExecResult) {
        let kind = Some(res.kind());
        if (!res.is_invalid_opcode() && new_length != self.previous_length) || kind != self.kind {
            // new kind of result: move the marker to the end of the instruction, count similar results again
            self.marker = new_length - 1;
            self.previous_length = self.len;
            self.len = new_length;
            self.kind = kind;
            self.split_left = 0;
            self.split_right = 0;
        } else {
            // skip ahead 4 bits after SIMILAR_RESULTS instructions that look the same
            self.split_right += 1;
            if self.split_right >= SIMILAR_RESULTS {
                if self.split_left >= SIMILAR_RESULTS {
                    self.buf[self.marker] = 0xFF;
                } else {
                    self.split_left += 1;
                    self.buf[self.marker] |= 0x0F;
                }
            }
        }
    }

    /// Move to the next instruction. False when the search is over: `done`, or on the next entry.
    fn increment_last_byte(&mut self) -> bool {
        loop {
            // last_root is inclusive: stop only once that value itself is used up
            if self.marker == self.root && self.buf[self.root] >= self.last_root {
                self.next_search();
                return false;
            }
            if self.buf[self.marker] == 0xFF {
                // roll over, and move to the previous byte
                self.buf[self.marker] = 0;
                self.split_left = 0;
                self.split_right = 0;
                self.marker -= 1;
                self.len = self.marker + 1;
                continue;
            }
            self.buf[self.marker] += 1;
            // an entry has its prefixes, and the search does not go back to them
            if self.entries.is_some() {
                return true;
            }
            let prefix_count = self.buf[..self.marker]
                .iter()
                .take_while(|b| self.mode_prefix.contains(b))
                .count();
            if self.prefix_range.contains(&prefix_count) {
                return true;
            }
        }
    }

    /// Share of the search space covered so far, in percent: `None` while worker 0 is finding
    /// the prefixes, the list has no end yet.
    fn completion(&self) -> Option<f64> {
        if self.done {
            return Some(100.0);
        }
        if let Some(entries) = &self.entries {
            // the entries before this one, out of the whole list
            let count = entries.count()?;
            return Some(self.entry_number as f64 * 100.0 / count as f64);
        }
        let (first, last) = self.completion;
        let current = leading(&self.buf[..self.len], self.precision);
        Some((current as f64 - first as f64) * 100.0 / (last as f64 - first as f64))
    }
}

/// Value of the first `precision` bytes, big endian, zeros after the last one.
fn leading(bytes: &[u8], precision: usize) -> u64 {
    (0..precision).fold(0, |value, i| value << 8 | *bytes.get(i).unwrap_or(&0) as u64)
}

impl Fuzzer for Tunnel {
    fn current(&self) -> Option<&[u8]> {
        match &self.discovery {
            Some(discovery) => Some(discovery.current()),
            None => (!self.done).then_some(&self.buf[..self.len]),
        }
    }

    fn feedback(&mut self, res: &ExecResult, out: &mut CsvOutput) -> io::Result<()> {
        if let Some(discovery) = &mut self.discovery {
            self.report = discovery.feedback(res)?;
            if self.report.is_some() {
                // the list has its prefixes: the campaign starts
                self.discovery = None;
                self.take_entry();
            }
            return Ok(());
        }
        if res.is_interrupted() {
            return Ok(());
        }
        if res.reason == EXIT_EPT && res.qualification & EPT_EXECUTE != 0 {
            // incomplete instruction
            if !self.backwards {
                self.need_more_bytes();
            } else if let Some((len, last)) = self.last_complete.take() {
                // one byte too short: the last complete instruction was the shortest form
                out.log(&self.buf[..len], &last)?;
                // resume from it
                self.len = len;
                self.backwards = false;
                self.update_marker(len, &last);
                self.increment_last_byte();
                // as in Python, the end of the range is not checked on this path
                return Ok(());
            }
        } else {
            // complete instruction
            let len = self.len;
            if len > self.root + 1 && self.buf[len - 1] == 0 && len as u32 != res.insn_length {
                // the CPU did not use the whole of it: retry one byte shorter
                self.backwards = true;
                self.last_complete = Some((len, res.clone()));
                self.len = len - 1;
                return Ok(());
            }
            self.backwards = false;
            out.log(&self.buf[..len], res)?;
            self.update_marker(len, res);
            self.increment_last_byte();
        }
        // no strict equality: the search skips a few bytes ahead sometimes (see update_marker)
        if self.buf[self.root] > self.last_root {
            self.next_search();
        }
        Ok(())
    }

    fn range_str(&self) -> String {
        match &self.entries {
            Some(_) if self.discovery.is_some() => "prefix discovery, then the entries".to_string(),
            Some(entries) => match entries.count() {
                Some(count) => format!("{count} entries"),
                None => "entries, while worker 0 finds the prefixes".to_string(),
            },
            None => format!("[0x{}-0x{:02x}]", hex(&self.buf[..self.len]), self.last_root),
        }
    }

    fn waiting(&self) -> Option<&'static str> {
        self.waiting.then_some("the prefix discovery of worker 0")
    }

    fn wait(&mut self, stop: &AtomicBool) -> io::Result<()> {
        if let (true, Some(entries)) = (self.waiting, &self.entries) {
            entries.wait(self.entry_number, stop)?;
            self.take_entry();
        }
        Ok(())
    }

    fn marker(&self) -> Option<usize> {
        Some(self.marker)
    }

    fn entry(&self) -> Option<&[u8]> {
        // its prefixes and its opcode
        (self.entries.is_some() && !self.done).then(|| &self.buf[..=self.root])
    }

    fn report(&mut self) -> Option<String> {
        self.report.take()
    }

    /// The instruction with its marker byte highlighted, and the completion rate: `00 [c0] 00  | 0.2930%`.
    fn progress(&self) -> String {
        if let Some(discovery) = &self.discovery {
            return format!("{:<44} | prefix discovery", hex_spaced(discovery.current()));
        }
        let text = hex_spaced(&self.buf[..self.len]);
        // during a backwards search the marker can be after the end of the instruction
        let stop = (self.marker * 3).min(text.len());
        let end = (stop + 2).min(text.len());
        let width = self.buf.len() * 3 - 1;
        let filler = " ".repeat(width.saturating_sub(text.len()) + 2);
        let rate = match self.completion() {
            Some(rate) => format!("{rate:.*}", self.precision),
            None => "?".to_string(),
        };
        format!(
            "{}[{}]{}{filler} | {rate}%",
            &text[..stop],
            &text[stop..end],
            &text[end..]
        )
    }
}

/// The tests of tests/unit/test_tunnel.py and tests/unit/test_partition.py of the Python version,
/// under the same names. Those of the entries, and a few more, have no counterpart there.
#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::{env, fs, process};

    use clap::Parser;

    use super::*;
    use crate::config::PrefixList;
    use crate::result::{EXIT_MTF, INTR_TYPE_HW_EXC, INTR_VALID, VECTOR_INVALID_OPCODE};

    struct Run {
        tunnel: Tunnel,
        out: CsvOutput,
        dir: PathBuf,
    }

    fn config() -> Config {
        Config::parse_from(["vmsifter"])
    }

    fn run(test: &str, tunnel: Tunnel) -> Run {
        let dir = env::temp_dir().join(format!("vmsifter-test-tunnel-{test}-{}", process::id()));
        fs::create_dir_all(&dir).unwrap();
        Run {
            tunnel,
            out: CsvOutput::create(&dir, 0).unwrap(),
            dir,
        }
    }

    impl Run {
        /// Give the result of the current instruction, get the next one.
        fn send(&mut self, res: &ExecResult) -> Option<Vec<u8>> {
            self.tunnel.feedback(res, &mut self.out).unwrap();
            self.tunnel.current().map(<[u8]>::to_vec)
        }

        /// The instructions logged, valid and invalid.
        fn logged(mut self) -> (Vec<String>, Vec<String>) {
            self.out.flush().unwrap();
            let insns = |name: &str| {
                let csv = fs::read_to_string(self.dir.join(name)).unwrap();
                csv.lines()
                    .skip(1)
                    .map(|row| row.split(',').next().unwrap().to_string())
                    .collect()
            };
            let logged = (insns("results_0.csv"), insns("invalid_instructions_0.csv"));
            fs::remove_dir_all(&self.dir).unwrap();
            logged
        }
    }

    fn mtf(insn_length: u32) -> ExecResult {
        ExecResult {
            reason: EXIT_MTF,
            insn_length,
            ..Default::default()
        }
    }

    fn incomplete() -> ExecResult {
        ExecResult {
            reason: EXIT_EPT,
            qualification: EPT_EXECUTE,
            ..Default::default()
        }
    }

    fn invalid_opcode() -> ExecResult {
        ExecResult {
            intr_info: INTR_VALID | INTR_TYPE_HW_EXC << 8 | VECTOR_INVALID_OPCODE,
            ..Default::default()
        }
    }

    #[test]
    fn incomplete_last_instruction_of_a_full_buffer_ends_the_search() {
        let mut cfg = config();
        cfg.insn_buf_size = 1;
        let mut run = run("full-buffer-end", Tunnel::new(&[0xFE], 0, 0xFF, &cfg).unwrap());
        assert_eq!(run.send(&incomplete()), Some(vec![0xFF]));
        // no room for one more byte, and nothing after 0xff
        assert_eq!(run.send(&incomplete()), None);
        // what the log says once it is over
        assert_eq!(run.tunnel.completion(), Some(100.0));
        fs::remove_dir_all(run.dir).unwrap();
    }

    #[test]
    fn tunnel_retry() {
        let mut run = run("retry", Tunnel::new(&[0], 0, 0xFF, &config()).unwrap());
        let failed = run.tunnel.current().unwrap().to_vec();
        let interrupted = ExecResult {
            reason: 1,
            ..Default::default()
        };
        assert_eq!(run.send(&interrupted), Some(failed));
        assert_eq!(run.logged(), (vec![], vec![]));
    }

    #[test]
    fn default_tunnel_first_insn_is_one_byte_0x0() {
        let tunnel = Tunnel::new(&[0], 0, 0xFF, &config()).unwrap();
        assert_eq!(tunnel.current(), Some(&[0u8][..]));
        assert_eq!(tunnel.range_str(), "[0x00-0xff]");
    }

    #[test]
    fn first_insn_is_same_as_init_value() {
        let init = [0x04, 0x05, 0xFF, 0x0A, 0x22];
        assert_eq!(
            Tunnel::new(&init, 0, 0xFF, &config()).unwrap().current(),
            Some(&init[..])
        );
    }

    #[test]
    fn pagefault_next_insn() {
        let mut run = run("pagefault", Tunnel::new(&[0], 0, 0xFF, &config()).unwrap());
        assert_eq!(run.send(&incomplete()), Some(vec![0, 0]));
        assert_eq!(run.logged(), (vec![], vec![]));
    }

    #[test]
    fn same_length_increment_last_byte() {
        let mut run = run("increment", Tunnel::new(&[0], 0, 0xFF, &config()).unwrap());
        assert_eq!(run.send(&mtf(0)), Some(vec![1]));
        assert_eq!(run.logged().0, ["00"]);
    }

    #[test]
    fn rollover_previous_byte() {
        let mut run = run("rollover", Tunnel::new(&[0x04, 0xFF], 1, 0xFF, &config()).unwrap());
        assert_eq!(run.send(&mtf(0)), Some(vec![0x05]));
        assert_eq!(run.tunnel.marker, 0);
    }

    #[test]
    fn rollover_multiple_bytes() {
        let mut run = run(
            "rollover-multiple",
            Tunnel::new(&[0x04, 0x05, 0xFF, 0xFF, 0xFF], 4, 0xFF, &config()).unwrap(),
        );
        assert_eq!(run.send(&mtf(0)), Some(vec![0x04, 0x06]));
        assert_eq!(run.tunnel.marker, 1);
    }

    #[test]
    fn need_more_bytes_max_insn_size() {
        let mut init = [0; 15];
        init[0] = 0x06;
        let mut run = run("max-size", Tunnel::new(&init, 0, 0xFF, &config()).unwrap());
        assert_eq!(run.send(&incomplete()), Some(vec![0x07]));
    }

    #[test]
    fn fuzzing_complete() {
        for nb_parts in [1, 3, 8, 64] {
            for (_, end) in partition(nb_parts, 0, 0xFF).unwrap() {
                let mut run = run(
                    &format!("complete-{nb_parts}-{end}"),
                    Tunnel::new(&[end], 0, end, &config()).unwrap(),
                );
                // APIC access
                assert_eq!(
                    run.send(&ExecResult {
                        reason: 44,
                        insn_length: 1,
                        ..Default::default()
                    }),
                    None
                );
                // the last instruction is logged before the search ends
                assert_eq!(run.logged().0, [format!("{end:02x}")]);
            }
        }
    }

    #[test]
    fn min_prefix() {
        for mode in ["32", "64"] {
            let cfg = Config::parse_from([
                "vmsifter",
                "--exec-mode",
                mode,
                "--min-prefix-count",
                "1",
                "--max-prefix-count",
                "5",
            ]);
            let prefixes = cfg.prefixes();
            let mut run = run(&format!("prefix-{mode}"), Tunnel::for_worker(&cfg, 0, 1).unwrap());
            // 15 bytes starting with the first prefix
            let mut next = run.tunnel.current().map(<[u8]>::to_vec);
            assert_eq!(
                next.as_ref().map(|insn| (insn.len(), insn[0], insn[1])),
                Some((15, 0x26, 0))
            );
            while let Some(insn) = next {
                let count = insn.iter().take_while(|b| prefixes.contains(b)).count();
                // prefixes alone are incomplete, one more byte makes an instruction
                next = run.send(&if count == insn.len() {
                    incomplete()
                } else {
                    mtf(count as u32 + 1)
                });
            }
            let (valid, _) = run.logged();
            assert!(
                valid.len() > 10 && valid.iter().all(|insn| insn.starts_with("26")),
                "{valid:?}"
            );
        }
    }

    #[test]
    fn backward_search() {
        let mut run = run(
            "backward",
            Tunnel::new(&[0x00, 0xC0, 0x00, 0x00, 0x00, 0x00], 1, 0xFF, &config()).unwrap(),
        );
        // the CPU used 2 bytes: one byte less each time, down to these 2
        assert_eq!(run.send(&mtf(2)), Some(vec![0x00, 0xC0, 0x00, 0x00, 0x00]));
        assert_eq!(run.send(&mtf(2)), Some(vec![0x00, 0xC0, 0x00, 0x00]));
        assert_eq!(run.send(&mtf(2)), Some(vec![0x00, 0xC0, 0x00]));
        assert_eq!(run.send(&mtf(2)), Some(vec![0x00, 0xC0]));
        // the shortest form is logged, and the search goes on from it
        assert_eq!(run.send(&mtf(2)), Some(vec![0x00, 0xC1]));
        assert_eq!(run.logged().0, ["00c0"]);
    }

    /// Not in test_tunnel.py: a backwards search ended by an incomplete instruction.
    #[test]
    fn backward_search_stops_on_incomplete() {
        let mut run = run(
            "backward-incomplete",
            Tunnel::new(&[0x0F, 0x00, 0x00], 2, 0xFF, &config()).unwrap(),
        );
        assert_eq!(run.send(&invalid_opcode()), Some(vec![0x0F, 0x00]));
        // too short: the 3 bytes were needed, they are logged with their own result
        assert_eq!(run.send(&incomplete()), Some(vec![0x0F, 0x00, 0x01]));
        assert_eq!(run.logged(), (vec![], vec!["0f0000".to_string()]));
    }

    /// Not in test_tunnel.py: after 10 results that look the same, the low then the high 4 bits are skipped.
    #[test]
    fn similar_results_are_skipped() {
        let mut run = run("skip", Tunnel::new(&[0x10, 0x00], 1, 0xFF, &config()).unwrap());
        let mut sent = vec![];
        while let Some(insn) = run.send(&mtf(2)).filter(|insn| insn[0] == 0x10) {
            sent.push(insn[1]);
        }
        let expected: Vec<u8> = (0x01..=0x0A).chain((1..=10).map(|high| high << 4)).collect();
        assert_eq!(sent, expected);
    }

    #[test]
    fn progress_shows_the_marker_and_the_completion_rate() {
        let mut tunnel = Tunnel::new(&[0x00, 0xC0, 0x00], 1, 0xFF, &config()).unwrap();
        // (0x40c00000 - 0x00c00000) / (0xff000000 - 0x00c00000)
        tunnel.buf[0] = 0x40;
        assert_eq!(tunnel.progress(), format!("40 [c0] 00{} | 25.1721%", " ".repeat(38)));
    }

    /// More than 128 workers: some get a single first byte to search.
    #[test]
    fn completion_rate_of_a_single_first_byte() {
        let cfg = config();
        let mut run = run("single-first-byte", Tunnel::for_worker(&cfg, 255, 256).unwrap());
        assert_eq!(run.tunnel.completion(), Some(0.0));
        run.tunnel.buf[1] = 0x80;
        run.tunnel.len = 2;
        assert_eq!(run.tunnel.completion(), Some(50.0));
        run.tunnel.len = 1;
        assert_eq!(run.send(&mtf(1)), None);
        assert_eq!(run.tunnel.completion(), Some(100.0));
        fs::remove_dir_all(run.dir).unwrap();

        // started further in its only first byte
        let mut tunnel = Tunnel::new(&[0x10, 0x80], 1, 0x10, &cfg).unwrap();
        assert_eq!(tunnel.completion(), Some(0.0));
        tunnel.buf[1] = 0xC0;
        assert_eq!(tunnel.completion(), Some(50.0));
    }

    fn entry(entries: &Entries, n: u64) -> Vec<u8> {
        let mut buf = [0; 15];
        let len = entries.get(n, &mut buf).unwrap();
        buf[..len].to_vec()
    }

    /// The opcodes behind a chain, 32-bit: 245 first bytes, 766 opcodes behind `0f` instead
    /// of it, 256 behind each of the 12 other escapes.
    const OPCODES: u64 = 245 + 765 + 12 * 255;

    /// The list of issue #10, 32-bit: `00 01 ... 25 27 ... ff | 26 00 26 01 ... 26 ff | 2e 00 ... | 26 26 00 ...`,
    /// where an escape is each of the opcodes behind it: `0e | 0f 00 ... 0f 37 | 0f 38 00 ... 0f 38 ff | 0f 39 ...`
    #[test]
    fn entries_are_computed_from_their_number() {
        // no prefix unless asked for
        assert_eq!(Entries::new(&config()).unwrap().count(), Some(OPCODES));
        let up_to = |max: &str| Entries::new(&Config::parse_from(["vmsifter", "--max-prefix-count", max])).unwrap();
        assert_eq!(up_to("1").count(), Some(12 * OPCODES));
        let entries = up_to("2");
        assert_eq!(entries.count(), Some(133 * OPCODES));
        for (n, expected) in [
            (0, &[0x00][..]),
            (0x0E, &[0x0E]),
            (0x0F, &[0x0F, 0x00]),
            (0x0F + 0x37, &[0x0F, 0x37]),
            (0x0F + 0x38, &[0x0F, 0x38, 0x00]),
            (0x0F + 0x38 + 255, &[0x0F, 0x38, 0xFF]),
            (0x0F + 0x38 + 256, &[0x0F, 0x39]),
            (0x0F + 0x39 + 256, &[0x0F, 0x3A, 0x00]),
            (0x0F + 0x39 + 512, &[0x0F, 0x3B]),
            (0x0F + 765, &[0x0F, 0xFF]),
            (0x10 + 765, &[0x10]),
            (0x25 + 765, &[0x25]),
            (0x26 + 765, &[0x27]),
            (OPCODES - 2, &[0xFE]),
            (OPCODES - 1, &[0xFF]),
            (OPCODES, &[0x26, 0x00]),
            (OPCODES + 1, &[0x26, 0x01]),
            (2 * OPCODES - 1, &[0x26, 0xFF]),
            (2 * OPCODES, &[0x2E, 0x00]),
            (12 * OPCODES - 1, &[0xF3, 0xFF]),
            (12 * OPCODES, &[0x26, 0x26, 0x00]),
            (13 * OPCODES, &[0x26, 0x2E, 0x00]),
            (13 * OPCODES + 0x0F + 0x38, &[0x26, 0x2E, 0x0F, 0x38, 0x00]),
            (133 * OPCODES - 1, &[0xF3, 0xF3, 0xFF]),
        ] {
            assert_eq!(entry(&entries, n), expected, "entry {n}");
        }
        // the x87, VEX: the byte behind them
        let entries = Entries::new(&config()).unwrap();
        let d8 = 0xD8 - 8 + 765 + 4 * 255;
        assert_eq!(entry(&entries, d8 - 1), [0xD7]);
        assert_eq!(entry(&entries, d8), [0xD8, 0x00]);
        assert_eq!(entry(&entries, d8 + 256), [0xD9, 0x00]);
    }

    /// An opcode is not cut further than the buffer goes behind the longest chains.
    #[test]
    fn escapes_fit_in_the_buffer() {
        let sized = |size: &str, max: &str| {
            let args = ["vmsifter", "--insn-buf-size", size, "--max-prefix-count", max];
            Entries::new(&Config::parse_from(args)).unwrap()
        };
        let entries = sized("1", "0");
        assert_eq!(entries.count(), Some(245));
        assert_eq!(entry(&entries, 0x0F), [0x0F]);
        // 2 bytes behind the chains of 1: nothing behind 0f 38, and the same without a chain
        let entries = sized("3", "1");
        assert_eq!(entries.count(), Some(12 * (245 + 13 * 255)));
        assert_eq!(entry(&entries, 0x0F + 0x38), [0x0F, 0x38]);
        assert_eq!(entry(&entries, 0x0F + 0x39), [0x0F, 0x39]);
        assert_eq!(entry(&entries, 245 + 13 * 255 + 0x0F), [0x26, 0x0F, 0x00]);
    }

    /// The list does not depend on how the prefixes were given: unsorted, or one of them twice.
    #[test]
    fn entries_sort_their_prefixes() {
        let mut cfg = Config::parse_from(["vmsifter", "--max-prefix-count", "1"]);
        cfg.prefix = Some(PrefixList(vec![0x66, 0x26, 0x66]));
        let entries = Entries::new(&cfg).unwrap();
        // 9 more first bytes than with the 11 prefixes, alone and behind each of the 2 prefixes
        assert_eq!(entries.count(), Some(3 * (OPCODES + 9)));
        assert_eq!(entry(&entries, OPCODES + 9), [0x26, 0x00]);
        assert_eq!(entry(&entries, 2 * (OPCODES + 9)), [0x66, 0x00]);
    }

    #[test]
    fn a_prefix_alone_is_never_an_entry() {
        for args in [
            &["--max-prefix-count", "2"][..],
            &["--min-prefix-count", "1", "--max-prefix-count", "2"],
            &[
                "--min-prefix-count",
                "2",
                "--max-prefix-count",
                "3",
                "--prefix",
                "[240, 102]",
            ],
        ] {
            let cfg = Config::parse_from([&["vmsifter"], args].concat());
            let entries = Entries::new(&cfg).unwrap();
            let mut previous = (0, vec![]);
            for n in 0..entries.count().unwrap() {
                let entry = entry(&entries, n);
                // behind the chain, an opcode: 1 to 3 bytes, the first one not a prefix
                let chain = entry.iter().take_while(|byte| cfg.prefixes().contains(byte)).count();
                assert!((1..=3).contains(&(entry.len() - chain)), "{entry:x?}");
                assert!(
                    (cfg.min_prefix_count..=cfg.max_prefix_count).contains(&chain),
                    "{entry:x?}"
                );
                // shorter chains first, then in the order of the bytes: no entry comes twice
                let order = (chain, entry);
                assert!(previous < order, "{previous:x?} before {order:x?}");
                previous = order;
            }
        }
        // no chain, or no opcode, to make an entry of
        for args in [
            &["--min-prefix-count", "1", "--max-prefix-count", "1", "--prefix", "[]"][..],
            &["--min-prefix-count", "2", "--max-prefix-count", "1"],
            &[
                "--min-prefix-count",
                "3",
                "--max-prefix-count",
                "3",
                "--insn-buf-size",
                "3",
            ],
        ] {
            assert!(Entries::new(&Config::parse_from([&["vmsifter"], args].concat())).is_err());
        }
    }

    /// The list of `cfg`, its first `taken` entries taken already.
    fn list(cfg: &Config, taken: u64) -> Arc<Entries> {
        let entries = Entries::new(cfg).unwrap();
        entries.next.store(taken, Ordering::Relaxed);
        Arc::new(entries)
    }

    fn from_entries(test: &str, cfg: &Config, entries: &Arc<Entries>) -> Run {
        run(test, Tunnel::from_entries(cfg, Arc::clone(entries), 0))
    }

    /// Each entry is searched as the first one is: nothing is kept of the results of the previous one.
    #[test]
    fn one_search_per_entry() {
        let mut run = from_entries("entry-search", &config(), &list(&config(), 0));
        // the bytes tried after an opcode when they all give the same result: 10 of them, then 4 bits skipped
        let second: Vec<u8> = (0x00..=0x0A).chain((1..=10).map(|high| high << 4)).collect();
        for opcode in 0..3 {
            assert_eq!(run.tunnel.current(), Some(&[opcode][..]));
            let mut next = run.send(&incomplete());
            for &byte in &second {
                assert_eq!(next, Some(vec![opcode, byte]));
                next = run.send(&mtf(2));
            }
        }
        fs::remove_dir_all(run.dir).unwrap();
    }

    /// Behind prefixes, the search does not go back before the opcode: not to try the next
    /// prefix, not to find a shorter form.
    #[test]
    fn an_entry_is_over_when_its_opcode_would_change() {
        let cfg = Config::parse_from(["vmsifter", "--min-prefix-count", "1", "--max-prefix-count", "1"]);
        let entries = list(&cfg, 0);
        let mut run = from_entries("entry-end", &cfg, &entries);
        let mut sent = vec![];
        let mut next = run.tunnel.current().map(<[u8]>::to_vec);
        while let Some(insn) = next {
            sent.push(hex(&insn));
            // complete, and the CPU does not say how long it is
            next = run.send(&mtf(0));
        }
        // each entry, once
        let expected: Vec<String> = (0..11 * OPCODES).map(|n| hex(&entry(&entries, n))).collect();
        assert_eq!(sent, expected);
        assert_eq!(run.tunnel.completion(), Some(100.0));
        assert_eq!(Some(entries.done()), entries.count());
        assert_eq!(run.logged().0, expected);
    }

    #[test]
    fn workers_take_their_entries_from_one_list() {
        let cfg = config();
        let entries = list(&cfg, 0);
        let mut first = from_entries("entry-list-0", &cfg, &entries);
        let mut second = from_entries("entry-list-1", &cfg, &entries);
        assert_eq!(first.tunnel.current(), Some(&[0x00][..]));
        assert_eq!(second.tunnel.current(), Some(&[0x01][..]));
        // taken, not done
        assert_eq!(entries.done(), 0);
        assert_eq!(second.send(&mtf(1)), Some(vec![0x02]));
        assert_eq!(first.send(&mtf(1)), Some(vec![0x03]));
        assert_eq!(entries.done(), 2);
        // how far in the list
        assert_eq!(first.tunnel.completion(), Some(300.0 / OPCODES as f64));
        fs::remove_dir_all(first.dir).unwrap();
        fs::remove_dir_all(second.dir).unwrap();

        // 2 entries, fe and ff, for 3 workers: nothing left for the last one
        let prefixes = format!("{:?}", (0x00..=0xFDu8).collect::<Vec<_>>());
        let cfg = Config::parse_from(["vmsifter", "--prefix", &prefixes]);
        let entries = list(&cfg, 0);
        let currents: Vec<_> = (0..3)
            .map(|_| {
                let tunnel = Tunnel::from_entries(&cfg, Arc::clone(&entries), 0);
                (tunnel.current().map(<[u8]>::to_vec), tunnel.completion())
            })
            .collect();
        assert_eq!(
            currents,
            [
                (Some(vec![0xFE]), Some(0.0)),
                (Some(vec![0xFF]), Some(50.0)),
                (None, Some(100.0))
            ]
        );
        // asking past the end of the list finishes no entry
        assert_eq!(entries.done(), 0);
    }

    /// What the live view shows of a worker: its entry, whatever is searched behind the opcode.
    #[test]
    fn entry_being_searched() {
        let cfg = Config::parse_from(["vmsifter", "--max-prefix-count", "1"]);
        let mut run = from_entries("entry-shown", &cfg, &list(&cfg, OPCODES + 1));
        assert_eq!(run.tunnel.entry(), Some(&[0x26, 0x01][..]));
        assert_eq!(run.send(&incomplete()), Some(vec![0x26, 0x01, 0x00]));
        assert_eq!(run.tunnel.entry(), Some(&[0x26, 0x01][..]));
        fs::remove_dir_all(run.dir).unwrap();

        // nothing left in the list
        let over = Tunnel::from_entries(&cfg, list(&cfg, 12 * OPCODES), 0);
        assert_eq!(over.entry(), None);
        // a fixed split has no entries
        assert_eq!(Tunnel::for_worker(&cfg, 0, 1).unwrap().entry(), None);
    }

    #[test]
    fn partition_one_part() {
        assert_eq!(partition(1, 0, 0xFF).unwrap(), [(0x00, 0xFF)]);
        assert_eq!(partition(2, 0, 0xFF).unwrap(), [(0x00, 0x7F), (0x80, 0xFF)]);
        assert_eq!(
            partition(3, 0, 0xFF).unwrap(),
            [(0x00, 0x54), (0x55, 0xA9), (0xAA, 0xFF)]
        );
    }

    #[test]
    fn partition_is_balanced() {
        for nb_parts in [7, 48, 96, 128, 255, 256] {
            let ranges = partition(nb_parts, 0, 0xFF).unwrap();
            let sizes: Vec<usize> = ranges
                .iter()
                .map(|&(first, last)| last as usize - first as usize + 1)
                .collect();
            assert_eq!(ranges.len(), nb_parts);
            // the whole space is covered, without overlap
            assert_eq!(sizes.iter().sum::<usize>(), 256);
            assert!(ranges.windows(2).all(|w| w[0].1 + 1 == w[1].0));
            // no worker gets more than one extra first byte
            assert!(sizes.iter().max().unwrap() - sizes.iter().min().unwrap() <= 1);
        }
    }

    #[test]
    fn partition_rejects_impossible_split() {
        for nb_parts in [0, 257] {
            let err = partition(nb_parts, 0, 0xFF).unwrap_err().to_string();
            assert!(err.contains(&nb_parts.to_string()), "{err}");
        }
    }
}
