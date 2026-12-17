// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

//! Drizzler: tests of many instructions, each assembled and run as one buffer.
//!
//! Port of vmsifter/fuzzer/drizzler.py, kept draw for draw: from the same seed it
//! generates the same tests, and the same assembler (keystone) gives the same bytes.
//!
//! A seed gives a generation of tests: up to 512 random instructions, and the tested
//! instructions, alone then behind each prefix. A test is the random instructions
//! followed by one tested instruction. It runs 6 times: as it is, with an lfence
//! after each instruction, with each memory operand flushed first; then the same
//! three with tested instructions injected between the random ones.

use std::sync::Once;
use std::{io, mem};

use hexpatch_keystone::{Arch, Keystone, Mode};

use super::Fuzzer;
use crate::config::Config;
use crate::output::CsvOutput;
use crate::result::ExecResult;

mod mt19937;
use mt19937::Mt19937;

// RSP and RBP are left out
const REGS8: [&str; 18] = [
    "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b",
    "r15b",
];
const REGS8_HIGH: [&str; 4] = ["ah", "bh", "ch", "dh"];
/// The registers needing a REX prefix: a high byte register cannot be encoded with them.
#[rustfmt::skip]
const REGS_REX: [&str; 34] = [
    "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b", "dil", "sil",
    "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];
const REGS16: [&str; 14] = [
    "ax", "bx", "cx", "dx", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
];
const REGS32: [&str; 14] = [
    "eax", "ebx", "ecx", "edx", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
];
const REGS64: [&str; 14] = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];
/// By width: 8, 16, 32, 64 bits.
const REGS: [&[&str]; 4] = [&REGS8, &REGS16, &REGS32, &REGS64];
const WORDSIZES: [&str; 4] = ["BYTE", "WORD", "DWORD", "QWORD"];
/// Data size, repne, rep, and every REX.
const PREFIXES: [&str; 19] = [
    "66", "f2", "f3", "40", "41", "42", "43", "44", "45", "46", "47", "48", "49", "4a", "4b", "4c", "4d", "4e", "4f",
];
const MAX_CHAINED_PREFIXES: u32 = 8;
/// Instructions injected in the tests of a generation, all together.
const MAX_INJECTED_INSTRS: u32 = 6;
/// Percent, at each place an instruction can be injected.
const INJECTION_CHANCE: u64 = 1;
/// Instructions to inject from, in aggressive mode.
const MAX_INJECT_TESTS: usize = 160;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Class {
    Regs,
    Imm,
    /// Memory at a fixed address.
    Mem,
    /// Memory at a register plus an offset.
    Rm,
}

/// A class of operand, and its width as an index: 8, 16, 32, 64 bits.
type Kind = (Class, usize);

/// What an operand can be: for each class, whether each width is allowed.
#[derive(Clone, Copy)]
struct Operand {
    regs: [bool; 4],
    imm: [bool; 4],
    mem: [bool; 4],
    rm: [bool; 4],
}

const NONE: [bool; 4] = [false; 4];
const ALL: [bool; 4] = [true; 4];
const NO_OPERAND: Operand = Operand {
    regs: NONE,
    imm: NONE,
    mem: NONE,
    rm: NONE,
};
const REGS_OR_RM: Operand = Operand {
    regs: ALL,
    rm: ALL,
    ..NO_OPERAND
};

impl Operand {
    /// The kinds allowed, in the order Python draws from: by class, the widest first.
    fn kinds(self) -> impl Iterator<Item = Kind> {
        [
            (Class::Regs, self.regs),
            (Class::Imm, self.imm),
            (Class::Mem, self.mem),
            (Class::Rm, self.rm),
        ]
        .into_iter()
        .flat_map(|(class, widths)| (0..4).rev().filter(move |&w| widths[w]).map(move |w| (class, w)))
    }

    fn random_kind(self, rng: &mut Mt19937) -> Kind {
        let index = rng.randint(0, self.kinds().count() as u64 - 1);
        self.kinds().nth(index as usize).unwrap()
    }
}

fn pick<'a, T>(rng: &mut Mt19937, list: &'a [T]) -> &'a T {
    &list[rng.randint(0, list.len() as u64 - 1) as usize]
}

/// A register, a positive immediate, or memory in the 2048 bytes at 0xb000.
fn random_operand(rng: &mut Mt19937, (class, width): Kind) -> String {
    let last_offset = 2048 - (1 << width);
    match class {
        Class::Regs => pick(rng, REGS[width]).to_string(),
        Class::Imm => format!("{:#x}", rng.randint(0, (1 << ((8 << width) - 1)) - 1)),
        Class::Mem => format!("[0xb000 + {}]", rng.randint(0, last_offset)),
        Class::Rm => {
            let offset = rng.randint(0, last_offset);
            format!("{} PTR [{} + {offset}]", WORDSIZES[width], pick(rng, &REGS64))
        }
    }
}

/// Whether an instruction can have these two operands: Python's buildValidOperandCombinations().
fn valid((class1, width1): Kind, (class2, width2): Kind) -> bool {
    width1 == width2
        // Python lists "mem16regs16" where it looks for "mem16:regs16", and so on for 32 and 64 bits
        && (class1 != Class::Mem || width1 == 0)
        && match class2 {
            Class::Regs => true,
            // only mov takes a 64-bit immediate, to a register
            Class::Imm if width2 == 3 => class1 == Class::Regs,
            Class::Imm => class1 != Class::Imm,
            Class::Mem | Class::Rm => class1 == Class::Regs || class1 == Class::Imm,
        }
}

/// Operands keystone cannot encode together: a high byte register with what needs a REX prefix,
/// or with any register based memory.
fn corner_case((class1, value1): (Class, &str), (class2, value2): (Class, &str)) -> bool {
    let (high1, high2) = (REGS8_HIGH.contains(&value1), REGS8_HIGH.contains(&value2));
    (REGS_REX.contains(&value1) && high2)
        || (REGS_REX.contains(&value2) && high1)
        || (high1 && class2 == Class::Rm)
        || (high2 && class1 == Class::Rm)
}

/// `pfx`, then the instruction with random operands: Python's getCanonical().
/// Before them, what points the registers of its memory operands to 0xb000.
fn canonical(rng: &mut Mt19937, pfx: &str, mnemonic: &str, oper1: Option<Operand>, oper2: Option<Operand>) -> String {
    let mut prep = String::new();
    let mut prepare = |(class, _): Kind, value: &str| {
        if class == Class::Rm {
            // "BYTE PTR [rax + 12]"
            let reg = value.split(' ').nth(2).unwrap().trim_matches('[');
            prep += &format!("mov {reg}, 0xb000; ");
        }
    };
    let mut operands = String::new();
    if let Some(oper1) = oper1 {
        let kind1 = oper1.random_kind(rng);
        let value1 = random_operand(rng, kind1);
        prepare(kind1, &value1);
        operands = format!(" {value1}");
        if let Some(oper2) = oper2 {
            let (kind2, value2) = loop {
                let kind2 = oper2.random_kind(rng);
                if valid(kind1, kind2) {
                    let value2 = random_operand(rng, kind2);
                    if !corner_case((kind1.0, &value1), (kind2.0, &value2)) {
                        break (kind2, value2);
                    }
                }
            };
            prepare(kind2, &value2);
            operands += &format!(", {value2}");
        }
    }
    format!("{prep}{pfx}{mnemonic}{operands}; ")
}

/// Instructions taking the same operands.
struct Group {
    mnemonics: &'static [&'static str],
    oper1: Option<Operand>,
    oper2: Option<Operand>,
}

/// What the random instructions are made from.
const GROUPS: [Group; 6] = [
    Group {
        mnemonics: &["add", "sub"],
        oper1: Some(REGS_OR_RM),
        oper2: Some(Operand {
            imm: [true, true, true, false],
            ..REGS_OR_RM
        }),
    },
    // mov takes 64-bit immediates
    Group {
        mnemonics: &["mov"],
        oper1: Some(REGS_OR_RM),
        oper2: Some(Operand { imm: ALL, ..REGS_OR_RM }),
    },
    Group {
        mnemonics: &["div", "mul"],
        oper1: Some(Operand { rm: ALL, ..NO_OPERAND }),
        oper2: None,
    },
    Group {
        mnemonics: &["inc", "dec"],
        oper1: Some(REGS_OR_RM),
        oper2: None,
    },
    Group {
        mnemonics: &[
            "nop",
            "db 0x66; nop",
            "nop DWORD PTR [eax]",
            "nop DWORD PTR [eax + 0x0]",
            "nop DWORD PTR [eax + eax + 0x0]",
            "db 0x66; nop DWORD PTR [eax + eax + 0x0]",
            "nop DWORD PTR [eax + 0x0]",
            "nop DWORD PTR [eax + eax + 0x0]",
            "db 0x66; nop DWORD PTR [eax + eax + 0x0]",
        ],
        oper1: None,
        oper2: None,
    },
    Group {
        mnemonics: &["clflush"],
        oper1: Some(Operand {
            mem: [true, false, false, false],
            ..NO_OPERAND
        }),
        oper2: None,
    },
];

/// A tested instruction.
struct Target {
    mnemonic: &'static str,
    oper1: Option<Operand>,
    oper2: Option<Operand>,
    /// Needs RCX, RDI and RSI set before it.
    movsb: bool,
}

const WIDER_THAN_8: [bool; 4] = [false, true, true, true];
const TARGETS: [Target; 2] = [
    Target {
        mnemonic: "lzcnt",
        oper1: Some(Operand {
            regs: WIDER_THAN_8,
            ..NO_OPERAND
        }),
        oper2: Some(Operand {
            regs: WIDER_THAN_8,
            mem: WIDER_THAN_8,
            rm: WIDER_THAN_8,
            ..NO_OPERAND
        }),
        movsb: false,
    },
    Target {
        mnemonic: "movsb",
        oper1: None,
        oper2: None,
        movsb: true,
    },
];

impl Target {
    /// `test`, after what the instruction needs to be set: Python's prepareMOVSB().
    fn prepared(&self, rng: &mut Mt19937, test: String) -> String {
        if !self.movsb {
            return test;
        }
        let idx1 = rng.randint(0, 2047);
        let idx2 = rng.randint(0, 2047);
        let idx3 = rng.randint(0, 128);
        format!("mov rcx, {idx3};mov rdi, 0xb000 + {idx1};mov rsi, 0xb000 + {idx2}; {test}")
    }

    fn test(&self, rng: &mut Mt19937, pfx: &str) -> String {
        let test = canonical(rng, pfx, self.mnemonic, self.oper1, self.oper2);
        self.prepared(rng, test)
    }

    /// One test per prefix. As in Python, the operands of all of them are drawn before the rest.
    fn single_prefix_tests(&self, rng: &mut Mt19937) -> Vec<String> {
        let tests: Vec<String> = PREFIXES
            .iter()
            .map(|pfx| canonical(rng, &format!("db 0x{pfx}; "), self.mnemonic, self.oper1, self.oper2))
            .collect();
        tests.into_iter().map(|test| self.prepared(rng, test)).collect()
    }

    /// A test behind 0 to 8 random prefixes.
    fn chained_prefix_test(&self, rng: &mut Mt19937) -> String {
        let mut pfx = String::new();
        let mut count = 0;
        // as in Python, drawn before the limit is looked at
        while rng.randint(0, 1) == 1 && count < MAX_CHAINED_PREFIXES {
            pfx += &format!("db 0x{}; ", pick(rng, &PREFIXES));
            count += 1;
        }
        self.test(rng, &pfx)
    }
}

/// Add `instr` with an lfence after each of its instructions.
fn serialize(out: &mut String, instr: &str) {
    for line in instr.split("; ").filter(|line| !line.is_empty()) {
        *out += line;
        // a raw byte is a prefix: nothing between it and its instruction
        *out += if line.starts_with("db 0x") { "; " } else { ";lfence; " };
    }
}

/// The first memory operand of `line`: Python's re.search(r"\[[a-zA-Z0-9 +]+\]", line).
fn memory_operand(line: &str) -> Option<&str> {
    line.match_indices('[').find_map(|(start, _)| {
        let inside = &line[start + 1..];
        let len = inside.find(|c: char| !(c.is_ascii_alphanumeric() || c == ' ' || c == '+'))?;
        (len > 0 && inside[len..].starts_with(']')).then(|| &line[start..start + len + 2])
    })
}

/// Add `instr` with its memory operands flushed from the cache before its last instruction.
fn flush(out: &mut String, instr: &str) {
    let lines = || instr.split("; ");
    let mut flushes = String::new();
    for line in lines() {
        if !line.contains("clflush") && !line.contains("nop") {
            if let Some(operand) = memory_operand(line) {
                flushes += &format!("clflush {operand}; ");
            }
        }
    }
    // the prefixes and labels of the last instruction: the flushes go before them
    let attached: usize = lines()
        .map(|line| line.starts_with("db 0x") as usize + line.ends_with(':') as usize)
        .sum();
    let count = lines().count();
    for (n, line) in lines().enumerate().filter(|(_, line)| !line.is_empty()) {
        // as in Python: an empty statement first
        if n + 2 + attached == count && !flushes.is_empty() {
            *out += "; ";
            *out += &flushes;
        }
        *out += line;
        *out += "; ";
    }
}

/// The bytes of a test, and how many statements keystone counted in it.
fn assemble(test: &str) -> io::Result<(Vec<u8>, u32)> {
    // keystone registers its targets in the first ks_open(), unguarded: workers are threads
    static INIT: Once = Once::new();
    INIT.call_once(|| drop(Keystone::new(Arch::X86, Mode::MODE_64)));
    let failed = |e| io::Error::other(format!("Drizzler: keystone: {e}"));
    let keystone = Keystone::new(Arch::X86, Mode::MODE_64).map_err(failed)?;
    let (mut encoding, mut count) = (Vec::new(), 0);
    let mut rest = test;
    loop {
        // keystone has no "db": the byte goes between what is assembled before and after it
        let (asm, db) = match rest.split_once("db ") {
            Some((asm, db)) => (asm, Some(db)),
            None => (rest, None),
        };
        let assembled = keystone.asm(asm.to_string(), 0).map_err(failed)?;
        if assembled.stat_count == 0 {
            // Python fails here too, with a TypeError: its keystone gives None for an empty string
            return Err(io::Error::other(
                "Drizzler: nothing to assemble before the prefix byte a test starts with",
            ));
        }
        encoding.extend(assembled.bytes);
        count += assembled.stat_count;
        let Some(db) = db else {
            return Ok((encoding, count));
        };
        // "0x66; lzcnt ..."
        let (byte, after) = db.split_once(';').unwrap();
        encoding.push(u8::from_str_radix(&byte[2..], 16).unwrap());
        rest = after;
    }
}

pub struct Drizzler {
    rng: Mt19937,
    /// One generation of tests per seed.
    seeds: Vec<u128>,
    aggressive: bool,
    max_len: usize,
    /// The seed the tests come from, counted from 1.
    generation: usize,
    random_instrs: Vec<String>,
    /// Tested instructions to inject between the random ones.
    inject_pool: Vec<String>,
    /// Per tested instruction.
    tests: Vec<Vec<String>>,
    current_test_set: usize,
    current_test: usize,
    /// The test ran without injection, it now runs with.
    base_test_done: bool,
    /// The ways the test was written so far, of 3: as it is, serialized, flushed.
    injection_type: u8,
    injected: u32,
    /// The assembled test. Empty when there is none left.
    insn: Vec<u8>,
    /// Statements keystone counted in it.
    count: u32,
}

impl Drizzler {
    /// `seed`: used when the Drizzler settings give none.
    pub fn new(cfg: &Config, seed: u64) -> io::Result<Self> {
        let seed = cfg.drizzler_seed.unwrap_or(seed as u128);
        let mut rng = Mt19937::new(seed);
        let seeds = if cfg.drizzler_num_seeds > 1 {
            // below sys.maxsize
            (0..cfg.drizzler_num_seeds)
                .map(|_| rng.randrange(i64::MAX as u128))
                .collect()
        } else {
            vec![seed]
        };
        let mut fuzzer = Self {
            rng,
            seeds,
            aggressive: cfg.drizzler_aggressive,
            max_len: cfg.insn_buf_size as usize,
            generation: 0,
            random_instrs: vec![],
            inject_pool: vec![],
            tests: vec![],
            current_test_set: 0,
            current_test: 0,
            base_test_done: false,
            injection_type: 0,
            injected: 0,
            insn: vec![],
            count: 0,
        };
        fuzzer.drizzle()?;
        if fuzzer.insn.is_empty() {
            return Err(io::Error::other(
                "Drizzler: the first test does not fit in the buffer, increase INSN_BUF_SIZE",
            ));
        }
        Ok(fuzzer)
    }

    /// Generate the tests of the next seed.
    fn setup(&mut self) {
        self.generation += 1;
        self.current_test_set = 0;
        self.current_test = 0;
        self.base_test_done = false;
        self.injection_type = 0;
        self.injected = 0;
        self.rng = Mt19937::new(self.seeds[self.generation - 1]);
        let rng = &mut self.rng;

        self.inject_pool = TARGETS.iter().map(|target| target.test(rng, "")).collect();
        // Prefixed instructions between the others crash a lot and hide the results
        // of the tested one: only when asked for.
        if self.aggressive {
            for target in &TARGETS {
                self.inject_pool.extend(target.single_prefix_tests(rng));
            }
            while self.inject_pool.len() < MAX_INJECT_TESTS {
                let test = pick(rng, &TARGETS).chained_prefix_test(rng);
                self.inject_pool.push(test);
            }
        }

        // Python draws the initial value of the registers here, and does nothing with them:
        // all zeroes one time out of 10
        if !rng.randint(0, 1000).is_multiple_of(10) {
            for _ in REGS64 {
                rng.randint(0, u64::MAX);
            }
        }

        self.random_instrs = (0..rng.randint(0, 512))
            .map(|_| {
                let group = pick(rng, &GROUPS);
                let mnemonic = pick(rng, group.mnemonics);
                canonical(rng, "", mnemonic, group.oper1, group.oper2)
            })
            .collect();

        // Python adds tests with chained prefixes while a target has less than 12 of them:
        // never, there are 19 prefixes
        self.tests = TARGETS
            .iter()
            .map(|target| {
                let mut tests = vec![target.test(rng, "")];
                tests.extend(target.single_prefix_tests(rng));
                tests
            })
            .collect();
    }

    /// Assemble the next run of the current test: the random instructions, then the tested one.
    /// Leaves `insn` empty when that does not fit in the buffer.
    fn generate_test(&mut self, chance: u64) -> io::Result<()> {
        let emit: fn(&mut String, &str) = match self.injection_type {
            0 => |out: &mut String, instr: &str| *out += instr,
            1 => serialize,
            _ => flush,
        };
        let mut test = String::new();
        // as in Python, the chance is drawn even when nothing can be injected
        let mut inject = |test: &mut String| {
            if self.rng.randint(1, 100) <= chance && self.injected < MAX_INJECTED_INSTRS {
                let injected = pick(&mut self.rng, &self.inject_pool);
                emit(test, injected);
                self.injected += 1;
            }
        };
        for instr in &self.random_instrs {
            inject(&mut test);
            emit(&mut test, instr);
            inject(&mut test);
        }
        emit(&mut test, &self.tests[self.current_test_set][self.current_test]);

        let (encoding, count) = assemble(&test)?;
        if encoding.len() > self.max_len {
            eprintln!(
                "Drizzler: assembled buffer is larger then max allowed: {} > {}",
                encoding.len(),
                self.max_len
            );
            return Ok(());
        }
        self.insn = encoding;
        self.count = count;
        Ok(())
    }

    /// Move to the next run: each test runs without, then with injections, written in the 3 ways.
    /// Leaves `insn` empty when every seed is done.
    fn drizzle(&mut self) -> io::Result<()> {
        loop {
            if self.current_test_set >= self.tests.len() {
                if self.generation >= self.seeds.len() {
                    return Ok(());
                }
                self.setup();
            }
            if self.injection_type < 3 {
                self.generate_test(if self.base_test_done { INJECTION_CHANCE } else { 0 })?;
                self.injection_type += 1;
                return Ok(());
            }
            self.injection_type = 0;
            if !self.base_test_done {
                self.base_test_done = true;
                continue;
            }
            self.base_test_done = false;
            self.current_test += 1;
            if self.current_test >= self.tests[self.current_test_set].len() {
                self.current_test_set += 1;
                self.current_test = 0;
            }
        }
    }

    /// Seed, tested instruction, test, with injections, way it is written.
    fn position(&self) -> String {
        format!(
            "{}.{}.{}.{}.{}",
            self.generation, self.current_test_set, self.current_test, self.base_test_done as u8, self.injection_type
        )
    }
}

impl Fuzzer for Drizzler {
    fn current(&self) -> Option<&[u8]> {
        (!self.insn.is_empty()).then_some(&self.insn)
    }

    fn feedback(&mut self, res: &ExecResult, out: &mut CsvOutput) -> io::Result<()> {
        if res.is_interrupted() {
            return Ok(());
        }
        let misc = format!(" drizzler:{} assembler_count:{}", self.position(), self.count);
        let insn = mem::take(&mut self.insn);
        // as in Python, a result is logged once the next test is assembled, not when that fails
        self.drizzle()?;
        out.log_with(&insn, res, &misc)
    }

    fn progress(&self) -> String {
        format!(
            "{} encoded length: {} instructions assembled: {}",
            self.position(),
            self.insn.len(),
            self.count
        )
    }
}

/// Every expected value comes from the Python version (keystone-engine 0.9.2), for the same seed.
#[cfg(test)]
mod tests {
    use std::{env, fs, process};

    use clap::Parser;

    use super::*;
    use crate::hex;
    use crate::result::{EXIT_EXTERNAL_INTERRUPT, EXIT_MTF};

    fn drizzler(args: &[&str]) -> io::Result<Drizzler> {
        Drizzler::new(&Config::parse_from([&["vmsifter"], args].concat()), 0)
    }

    /// Run to the end, every result a plain one: where each run was and its buffer, then the rows logged.
    fn run(test: &str, mut fuzzer: Drizzler) -> (Vec<(String, String)>, Vec<String>) {
        let dir = env::temp_dir().join(format!("vmsifter-test-drizzler-{test}-{}", process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut out = CsvOutput::create(&dir, 0).unwrap();
        let mtf = ExecResult {
            reason: EXIT_MTF,
            ..Default::default()
        };
        let mut runs = vec![];
        while let Some(insn) = fuzzer.current() {
            runs.push((fuzzer.progress(), hex(insn)));
            fuzzer.feedback(&mtf, &mut out).unwrap();
        }
        out.flush().unwrap();
        let rows = fs::read_to_string(dir.join("results_0.csv")).unwrap();
        fs::remove_dir_all(dir).unwrap();
        (runs, rows.lines().skip(1).map(str::to_string).collect())
    }

    #[test]
    fn operand_kinds_and_combinations() {
        let kinds: Vec<Kind> = TARGETS[0].oper2.unwrap().kinds().collect();
        assert_eq!(
            kinds[..4],
            [(Class::Regs, 3), (Class::Regs, 2), (Class::Regs, 1), (Class::Mem, 3)]
        );
        assert_eq!((kinds.len(), kinds[8]), (9, (Class::Rm, 1)));

        assert!(valid((Class::Regs, 3), (Class::Imm, 3)) && !valid((Class::Rm, 3), (Class::Imm, 3)));
        assert!(valid((Class::Rm, 2), (Class::Imm, 2)) && !valid((Class::Imm, 2), (Class::Imm, 2)));
        assert!(valid((Class::Regs, 0), (Class::Rm, 0)) && !valid((Class::Rm, 0), (Class::Rm, 0)));
        assert!(valid((Class::Mem, 0), (Class::Regs, 0)) && !valid((Class::Mem, 1), (Class::Regs, 1)));
        assert!(!valid((Class::Regs, 1), (Class::Regs, 2)));

        let reg = |value| (Class::Regs, value);
        assert!(corner_case(reg("ah"), reg("r8b")) && corner_case(reg("sil"), reg("bh")));
        assert!(corner_case(reg("ch"), (Class::Rm, "BYTE PTR [rax + 1]")));
        assert!(!corner_case(reg("al"), reg("r8b")) && !corner_case(reg("ah"), reg("bh")));
        assert!(!corner_case(reg("ah"), (Class::Imm, "0x7f")));
    }

    #[test]
    fn serialized_and_flushed_as_python() {
        // (instructions, with lfence, with clflush)
        let written = [
            (
                "mov rax, 0xb000; add BYTE PTR [rax + 5], al; ",
                "mov rax, 0xb000;lfence; add BYTE PTR [rax + 5], al;lfence; ",
                "mov rax, 0xb000; ; clflush [rax + 5]; add BYTE PTR [rax + 5], al; ",
            ),
            (
                "db 0x66; nop DWORD PTR [eax + eax + 0x0]; ",
                "db 0x66; nop DWORD PTR [eax + eax + 0x0];lfence; ",
                "db 0x66; nop DWORD PTR [eax + eax + 0x0]; ",
            ),
            (
                "mov rcx, 5;mov rdi, 0xb000 + 1;mov rsi, 0xb000 + 2; db 0x66; db 0x4f; movsb; ",
                "mov rcx, 5;mov rdi, 0xb000 + 1;mov rsi, 0xb000 + 2;lfence; db 0x66; db 0x4f; movsb;lfence; ",
                "mov rcx, 5;mov rdi, 0xb000 + 1;mov rsi, 0xb000 + 2; db 0x66; db 0x4f; movsb; ",
            ),
            (
                "lzcnt ax, [0xb000 + 12]; ",
                "lzcnt ax, [0xb000 + 12];lfence; ",
                "; clflush [0xb000 + 12]; lzcnt ax, [0xb000 + 12]; ",
            ),
            (
                "clflush [0xb000 + 7]; ",
                "clflush [0xb000 + 7];lfence; ",
                "clflush [0xb000 + 7]; ",
            ),
            (
                "mov rbx, 0xb000; db 0xf3; lzcnt rax, QWORD PTR [rbx + 3]; ",
                "mov rbx, 0xb000;lfence; db 0xf3; lzcnt rax, QWORD PTR [rbx + 3];lfence; ",
                "mov rbx, 0xb000; ; clflush [rbx + 3]; db 0xf3; lzcnt rax, QWORD PTR [rbx + 3]; ",
            ),
        ];
        for (instr, serialized, flushed) in written {
            let mut out = String::new();
            serialize(&mut out, instr);
            assert_eq!(out, serialized);
            out.clear();
            flush(&mut out, instr);
            assert_eq!(out, flushed);
        }
        assert_eq!(memory_operand("mov [rax, [rbx + 1], [rcx]"), Some("[rbx + 1]"));
        assert_eq!(memory_operand("mov rax, [] [rbx"), None);
    }

    #[test]
    fn prefix_bytes_are_added_to_what_keystone_assembles() {
        assert_eq!(assemble("nop; db 0x66; nop; ").unwrap(), (vec![0x90, 0x66, 0x90], 4));
        assert_eq!(
            assemble("mov rax, 0xb000; db 0x66; db 0x48; lzcnt rax, QWORD PTR [rax + 3]; ").unwrap(),
            (
                vec![0x48, 0xc7, 0xc0, 0x00, 0xb0, 0x00, 0x00, 0x66, 0x48, 0xf3, 0x48, 0x0f, 0xbd, 0x40, 0x03],
                5
            )
        );
        assert!(assemble("lzcnt rax").is_err());
        // Python: TypeError
        assert!(assemble("db 0x66; nop; ").is_err());
    }

    #[test]
    fn generates_the_tests_of_python() {
        let fuzzer = drizzler(&["--drizzler-seed", "112", "--insn-buf-size", "100"]).unwrap();
        assert_eq!(
            fuzzer.random_instrs,
            [
                "nop; ",
                "clflush [0xb000 + 1135]; ",
                "mov r10, 0xb000; dec DWORD PTR [r10 + 1665]; ",
                "mov r14, 0xb000; mov ebx, DWORD PTR [r14 + 275]; "
            ]
        );
        assert_eq!(
            fuzzer.inject_pool,
            [
                "lzcnt r15d, [0xb000 + 1432]; ",
                "mov rcx, 41;mov rdi, 0xb000 + 1904;mov rsi, 0xb000 + 1724; movsb; "
            ]
        );
        assert_eq!(fuzzer.tests.iter().map(Vec::len).collect::<Vec<_>>(), [20, 20]);
        assert_eq!(
            fuzzer.tests[0][..3],
            [
                "lzcnt r8w, di; ",
                "mov r10, 0xb000; db 0x66; lzcnt r11d, DWORD PTR [r10 + 83]; ",
                "mov r15, 0xb000; db 0xf2; lzcnt esi, DWORD PTR [r15 + 1003]; "
            ]
        );
        assert_eq!(fuzzer.tests[0][19], "db 0x4f; lzcnt r13w, ax; ");
        assert_eq!(
            fuzzer.tests[1][..2],
            [
                "mov rcx, 100;mov rdi, 0xb000 + 1623;mov rsi, 0xb000 + 807; movsb; ",
                "mov rcx, 78;mov rdi, 0xb000 + 511;mov rsi, 0xb000 + 412; db 0x66; movsb; "
            ]
        );
    }

    #[test]
    fn aggressive_mode_injects_prefixed_tests() {
        let fuzzer = drizzler(&[
            "--drizzler-seed",
            "1053",
            "--drizzler-aggressive",
            "--insn-buf-size",
            "200",
        ])
        .unwrap();
        let pool = &fuzzer.inject_pool;
        assert_eq!(pool.len(), 160);
        // one per prefix and target, then chained prefixes
        assert_eq!(pool[2], "db 0x66; lzcnt rdx, r12; ");
        assert_eq!(
            pool[39],
            "mov rcx, 123;mov rdi, 0xb000 + 669;mov rsi, 0xb000 + 972; db 0x4f; movsb; "
        );
        assert_eq!(pool[40], "lzcnt si, [0xb000 + 1574]; ");
        assert_eq!(
            pool[41],
            "mov r10, 0xb000; db 0x66; db 0x4b; lzcnt eax, DWORD PTR [r10 + 1874]; "
        );
        assert_eq!(pool[159], "mov r12, 0xb000; db 0xf3; lzcnt bx, WORD PTR [r12 + 351]; ");
    }

    #[test]
    fn each_test_runs_6_times() {
        let fuzzer = drizzler(&["--drizzler-seed", "112", "--insn-buf-size", "100"]).unwrap();
        assert_eq!(fuzzer.range_str(), "Undefined");
        let (runs, rows) = run("runs", fuzzer);
        let run = |position: &str, length: usize, count: u32, insn: &str| {
            (
                format!("{position} encoded length: {length} instructions assembled: {count}"),
                insn.to_string(),
            )
        };
        let plain = "900fae3d67b4000049c7c200b0000041ff8a8106000049c7c600b00000418b9e13010000";
        let serialized = "900faee80fae3d64b400000faee849c7c200b000000faee841ff8a810600000faee849c7c600b00000\
                          0faee8418b9e130100000faee8";
        let flushed = "900fae3d67b4000049c7c200b00000410faeba8106000041ff8a8106000049c7c600b00000410faebe13010000\
                       418b9e13010000";
        assert_eq!(runs.len(), 240);
        assert_eq!(runs[0], run("1.0.0.0.1", 42, 8, &format!("{plain}66f3440fbdc7")));
        assert_eq!(
            runs[1],
            run("1.0.0.0.2", 63, 15, &format!("{serialized}66f3440fbdc70faee8"))
        );
        assert_eq!(runs[2], run("1.0.0.0.3", 58, 12, &format!("{flushed}66f3440fbdc7")));
        // with injections: 1% at each place, none here
        assert_eq!(runs[3], run("1.0.0.1.1", 42, 8, &format!("{plain}66f3440fbdc7")));
        assert_eq!(
            runs[11],
            run(
                "1.0.1.1.3",
                71,
                16,
                &format!("{flushed}49c7c200b00000410fae7a5366f3450fbd5a53")
            )
        );
        assert_eq!(
            runs[239],
            run(
                "1.1.19.1.3",
                75,
                16,
                &format!("{flushed}48c7c11300000048c7c713b6000048c7c6aeb000004fa4")
            )
        );

        assert_eq!(rows.len(), 240);
        let row = format!("{plain}66f3440fbdc7,42,vmexit:37,cpu_len:0 drizzler:1.0.0.0.1 assembler_count:8,0,");
        assert!(rows[0].starts_with(&row), "{}", rows[0]);
        assert!(
            rows[239].contains(",75,vmexit:37,cpu_len:0 drizzler:1.1.19.1.3 assembler_count:16,"),
            "{}",
            rows[239]
        );
    }

    #[test]
    fn runs_the_tests_of_each_seed() {
        let fuzzer = drizzler(&[
            "--drizzler-seed",
            "3894",
            "--drizzler-num-seeds",
            "2",
            "--insn-buf-size",
            "100",
        ])
        .unwrap();
        assert_eq!(fuzzer.seeds, [5339744536208738306, 5974967782448077426]);
        let (runs, rows) = run("seeds", fuzzer);
        assert_eq!((runs.len(), rows.len()), (480, 480));
        assert_eq!(runs[239].0, "1.1.19.1.3 encoded length: 65 instructions assembled: 13");
        assert_eq!(
            runs[240],
            (
                "2.0.0.0.1 encoded length: 38 instructions assembled: 8".to_string(),
                "900fae3d47b30000670f182048c7c100b000004c8989db0600004c89f2f3480fbd1d4fb20000".to_string()
            )
        );
        assert_eq!(
            runs[479],
            (
                "2.1.19.1.3 encoded length: 59 instructions assembled: 14".to_string(),
                "900fae3d47b30000670f182048c7c100b000000faeb9db0600004c8989db0600004c89f248c7c10000000048c7c715b40000\
                 48c7c6d7b000004fa4"
                    .to_string()
            )
        );
    }

    #[test]
    fn interrupted_run_is_sent_again() {
        let mut fuzzer = drizzler(&["--drizzler-seed", "112", "--insn-buf-size", "100"]).unwrap();
        let before = (fuzzer.progress(), fuzzer.current().unwrap().to_vec());
        let dir = env::temp_dir().join(format!("vmsifter-test-drizzler-interrupted-{}", process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut out = CsvOutput::create(&dir, 0).unwrap();
        let interrupted = ExecResult {
            reason: EXIT_EXTERNAL_INTERRUPT,
            ..Default::default()
        };
        fuzzer.feedback(&interrupted, &mut out).unwrap();
        assert_eq!((fuzzer.progress(), fuzzer.current().unwrap().to_vec()), before);
        out.flush().unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("results_0.csv")).unwrap().lines().count(),
            1
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stops_at_the_first_test_larger_than_the_buffer() {
        // 42 bytes, then 63
        let fuzzer = drizzler(&["--drizzler-seed", "112", "--insn-buf-size", "62"]).unwrap();
        let (runs, rows) = run("too-large", fuzzer);
        assert_eq!((runs.len(), rows.len()), (1, 1));

        // Python: StopIteration out of the constructor
        let error = drizzler(&["--drizzler-seed", "112", "--insn-buf-size", "41"])
            .err()
            .unwrap();
        assert!(error.to_string().contains("INSN_BUF_SIZE"), "{error}");
    }

    #[test]
    fn fails_on_a_seed_python_fails_on() {
        // the first random instruction is "db 0x66; nop": Python stops on a TypeError
        let error = drizzler(&["--drizzler-seed", "12", "--insn-buf-size", "65536"])
            .err()
            .unwrap();
        assert!(error.to_string().contains("prefix byte"), "{error}");
    }
}
