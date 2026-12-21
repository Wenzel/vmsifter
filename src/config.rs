// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

//! Every setting is a command line option and an environment variable. The
//! variables keep the names Dynaconf gave them in the Python version.

use std::path::PathBuf;
use std::str::FromStr;

// the variables of a flag take 0 / 1 as well as false / true: Python reads them so
use clap::builder::FalseyValueParser;
use clap::{ArgAction, Parser, ValueEnum};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum FuzzerMode {
    /// Search the instruction space byte by byte, guided by the execution results.
    Tunnel,
    Random,
    /// Replay the instructions of a CSV file, given with -e.
    Csv,
    /// Sequences of random instructions around the tested ones, assembled by keystone.
    Drizzler,
}

/// The cores of a hybrid CPU are not the same CPU: a run uses one kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CoreType {
    /// Performance cores; every core of a CPU that is not hybrid.
    Pcore,
    /// Efficiency cores.
    Ecore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Ui {
    /// The live view on a terminal, plain messages otherwise.
    Auto,
    Tui,
    Plain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum InjectorMode {
    Xenvm,
    /// Decode instead of executing: runs without Xen.
    Disasm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ExecMode {
    #[value(name = "32")]
    Legacy,
    #[value(name = "32pae")]
    Pae,
    #[value(name = "64")]
    Long,
}

impl ExecMode {
    pub fn bitness(self) -> u32 {
        if self == ExecMode::Long {
            64
        } else {
            32
        }
    }
}

#[derive(Clone, Debug, Parser)]
#[command(version, about = "Differential CPU instruction fuzzer")]
pub struct Config {
    /// Toggle debugging
    #[arg(short, long, env = "VMSIFTER_DEBUG", value_parser = FalseyValueParser::new())]
    pub debug: bool,

    /// Log the current instruction every <VALUE> instructions
    #[arg(short, long = "refresh-freq", env = "VMSIFTER_REFRESH_FREQUENCY", default_value_t = 10000,
          value_parser = clap::value_parser!(u64).range(1..))]
    pub refresh_frequency: u64,

    /// Fuzzing mode
    #[arg(
        short = 'm',
        long,
        env = "VMSIFTER_FUZZER_MODE",
        ignore_case = true,
        default_value = "tunnel"
    )]
    pub fuzzer_mode: FuzzerMode,

    /// Injector mode
    #[arg(
        short,
        long,
        env = "VMSIFTER_INJECTOR_MODE",
        ignore_case = true,
        default_value = "xenvm"
    )]
    pub injector_mode: InjectorMode,

    /// Use at most <JOBS> jobs
    #[arg(short, long, env = "VMSIFTER_JOBS", default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    pub jobs: u32,

    /// Directory receiving the results and the logs
    #[arg(long, env = "VMSIFTER_WORKDIR", default_value = "workdir")]
    pub workdir: PathBuf,

    /// Maximum instruction length
    // Drizzler tests are thousands of bytes long
    #[arg(long, env = "VMSIFTER_INSN_BUF_SIZE", default_value_t = 15, value_parser = clap::value_parser!(u32).range(1..))]
    pub insn_buf_size: u32,

    /// CSV fuzzer: bytes added to each instruction, the last one taking its 256 values
    #[arg(long, env = "VMSIFTER_EXTRA_BYTE", default_value_t = 0)]
    pub extra_byte: usize,

    /// Tunnel and CSV fuzzers: least number of prefixes an instruction starts with
    #[arg(long, env = "VMSIFTER_MIN_PREFIX_COUNT", default_value_t = 0)]
    pub min_prefix_count: usize,

    /// Tunnel and CSV fuzzers: most prefixes an instruction starts with
    #[arg(long, env = "VMSIFTER_MAX_PREFIX_COUNT", default_value_t = 0)]
    pub max_prefix_count: usize,

    /// Tunnel fuzzer: split the first bytes once between the workers, as the Python version
    /// did, instead of sharing a list of entries
    #[arg(long, env = "VMSIFTER_TUNNEL_FIXED_SPLIT", value_parser = FalseyValueParser::new())]
    pub tunnel_fixed_split: bool,

    /// What a run shows while the workers fuzz
    #[arg(long, env = "VMSIFTER_UI", ignore_case = true, default_value = "auto")]
    pub ui: Ui,

    /// Cores the workers run on
    #[arg(long, env = "VMSIFTER_CORE_TYPE", ignore_case = true, default_value = "pcore")]
    pub core_type: CoreType,

    /// Seed of the random fuzzer [default: random, logged]
    #[arg(long, env = "VMSIFTER_SEED")]
    pub seed: Option<u64>,

    /// Extra parameter for the fuzzer (CSV: the file to replay)
    #[arg(short = 'e', long, value_name = "PARAM")]
    pub fuzzer_param: Vec<String>,

    /// CSV fuzzer: log only the results whose exit-type or reg-delta differ from the input
    #[arg(long, env = "VMSIFTER_CSV_LOG_DIFF_ONLY", value_parser = FalseyValueParser::new())]
    pub csv_log_diff_only: bool,

    /// Drizzler fuzzer: seed of the tests [default: the seed of the run]
    #[arg(long, env = "VMSIFTER_FUZZER__DRIZZLER__SEED")]
    pub drizzler_seed: Option<u128>,

    /// Drizzler fuzzer: run the tests of that many seeds, drawn from the first one
    #[arg(long, env = "VMSIFTER_FUZZER__DRIZZLER__NUM_SEEDS", default_value_t = 1)]
    pub drizzler_num_seeds: u32,

    /// Drizzler fuzzer: read as in the Python version, which does nothing with it
    #[arg(long, env = "VMSIFTER_FUZZER__DRIZZLER__INJECTIONS", default_value_t = 300)]
    pub drizzler_injections: u32,

    /// Drizzler fuzzer: also inject the tested instructions with their prefixes
    #[arg(long, env = "VMSIFTER_FUZZER__DRIZZLER__AGGRESSIVE", value_parser = FalseyValueParser::new())]
    pub drizzler_aggressive: bool,

    /// Stop each worker after <MAX_INSN> executions [default: run until interrupted]
    #[arg(long, env = "VMSIFTER_MAX_INSN")]
    pub max_insn: Option<u64>,

    #[arg(long, env = "VMSIFTER_X86__EXEC_MODE", default_value = "32")]
    pub exec_mode: ExecMode,

    /// Prefix bytes [default: the tunnel fuzzer finds those of the CPU; the CSV fuzzer and
    /// --tunnel-fixed-split use lock, repne, rep, cs, ss, ds, es, fs, gs, data, addr]
    #[arg(long, env = "VMSIFTER_X86__PREFIX")]
    pub prefix: Option<PrefixList>,

    /// Tunnel fuzzer: decimals of the completion rate in the worker log, and with
    /// --tunnel-fixed-split the leading bytes it is computed on
    // 6 at most: the rate is computed with floats, exact up to there
    #[arg(long, env = "VMSIFTER_COMPLETION_RATE_PRECISION", default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=6))]
    pub completion_rate_precision: u8,

    /// C injector binary
    #[arg(long, env = "VMSIFTER_INJECTOR__XENVM__INJECTOR_PATH", default_value = "injector")]
    pub injector_path: PathBuf,

    #[arg(long, env = "VMSIFTER_INJECTOR__XENVM__XTF_PATH", default_value = "./xtf")]
    pub xtf_path: PathBuf,

    /// XTF test VM flavor [default: from the execution mode: hvm32, hvm32pae, hvm64]
    #[arg(long, env = "VMSIFTER_INJECTOR__XENVM__XL__CONFIG")]
    pub xl_config: Option<String>,

    /// PERFEVTSEL values of the 4 programmable performance counters
    #[arg(
        long,
        env = "VMSIFTER_INJECTOR__XENVM__PERFCTS",
        default_value = "0x043010e,0x04301c2,0x04307c1,0x44304a3"
    )]
    pub perfcts: String,

    #[arg(long, env = "VMSIFTER_INJECTOR__XENVM__SSE", default_value_t = true, action = ArgAction::Set)]
    pub sse: bool,

    #[arg(long, env = "VMSIFTER_INJECTOR__XENVM__SYSCALL", default_value_t = true, action = ArgAction::Set)]
    pub syscall: bool,

    #[arg(long, env = "VMSIFTER_INJECTOR__XENVM__FPU_EMULATION", default_value_t = false, action = ArgAction::Set)]
    pub fpu_emulation: bool,
}

/// The prefixes of the manual, sorted: es, cs, ss, ds, fs, gs, data, addr, lock, repne, rep.
// REX (0x40-0x4f) is not in the list in 64-bit mode: the Python version this was compared with
// ignored its x86.prefix_64 setting. With dynaconf 3.3 it stopped doing so, and skips the REX
// instructions its tunnel explored.
pub const MANUAL_PREFIXES: [u8; 11] = [0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3];

/// Prefix bytes, sorted. Written as a list: `[0xf0, 102]`.
#[derive(Clone, Debug, PartialEq)]
pub struct PrefixList(pub Vec<u8>);

impl FromStr for PrefixList {
    type Err = String;

    fn from_str(list: &str) -> Result<Self, Self::Err> {
        let items = list.trim().trim_start_matches('[').trim_end_matches(']').split(',');
        let mut bytes = items
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| match item.strip_prefix("0x") {
                Some(hex) => u8::from_str_radix(hex, 16),
                None => item.parse(),
            })
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|e| format!("not a list of bytes: {e}"))?;
        bytes.sort_unstable();
        Ok(Self(bytes))
    }
}

impl Config {
    /// The prefixes given, those of the manual otherwise: what the CSV fuzzer and the fixed
    /// split of the tunnel use.
    pub fn prefixes(&self) -> &[u8] {
        self.prefix.as_ref().map_or(&MANUAL_PREFIXES, |list| &list.0)
    }

    pub fn xl_config(&self) -> &str {
        self.xl_config.as_deref().unwrap_or(match self.exec_mode {
            ExecMode::Legacy => "hvm32",
            ExecMode::Pae => "hvm32pae",
            ExecMode::Long => "hvm64",
        })
    }
}
