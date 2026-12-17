//! The tunnel fuzzer end to end, and differentially against the Python version.
//!
//! Both versions are given the same injector, `dummy-injector`, and must send it
//! the same instructions, write the same CSV rows and log the same progress.
//! The Python side needs an interpreter that can import `vmsifter`:
//!
//!     VMSIFTER_PYTHON=/path/to/python cargo test --release --test tunnel -- --ignored --nocapture

use std::{env, fs};

mod common;
use common::{fake_host, lines, Differential};

#[derive(Clone, Copy)]
struct Scenario {
    name: &'static str,
    /// What the scenario exercises.
    covers: &'static str,
    /// `DUMMY_INJECTOR_MODEL`, or the disassembler.
    model: Option<&'static str>,
    exec_mode: &'static str,
    workers: usize,
    insn_buf_size: usize,
    prefix_counts: (usize, usize),
    /// Executions per worker before the injector goes away, or until the search is over.
    max: Option<u64>,
}

const SCENARIOS: [Scenario; 14] = [
    Scenario {
        name: "x86-64-rex",
        covers: "64-bit instruction set, every first byte pair starting a range: REX bytes are searched like opcodes",
        model: None,
        exec_mode: "64",
        workers: 128,
        insn_buf_size: 15,
        prefix_counts: (0, 0),
        max: Some(2_500),
    },
    Scenario {
        name: "x86-32",
        covers: "32-bit instruction set; first worker starts from 15 zero bytes",
        model: None,
        exec_mode: "32",
        workers: 1,
        insn_buf_size: 15,
        prefix_counts: (0, 0),
        max: Some(150_000),
    },
    Scenario {
        name: "x86-64-6-workers",
        covers: "64-bit instruction set; partitioning in 6",
        model: None,
        exec_mode: "64",
        workers: 6,
        insn_buf_size: 15,
        prefix_counts: (0, 0),
        max: Some(40_000),
    },
    Scenario {
        name: "hash-complete-1",
        covers: "every result kind; whole space until the search ends by itself",
        model: Some("hash:1:2"),
        exec_mode: "32",
        workers: 1,
        insn_buf_size: 15,
        prefix_counts: (0, 0),
        max: None,
    },
    Scenario {
        name: "hash-complete-3",
        covers: "end of range of each of 3 workers",
        model: Some("hash:2:2"),
        exec_mode: "32",
        workers: 3,
        insn_buf_size: 15,
        prefix_counts: (0, 0),
        max: None,
    },
    Scenario {
        name: "hash-complete-7",
        covers: "uneven ranges (7 workers)",
        model: Some("hash:3:3"),
        exec_mode: "64",
        workers: 7,
        insn_buf_size: 15,
        prefix_counts: (0, 0),
        max: None,
    },
    Scenario {
        name: "hash-complete-64",
        covers: "4 first bytes per worker (64 workers)",
        model: Some("hash:4:3"),
        exec_mode: "32",
        workers: 64,
        insn_buf_size: 15,
        prefix_counts: (0, 0),
        max: None,
    },
    Scenario {
        name: "hash-deep",
        covers: "long incomplete chains, backwards searches, nibble skipping; 6 bytes of completion rate",
        model: Some("hash:5:64"),
        exec_mode: "32",
        workers: 1,
        insn_buf_size: 15,
        prefix_counts: (0, 0),
        max: Some(150_000),
    },
    Scenario {
        name: "hash-buffer-3",
        covers: "instructions needing more bytes than the buffer has (3 bytes)",
        model: Some("hash:6:300"),
        exec_mode: "32",
        workers: 2,
        insn_buf_size: 3,
        prefix_counts: (0, 0),
        max: Some(100_000),
    },
    Scenario {
        name: "hash-buffer-1",
        covers: "1 byte buffer",
        model: Some("hash:7:300"),
        exec_mode: "32",
        workers: 2,
        insn_buf_size: 1,
        prefix_counts: (0, 0),
        max: None,
    },
    Scenario {
        name: "prefix-0-2-x86",
        covers: "up to 2 prefixes, 32-bit instruction set, each prefix starting a worker's range (128 workers)",
        model: None,
        exec_mode: "32",
        workers: 128,
        insn_buf_size: 15,
        prefix_counts: (0, 2),
        max: Some(2_500),
    },
    Scenario {
        name: "prefix-1-2-hash",
        covers: "1 to 2 prefixes, 64-bit",
        model: Some("hash:8:40"),
        exec_mode: "64",
        workers: 1,
        insn_buf_size: 15,
        prefix_counts: (1, 2),
        max: Some(100_000),
    },
    Scenario {
        name: "prefix-1-2-complete",
        covers: "1 to 2 prefixes from a custom list, until the search ends by itself",
        model: Some("hash:10:2"),
        exec_mode: "64",
        workers: 1,
        insn_buf_size: 15,
        prefix_counts: (1, 2),
        max: None,
    },
    Scenario {
        name: "prefix-0-1-complete",
        covers: "0 to 1 prefix, 3 workers, until the search ends by itself",
        model: Some("hash:11:2"),
        exec_mode: "32",
        workers: 3,
        insn_buf_size: 15,
        prefix_counts: (0, 1),
        max: None,
    },
];

impl Scenario {
    fn differential(&self) -> Differential<'_> {
        let mut settings = vec![
            ("VMSIFTER_X86__EXEC_MODE", self.exec_mode.to_string()),
            ("VMSIFTER_INSN_BUF_SIZE", self.insn_buf_size.to_string()),
            ("VMSIFTER_MIN_PREFIX_COUNT", self.prefix_counts.0.to_string()),
            ("VMSIFTER_MAX_PREFIX_COUNT", self.prefix_counts.1.to_string()),
        ];
        if let Some(model) = self.model {
            settings.push(("DUMMY_INJECTOR_MODEL", model.to_string()));
        }
        if let Some(max) = self.max {
            settings.push(("DUMMY_INJECTOR_MAX", max.to_string()));
        }
        Differential {
            name: self.name,
            mode: "TUNNEL",
            params: vec![],
            settings,
            workers: self.workers,
        }
    }
}

#[test]
#[ignore = "needs VMSIFTER_PYTHON, an interpreter that can import vmsifter"]
fn same_as_python() {
    // VMSIFTER_SCENARIO: run only the scenarios whose name contains it
    let only = env::var("VMSIFTER_SCENARIO").unwrap_or_default();
    println!(
        "{:<18} {:>7} {:>10} {:>9} {:>8} {:>8}  covers",
        "scenario", "workers", "executions", "valid", "invalid", "progress"
    );
    for scenario in SCENARIOS.iter().filter(|s| s.name.contains(&only)) {
        let mut differential = scenario.differential();
        // the settings no other scenario changes
        if scenario.name == "hash-deep" {
            differential
                .settings
                .push(("VMSIFTER_COMPLETION_RATE_PRECISION", "6".to_string()));
        }
        if scenario.name == "prefix-1-2-complete" {
            // only lock and data are prefixes: the search starts from data
            differential
                .settings
                .push(("VMSIFTER_X86__PREFIX", "[240, 102]".to_string()));
        }
        let same = differential.compare();
        println!(
            "{:<18} {:>7} {:>10} {:>9} {:>8} {:>8}  {}",
            scenario.name, scenario.workers, same.executions, same.valid, same.invalid, same.progress, scenario.covers
        );
    }
}

/// Without Python: 3 workers search each their own range, in order, until its end.
#[test]
fn workers_share_the_space_and_finish() {
    let scenario = SCENARIOS.iter().find(|s| s.name == "hash-complete-3").unwrap();
    let host = fake_host("tunnel-finish");
    let (workdir, traces) = scenario.differential().rust(&host);
    let ranges = [
        (0x00, 0x54, "[0x000000000000000000000000000000-0x54]"),
        (0x55, 0xA9, "[0x55-0xa9]"),
        (0xAA, 0xFF, "[0xaa-0xff]"),
    ];
    for (id, (first, last, range)) in ranges.into_iter().enumerate() {
        let log = fs::read_to_string(workdir.join(format!("worker_{id}.log"))).unwrap();
        assert!(log.starts_with(&format!("Fuzzing range: {range}\n")), "{log}");
        assert!(log.contains("Fuzzing complete."), "{log}");
        let first_bytes: Vec<u8> = lines(&traces[id])
            .iter()
            .map(|insn| u8::from_str_radix(&insn[..2], 16).unwrap())
            .collect();
        // from the start of the range, in order, never out of it (similar first bytes are skipped)
        assert_eq!(first_bytes[0], first);
        assert!(
            first_bytes.is_sorted() && *first_bytes.last().unwrap() <= last,
            "{first_bytes:?}"
        );
        assert!(first_bytes.len() > 10);
    }
    fs::remove_dir_all(host).unwrap();
}
