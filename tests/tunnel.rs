//! The tunnel fuzzer end to end, and differentially against the Python version.
//!
//! Both versions are given the same injector, `dummy-injector`, and must send it
//! the same instructions, write the same CSV rows and log the same progress.
//! The Python side needs an interpreter that can import `vmsifter`:
//!
//!     VMSIFTER_PYTHON=/path/to/python cargo test --release --test tunnel -- --ignored --nocapture

use std::path::PathBuf;
use std::process::{self, Command};
use std::{env, fs};

mod common;
use common::{fake_host, lines, Differential, VMSIFTER};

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

/// The rows of a whole search with the disassembler, 32-bit, sorted: whatever worker logged them.
fn disasm_rows(test: &str, jobs: usize, args: &[&str]) -> Vec<String> {
    let workdir = env::temp_dir().join(format!("vmsifter-test-{test}-{jobs}-{}", process::id()));
    let output = Command::new(VMSIFTER)
        .args(["-i", "DISASM", "-m", "TUNNEL", "--jobs", &jobs.to_string(), "--workdir"])
        .arg(&workdir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{test}, {jobs} workers: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut rows = vec![];
    for id in 0..jobs {
        let log = fs::read_to_string(workdir.join(format!("worker_{id}.log"))).unwrap();
        assert!(log.contains("Fuzzing complete."), "{log}");
        for file in ["results", "invalid_instructions"] {
            rows.extend(lines(&workdir.join(format!("{file}_{id}.csv"))).into_iter().skip(1));
        }
    }
    rows.sort_unstable();
    fs::remove_dir_all(workdir).unwrap();
    rows
}

/// Each entry is a search of its own, by whichever worker is free: the rows of a run do not
/// depend on the number of workers.
#[test]
fn same_rows_whatever_the_number_of_workers() {
    for (test, args) in [
        // short buffers: the whole search takes seconds
        ("entries-no-prefix", &["--insn-buf-size", "6"][..]),
        ("entries-prefix", &["--insn-buf-size", "4", "--max-prefix-count", "1"]),
    ] {
        let alone = disasm_rows(test, 1, args);
        assert!(alone.len() > 10_000, "{test}: {} rows", alone.len());
        for jobs in [4, 8] {
            // not assert_eq: thousands of rows
            assert!(disasm_rows(test, jobs, args) == alone, "{test}: {jobs} workers");
        }
    }
}

#[test]
fn more_workers_than_entries_is_not_an_error() {
    // every byte is a prefix but fe and ff: 2 entries
    let prefixes = format!("{:?}", (0x00..=0xFDu8).collect::<Vec<_>>());
    let args = ["--prefix", &prefixes];
    let alone = disasm_rows("entries-few", 1, &args);
    assert!(alone.len() > 100, "{} rows", alone.len());
    assert!(disasm_rows("entries-few", 8, &args) == alone);
}

/// Every instruction run starts with an entry: no more prefixes than asked, then a byte that is not one.
#[test]
fn no_instruction_is_a_prefix_alone_or_has_too_many() {
    let host = fake_host("tunnel-prefixes");
    let output = common::vmsifter(&host)
        .args(["-m", "TUNNEL", "--jobs", "3", "--max-prefix-count", "1"])
        .args(["--prefix", "[0x26, 0x66]"])
        .env("FAKE_MAX_CPU_ID", "4")
        .env("DUMMY_INJECTOR_MODEL", "hash:11:2")
        .env("DUMMY_INJECTOR_TRACE", "1")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let mut first_bytes = vec![];
    for pcpu in 2..5 {
        for insn in lines(&host.join(format!("workdir/injector_{pcpu}.sock.trace"))) {
            let prefixes = insn
                .as_bytes()
                .chunks(2)
                .take_while(|byte| [b"26", b"66"].contains(&&[byte[0], byte[1]]))
                .count();
            assert!(prefixes <= 1 && 2 * prefixes < insn.len(), "{insn}");
            first_bytes.push(insn[..2 * prefixes + 2].to_string());
        }
    }
    // each of the 254 opcodes, with no prefix and behind each of the 2
    first_bytes.sort_unstable();
    first_bytes.dedup();
    assert_eq!(first_bytes.len(), 3 * 254);
    fs::remove_dir_all(host).unwrap();
}

/// A search by 3 workers, up to 1 prefix out of `26` and `66`: the fake host, what `vmsifter`
/// printed, and the entry lines of the worker logs as (entry, executions), those of the
/// finished entries then those of the unfinished ones.
fn entry_lines(test: &str, args: &[&str]) -> (PathBuf, String, [Vec<(String, u64)>; 2]) {
    let host = fake_host(test);
    let output = common::vmsifter(&host)
        .args(["-m", "TUNNEL", "--jobs", "3", "--max-prefix-count", "1"])
        .args(["--prefix", "[0x26, 0x66]"])
        .args(args)
        .env("FAKE_MAX_CPU_ID", "4")
        .env("DUMMY_INJECTOR_MODEL", "hash:11:2")
        .env("DUMMY_INJECTOR_TRACE", "1")
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{printed}");
    let mut entries = [vec![], vec![]];
    for id in 0..3 {
        let log = fs::read_to_string(host.join(format!("workdir/worker_{id}.log"))).unwrap();
        assert!(log.contains("Fuzzing complete."), "{log}");
        // "Entry 660f: 1179524 executions, 0.707 s", "Unfinished entry 0f: 12 executions, 0.001 s"
        for (entries, what) in entries.iter_mut().zip(["Entry ", "Unfinished entry "]) {
            for line in log.lines().filter_map(|line| line.strip_prefix(what)) {
                let fields: Vec<&str> = line.split(' ').collect();
                let [entry, executions, "executions,", seconds, "s"] = fields[..] else {
                    panic!("{line}")
                };
                let decimals = seconds.split_once('.').expect(line).1;
                assert!(decimals.len() == 3 && seconds.parse::<f64>().is_ok(), "{line}");
                entries.push((
                    entry.strip_suffix(':').expect(line).to_string(),
                    executions.parse().expect(line),
                ));
            }
        }
    }
    (host, printed, entries)
}

#[test]
fn each_finished_entry_is_a_line_of_a_worker_log() {
    let (host, _, [lines, unfinished]) = entry_lines("tunnel-entry-lines", &[]);
    assert!(unfinished.is_empty(), "{unfinished:?}");
    let mut logged: Vec<&str> = lines.iter().map(|(entry, _)| entry.as_str()).collect();
    logged.sort_unstable();
    // each of the 254 opcodes, with no prefix and behind each of the 2: once, whoever searched it
    let mut entries = vec![];
    for chain in ["", "26", "66"] {
        for opcode in (0..=0xFFu8).filter(|opcode| ![0x26, 0x66].contains(opcode)) {
            entries.push(format!("{chain}{opcode:02x}"));
        }
    }
    entries.sort_unstable();
    assert_eq!(logged, entries);
    fs::remove_dir_all(host).unwrap();
}

#[test]
fn the_executions_of_the_entry_lines_add_up_to_those_of_the_campaign() {
    let (host, printed, [lines, _]) = entry_lines("tunnel-entry-sum", &[]);
    let logged: u64 = lines.iter().map(|(_, executions)| executions).sum();
    // "Worker 0 fuzzing complete: 1234 insn, 5678 insn/sec": worker::Stats
    let reported: u64 = printed
        .lines()
        .filter_map(|line| line.split_once(" fuzzing complete: ")?.1.split_once(" insn,"))
        .map(|(executions, _)| executions.parse::<u64>().unwrap())
        .sum();
    assert_eq!(logged, reported);
    // what the injectors received, and some of it more than once
    let mut received = 0;
    for pcpu in 2..5 {
        received += common::lines(&host.join(format!("workdir/injector_{pcpu}.sock.trace"))).len() as u64;
        let log = fs::read_to_string(host.join(format!("workdir/worker_{}.log", pcpu - 2))).unwrap();
        assert!(log.contains("\"interrupted\""), "{log}");
    }
    assert_eq!(logged, received);
    fs::remove_dir_all(host).unwrap();
}

/// A worker stopped before the end of its entry, here by `--max-insn`, says how far it went:
/// no execution is missing from the lines.
#[test]
fn an_entry_cut_short_is_a_line_of_another_kind() {
    // 750 executions for 762 entries: each worker is stopped on one
    let (host, _, [finished, unfinished]) = entry_lines("tunnel-entry-cut", &["--max-insn", "250"]);
    assert_eq!(unfinished.len(), 3, "{unfinished:?}");
    let executions = |lines: &[(String, u64)]| lines.iter().map(|(_, executions)| executions).sum::<u64>();
    assert!(executions(&finished) > 0, "{finished:?}");
    assert_eq!(executions(&finished) + executions(&unfinished), 750);
    assert!(unfinished.iter().all(|cut| finished.iter().all(|done| done.0 != cut.0)));
    fs::remove_dir_all(host).unwrap();
}

#[test]
fn no_entry_line_with_the_fixed_split() {
    let (host, _, lines) = entry_lines("tunnel-entry-fixed", &["--tunnel-fixed-split"]);
    assert!(lines.concat().is_empty(), "{lines:?}");
    fs::remove_dir_all(host).unwrap();
}

/// Without Python, the fixed split: 3 workers search each their own range, in order, until its end.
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
