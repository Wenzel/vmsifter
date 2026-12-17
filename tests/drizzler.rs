//! The Drizzler fuzzer end to end, and differentially against the Python version.
//!
//! Both versions are given the same injector, `dummy-injector`, and must send it
//! the same tests, write the same CSV rows and log the same progress.
//! The Python side needs an interpreter that can import `vmsifter` and `keystone`:
//!
//!     VMSIFTER_PYTHON=/path/to/python cargo test --release --test drizzler -- --ignored --nocapture
#![cfg(feature = "drizzler")]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};
use std::{env, fs};

mod common;
use common::{fake_host, lines, vmsifter, Differential, DUMMY_INJECTOR};

#[derive(Clone, Copy)]
struct Scenario {
    name: &'static str,
    /// What the scenario exercises.
    covers: &'static str,
    seed: u64,
    num_seeds: u32,
    aggressive: bool,
    injections: u32,
    insn_buf_size: usize,
    workers: usize,
    /// `DUMMY_INJECTOR_MODEL`, or the disassembler.
    model: Option<&'static str>,
    /// Executions per worker before the injector goes away, or until the tests are over.
    max: Option<u64>,
}

const DEFAULT: Scenario = Scenario {
    name: "default",
    covers: "default settings: 2 tested instructions x 20 tests x 6 runs, 340 random instructions",
    seed: 0,
    num_seeds: 1,
    aggressive: false,
    injections: 300,
    insn_buf_size: 8192,
    workers: 1,
    model: None,
    max: None,
};

const SCENARIOS: [Scenario; 8] = [
    DEFAULT,
    Scenario {
        name: "seeds-3",
        covers: "3 generations of tests, from seeds drawn from the first one",
        seed: 2003,
        num_seeds: 3,
        ..DEFAULT
    },
    Scenario {
        name: "aggressive",
        covers: "tested instructions injected with single and chained prefixes",
        seed: 1002,
        aggressive: true,
        ..DEFAULT
    },
    Scenario {
        name: "injections-1",
        covers: "1 injection per test asked for: neither version uses the setting, same as default",
        injections: 1,
        ..DEFAULT
    },
    Scenario {
        name: "buffer-500",
        covers: "the 11th run is larger than the buffer: the tests stop there",
        seed: 1,
        insn_buf_size: 500,
        ..DEFAULT
    },
    Scenario {
        name: "workers-2",
        covers: "each worker runs every test",
        seed: 9,
        workers: 2,
        ..DEFAULT
    },
    Scenario {
        name: "hash",
        covers: "every result kind, interrupted runs sent again",
        seed: 33,
        model: Some("hash:21:100"),
        ..DEFAULT
    },
    Scenario {
        name: "all-hash-max",
        covers: "all of the above, the injector going away in the 3rd generation",
        seed: 3,
        num_seeds: 3,
        aggressive: true,
        workers: 2,
        model: Some("hash:5:50"),
        max: Some(600),
        ..DEFAULT
    },
];

impl Scenario {
    fn differential(&self) -> Differential<'_> {
        let mut settings = vec![
            // what the disassembler of the injector decodes: the tests are 64-bit code
            ("VMSIFTER_X86__EXEC_MODE", "64".to_string()),
            ("VMSIFTER_REFRESH_FREQUENCY", "7".to_string()),
            ("VMSIFTER_INSN_BUF_SIZE", self.insn_buf_size.to_string()),
            ("VMSIFTER_FUZZER__DRIZZLER__SEED", self.seed.to_string()),
            ("VMSIFTER_FUZZER__DRIZZLER__NUM_SEEDS", self.num_seeds.to_string()),
            ("VMSIFTER_FUZZER__DRIZZLER__INJECTIONS", self.injections.to_string()),
            (
                "VMSIFTER_FUZZER__DRIZZLER__AGGRESSIVE",
                (self.aggressive as u8).to_string(),
            ),
        ];
        if let Some(model) = self.model {
            settings.push(("DUMMY_INJECTOR_MODEL", model.to_string()));
        }
        if let Some(max) = self.max {
            settings.push(("DUMMY_INJECTOR_MAX", max.to_string()));
        }
        Differential {
            name: self.name,
            mode: "DRIZZLER",
            params: vec![],
            settings,
            workers: self.workers,
        }
    }
}

/// The Python version, as `Differential` runs it, when it is expected to fail.
fn python(host: &Path, seed: &str, insn_buf_size: &str) -> Output {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    Command::new(env::var("VMSIFTER_PYTHON").unwrap_or("python3".to_string()))
        .arg(manifest.join("tests/python_fuzzer.py"))
        .args([DUMMY_INJECTOR, "DRIZZLER", "1"])
        .env("PYTHONPATH", manifest.parent().unwrap())
        .env("VMSIFTER_WORKDIR", host.join("python"))
        .env("VMSIFTER_INJECTOR__XENVM__INJECTOR_PATH", DUMMY_INJECTOR)
        .env("VMSIFTER_FUZZER__DRIZZLER__SEED", seed)
        .env("VMSIFTER_INSN_BUF_SIZE", insn_buf_size)
        .current_dir(host)
        .output()
        .unwrap()
}

#[test]
#[ignore = "needs VMSIFTER_PYTHON, an interpreter that can import vmsifter"]
fn same_as_python() {
    // VMSIFTER_SCENARIO: run only the scenarios whose name contains it
    let only = env::var("VMSIFTER_SCENARIO").unwrap_or_default();
    println!(
        "{:<13} {:>7} {:>10} {:>6} {:>8} {:>8}  covers",
        "scenario", "workers", "executions", "valid", "invalid", "progress"
    );
    for scenario in SCENARIOS.iter().filter(|s| s.name.contains(&only)) {
        let same = scenario.differential().compare();
        println!(
            "{:<13} {:>7} {:>10} {:>6} {:>8} {:>8}  {}",
            scenario.name, scenario.workers, same.executions, same.valid, same.invalid, same.progress, scenario.covers
        );
        // each run is logged once, but the last ones of a run cut short
        let logged = same.valid + same.invalid;
        match scenario.name {
            "default" | "aggressive" | "injections-1" => assert_eq!((same.executions, logged), (240, 240)),
            "seeds-3" => assert_eq!((same.executions, logged), (720, 720)),
            "buffer-500" => assert_eq!((same.executions, logged), (10, 10)),
            "workers-2" => assert_eq!((same.executions, logged), (480, 480)),
            "hash" => assert!(same.executions > 240 && logged == 240 && same.invalid > 0),
            _ => assert!(same.executions == 1200 && logged > 1000),
        }
    }

    if !only.is_empty() {
        return;
    }
    // What `Differential` cannot compare: the seeds and buffers neither version starts with.
    // (what, seed, buffer size, how each version says it)
    let refused = [
        (
            "first test larger than the buffer",
            "0",
            "15",
            "INSN_BUF_SIZE",
            "StopIteration",
        ),
        (
            "first test starting with a prefix byte",
            "12",
            "8192",
            "prefix byte",
            "TypeError",
        ),
    ];
    for (what, seed, insn_buf_size, rust_error, python_error) in refused {
        let host = fake_host("diff-drizzler-refused");
        let rust = vmsifter(&host)
            .args([
                "-m",
                "DRIZZLER",
                "--drizzler-seed",
                seed,
                "--insn-buf-size",
                insn_buf_size,
            ])
            .output()
            .unwrap();
        let python = python(&host, seed, insn_buf_size);
        let (rust_stderr, python_stderr) = (
            String::from_utf8_lossy(&rust.stderr),
            String::from_utf8_lossy(&python.stderr),
        );
        assert!(
            !rust.status.success() && rust_stderr.contains(rust_error),
            "{rust_stderr}"
        );
        assert!(
            !python.status.success() && python_stderr.contains(python_error),
            "{python_stderr}"
        );
        // nothing ran: no parent VM, no injector
        assert!(!host.join("calls").exists() && !host.join("python/injector_0.sock.trace").exists());
        println!("refused by both: {what} (seed {seed}, {insn_buf_size} bytes)");
        fs::remove_dir_all(host).unwrap();
    }
}

/// Without Python: the injectors are started for Drizzler, and each worker runs every test.
#[test]
fn workers_run_every_test_on_a_drizzler_injector() {
    let host = fake_host("drizzler-run");
    // the injector, recording how it is started
    let injector = host.join("bin/injector");
    fs::write(
        &injector,
        format!("#!/bin/sh\necho \"injector $*\" >> \"$CALLS\"\nexec {DUMMY_INJECTOR} \"$@\"\n"),
    )
    .unwrap();
    fs::set_permissions(&injector, fs::Permissions::from_mode(0o755)).unwrap();
    let output = vmsifter(&host)
        .env("VMSIFTER_INJECTOR__XENVM__INJECTOR_PATH", &injector)
        .env("DUMMY_INJECTOR_TRACE", "1")
        .env("VMSIFTER_X86__EXEC_MODE", "64")
        // 4 random instructions
        .env("VMSIFTER_FUZZER__DRIZZLER__SEED", "112")
        .env("VMSIFTER_INSN_BUF_SIZE", "100")
        .env("FAKE_MAX_CPU_ID", "3")
        .args(["-m", "drizzler", "--jobs", "2"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

    let calls = lines(&host.join("calls"));
    for pcpu in [2, 3] {
        let started = format!("injector --domid 7 --insn-buf-size 100 --pin-cpu {pcpu} --drizzler --socket ");
        assert!(calls.iter().any(|call| call.starts_with(&started)), "{calls:?}");
    }
    let workdir = host.join("workdir");
    let traces = [2, 3].map(|pcpu| lines(&workdir.join(format!("injector_{pcpu}.sock.trace"))));
    assert_eq!(traces[0].len(), 240);
    assert_eq!(traces[0], traces[1]);
    for id in 0..2 {
        let rows = lines(&workdir.join(format!("results_{id}.csv")));
        assert_eq!(rows.len(), 241);
        // lzcnt r8w, di after the random instructions; the first of them, a nop, is what is decoded
        let first = format!(
            "{},42,vmexit:37,cpu_len:1 drizzler:1.0.0.0.1 assembler_count:8,",
            traces[0][0]
        );
        assert!(
            rows[1].starts_with(&first) && first.contains("66f3440fbdc7,"),
            "{}",
            rows[1]
        );
        assert!(
            rows[240].contains(" drizzler:1.1.19.1.3 assembler_count:16,"),
            "{}",
            rows[240]
        );
        let log = fs::read_to_string(workdir.join(format!("worker_{id}.log"))).unwrap();
        assert!(log.starts_with("Fuzzing range: Undefined\n") && log.contains("Fuzzing complete."));
    }
    fs::remove_dir_all(host).unwrap();
}

#[test]
fn a_first_test_larger_than_the_buffer_fails_the_run() {
    let host = fake_host("drizzler-too-large");
    // the default buffer: 15 bytes
    let output = vmsifter(&host)
        .args(["-m", "DRIZZLER", "--drizzler-seed", "112"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("larger then max allowed: 42 > 15") && stderr.contains("increase INSN_BUF_SIZE"),
        "{stderr}"
    );
    // before any parent VM is created
    let calls = fs::read_to_string(host.join("calls")).unwrap();
    assert!(!calls.contains("xl create"), "{calls}");
    fs::remove_dir_all(host).unwrap();
}
