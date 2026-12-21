//! The CSV fuzzer end to end, with the disassembler injector.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::{env, fs, process};

const HEADER: &str = "insn,length,exit-type,misc,pfct1,pfct2,pfct3,pfct4,pfct5,pfct6,pfct7,reg-delta\r\n";

fn tmp(test: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("vmsifter-test-csv-{test}-{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn vmsifter(workdir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vmsifter"))
        .args(["-i", "DISASM", "--workdir"])
        .arg(workdir)
        .args(args)
        .output()
        .unwrap()
}

fn replay(workdir: &Path, input: &Path, args: &[&str]) -> Output {
    vmsifter(workdir, &[&["-m", "CSV", "-e", input.to_str().unwrap()], args].concat())
}

#[test]
fn replays_a_results_file_in_order_then_stops() {
    let dir = tmp("replay");
    let gen = dir.join("gen");
    assert!(vmsifter(&gen, &["-m", "RANDOM", "--seed", "3", "--max-insn", "400"])
        .status
        .success());
    let valid = fs::read_to_string(gen.join("results_0.csv")).unwrap();
    let invalid = fs::read_to_string(gen.join("invalid_instructions_0.csv")).unwrap();
    assert!(valid.lines().count() > 100 && invalid.lines().count() > 10);

    // no --max-insn: the run ends with the file. One worker, whatever --jobs is.
    let out = dir.join("valid");
    assert!(replay(&out, &gen.join("results_0.csv"), &["--jobs", "4"])
        .status
        .success());
    assert_eq!(fs::read_to_string(out.join("results_0.csv")).unwrap(), valid);
    assert_eq!(
        fs::read_to_string(out.join("invalid_instructions_0.csv")).unwrap(),
        HEADER
    );
    assert!(!out.join("results_1.csv").exists());

    let out = dir.join("invalid");
    assert!(replay(&out, &gen.join("invalid_instructions_0.csv"), &[])
        .status
        .success());
    assert_eq!(
        fs::read_to_string(out.join("invalid_instructions_0.csv")).unwrap(),
        invalid
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn diff_only_logs_what_differs_from_the_input() {
    let dir = tmp("diff");
    let input = dir.join("in.csv");
    // columns in another order, \n line ends, an empty line; ud2 did not fault here
    fs::write(
        &input,
        "reg-delta,insn,exit-type\nrip:0xa000,90,vmexit:37\n\nrip:0xa000,0f0b,vmexit:0\n",
    )
    .unwrap();
    assert!(replay(&dir.join("out"), &input, &["--csv-log-diff-only"])
        .status
        .success());
    let results = fs::read_to_string(dir.join("out/results_0.csv")).unwrap();
    let rows: Vec<&str> = results.lines().skip(1).collect();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].starts_with("0f0b,2,vmexit:37,"), "{rows:?}");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn bad_input_fails_the_run() {
    let dir = tmp("bad");
    let no_file = vmsifter(&dir.join("a"), &["-m", "CSV"]);
    assert!(!no_file.status.success());
    assert!(String::from_utf8_lossy(&no_file.stderr).contains("-e <csv_file>"));

    let input = dir.join("in.csv");
    fs::write(&input, format!("insn\r\n90\r\n{}\r\n", "90".repeat(16))).unwrap();
    let too_long = replay(&dir.join("b"), &input, &[]);
    assert!(!too_long.status.success());
    let stderr = String::from_utf8_lossy(&too_long.stderr);
    assert!(stderr.contains("in.csv:3: instruction of 16 bytes"), "{stderr}");
    // what ran before the bad row is kept
    assert_eq!(
        fs::read_to_string(dir.join("b/results_0.csv")).unwrap().lines().count(),
        2
    );

    fs::write(&input, "length\r\n1\r\n").unwrap();
    let no_column = replay(&dir.join("c"), &input, &[]);
    assert!(String::from_utf8_lossy(&no_column.stderr).contains("no insn column"));

    fs::write(&input, "insn\r\n90\r\n").unwrap();
    let no_prefix = replay(
        &dir.join("d"),
        &input,
        &["--prefix", "[]", "--min-prefix-count", "1", "--max-prefix-count", "1"],
    );
    let stderr = String::from_utf8_lossy(&no_prefix.stderr);
    assert!(stderr.contains("prefixes asked for, none in the list"), "{stderr}");
    fs::remove_dir_all(dir).unwrap();
}

/// The prefixes of a tunnel are found by running instructions; those of a replay are still the 11 of the manual.
#[test]
fn prefixes_are_those_of_the_manual_unless_given() {
    let dir = tmp("manual-prefixes");
    let input = dir.join("in.csv");
    fs::write(&input, "insn\r\n90\r\n").unwrap();
    let behind_one = ["--min-prefix-count", "1", "--max-prefix-count", "1"];
    let replayed = |test: &str, args: &[&str]| {
        let out = dir.join(test);
        assert!(replay(&out, &input, &[&behind_one[..], args].concat()).status.success());
        assert!(!out.join("prefix_scores.csv").exists());
        let mut insns = vec![];
        for file in ["results_0.csv", "invalid_instructions_0.csv"] {
            let csv = fs::read_to_string(out.join(file)).unwrap();
            insns.extend(
                csv.lines()
                    .skip(1)
                    .map(|row| row.split(',').next().unwrap().to_string()),
            );
        }
        insns.sort_unstable();
        insns
    };
    assert_eq!(
        replayed("manual", &[]),
        ["2690", "2e90", "3690", "3e90", "6490", "6590", "6690", "6790", "f090", "f290", "f390"]
    );
    // 64-bit as well: no REX byte
    assert_eq!(replayed("manual-64", &["--exec-mode", "64"]).len(), 11);
    assert_eq!(replayed("given", &["--prefix", "[0x48]"]), ["4890"]);
    fs::remove_dir_all(dir).unwrap();
}

mod common;

/// Both versions replay the same file against `dummy-injector`:
///
///     VMSIFTER_PYTHON=/path/to/python cargo test --release --test csv -- --ignored --nocapture
#[test]
#[ignore = "needs VMSIFTER_PYTHON, an interpreter that can import vmsifter"]
fn same_as_python() {
    // instructions of 1 to 13 bytes, a short one first: with prefixes, the first one has to fit
    let dir = tmp("python");
    assert!(vmsifter(
        &dir,
        &[
            "-m",
            "RANDOM",
            "--seed",
            "5",
            "--max-insn",
            "400",
            "--insn-buf-size",
            "13"
        ]
    )
    .status
    .success());
    let rows = fs::read_to_string(dir.join("results_0.csv")).unwrap();
    let (header, rows) = rows.split_once("\r\n").unwrap();
    let input = dir.join("input.csv");
    fs::write(
        &input,
        format!("{header}\r\n90,1,vmexit:37,cpu_len:1,0,0,0,0,0,0,0,rip:0xa000\r\n{rows}"),
    )
    .unwrap();
    let short = dir.join("short.csv");
    fs::write(
        &short,
        fs::read_to_string(&input)
            .unwrap()
            .lines()
            .take(25)
            .collect::<Vec<_>>()
            .join("\r\n"),
    )
    .unwrap();

    // (name, input, exec mode, min and max prefixes, extra bytes, log differences only, model, what it covers)
    let scenarios = [
        ("replay", &input, "32", (0, 0), 0, false, None, "plain replay"),
        (
            "extra-1",
            &input,
            "32",
            (0, 0),
            1,
            false,
            None,
            "256 values of one extra byte",
        ),
        (
            "extra-2",
            &short,
            "64",
            (0, 0),
            2,
            false,
            None,
            "2 extra bytes: only the last one varies",
        ),
        (
            "prefix-1-2",
            &input,
            "32",
            (1, 2),
            0,
            false,
            None,
            "132 prefix sequences; longer ones dropped when they do not fit",
        ),
        (
            "prefix-1-2-64",
            &short,
            "64",
            (1, 2),
            0,
            false,
            None,
            "64-bit: same 132 sequences, REX is not in the list",
        ),
        (
            "prefix-2-3",
            &short,
            "32",
            (2, 3),
            0,
            false,
            None,
            "at least 2 prefixes",
        ),
        (
            "prefix-0-2",
            &input,
            "32",
            (0, 2),
            0,
            false,
            None,
            "no prefix at all when the minimum is 0",
        ),
        (
            "prefix-extra",
            &short,
            "32",
            (1, 1),
            1,
            false,
            None,
            "extra byte restarted behind each prefix",
        ),
        (
            "hash",
            &input,
            "32",
            (1, 1),
            1,
            false,
            Some("hash:21:100"),
            "every result kind, interruptions retried",
        ),
        (
            "diff-only",
            &input,
            "64",
            (0, 0),
            0,
            true,
            None,
            "32-bit results replayed in 64-bit: only the differences are logged",
        ),
        (
            "diff-only-prefix",
            &short,
            "64",
            (1, 1),
            1,
            true,
            None,
            "variations compared with the row they come from",
        ),
    ];
    println!(
        "{:<18} {:>10} {:>9} {:>8} {:>8}  covers",
        "scenario", "executions", "valid", "invalid", "progress"
    );
    for (name, input, exec_mode, (min, max), extra, diff_only, model, covers) in scenarios {
        let mut settings = vec![
            ("VMSIFTER_X86__EXEC_MODE", exec_mode.to_string()),
            ("VMSIFTER_MIN_PREFIX_COUNT", min.to_string()),
            ("VMSIFTER_MAX_PREFIX_COUNT", max.to_string()),
            ("VMSIFTER_EXTRA_BYTE", extra.to_string()),
            ("VMSIFTER_CSV_LOG_DIFF_ONLY", (diff_only as u8).to_string()),
        ];
        settings.extend(model.map(|model| ("DUMMY_INJECTOR_MODEL", model.to_string())));
        let differential = common::Differential {
            name,
            mode: "CSV",
            params: vec![input.to_str().unwrap().to_string()],
            settings,
            workers: 1,
        };
        let same = differential.compare();
        println!(
            "{name:<18} {:>10} {:>9} {:>8} {:>8}  {covers}",
            same.executions, same.valid, same.invalid, same.progress
        );
        if name == "diff-only" {
            assert!(same.valid + same.invalid > 0 && same.valid + same.invalid < same.executions);
        }
    }
    fs::remove_dir_all(dir).unwrap();
}
