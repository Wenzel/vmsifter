//! `csvdiff`: what is a difference between two results files, and what is not.

use std::process::Command;
use std::{env, fs, process};

const HEADER: &str = "insn,length,exit-type,misc,pfct1,pfct2,pfct3,pfct4,pfct5,pfct6,pfct7,reg-delta";

/// Exit status and output of `csvdiff` on two files made of these rows.
fn csvdiff(test: &str, a: &[&str], b: &[&str]) -> (i32, String) {
    let dir = env::temp_dir().join(format!("vmsifter-test-csvdiff-{test}-{}", process::id()));
    fs::create_dir_all(&dir).unwrap();
    for (name, rows) in [("a.csv", a), ("b.csv", b)] {
        fs::write(dir.join(name), format!("{HEADER}\r\n{}\r\n", rows.join("\r\n"))).unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_csvdiff"))
        .args([dir.join("a.csv"), dir.join("b.csv")])
        .output()
        .unwrap();
    fs::remove_dir_all(dir).unwrap();
    (output.status.code().unwrap(), String::from_utf8(output.stdout).unwrap())
}

#[test]
fn run_to_run_noise_is_not_a_difference() {
    let (status, output) = csvdiff(
        "noise",
        &[
            "90,1,vmexit:37,cpu_len:1,3,10,20,0,0,0,0,rip:0xa000 rax:0x1",
            "6f,1,vmexit:30,cpu_len:1 insn_info:281118856,3,10,20,0,0,0,0,rip:0x9fff",
            "0f31,2,vmexit:37,cpu_len:2,3,10,20,0,0,0,0,rip:0xa000 rax:0xb3939f8d rdx:0x4",
            "0fc7f1,3,vmexit:37,cpu_len:3,3,10,20,0,0,0,0,rip:0xa000 rcx:0x3ae849ad",
            "f07190,3,vmexit:0 interrupt_type:hw_exc interrupt_vector:invalid_opcode,cpu_len:0 cr2:0x1111,3,10,20,0,0,0,0,rip:0x9ffd",
        ],
        &[
            // counters, order of the registers
            "90,1,vmexit:37,cpu_len:1,3,11,21,0,0,0,0,rax:0x1 rip:0xa000",
            // insn_info of an I/O exit
            "6f,1,vmexit:30,cpu_len:1 insn_info:1074366624,3,10,20,0,0,0,0,rip:0x9fff",
            // the time, a random number
            "0f31,2,vmexit:37,cpu_len:2,3,10,20,0,0,0,0,rip:0xa000 rax:0xb38cc70f rdx:0x0",
            "0fc7f1,3,vmexit:37,cpu_len:3,3,10,20,0,0,0,0,rip:0xa000 rcx:0xa49a173",
            // the instruction length of a hardware exception
            "f07190,3,vmexit:0 interrupt_type:hw_exc interrupt_vector:invalid_opcode,cpu_len:2 cr2:0x1111,3,10,20,0,0,0,0,rip:0x9ffd",
        ],
    );
    assert_eq!(status, 0, "{output}");
    assert!(output.contains("5 rows compared, 0 different"), "{output}");
    assert!(output.contains("pfct2: 1 rows not matching (20.0%)"), "{output}");
    assert!(output.contains("insn_info of I/O exits: 1 rows"), "{output}");
    assert!(output.contains("cpu_len of hardware exceptions: 1 rows"), "{output}");
    assert!(output.contains("RDTSC, RDTSCP, RDRAND, RDSEED: 2 rows"), "{output}");
}

#[test]
fn a_time_or_random_instruction_that_writes_other_registers_is_a_difference() {
    let (status, output) = csvdiff(
        "random",
        &["0f31,2,vmexit:37,cpu_len:2,3,10,20,0,0,0,0,rip:0xa000 rax:0x1 rdx:0x4"],
        &["0f31,2,vmexit:37,cpu_len:2,3,10,20,0,0,0,0,rip:0xa000 rax:0x2"],
    );
    assert_eq!(status, 1, "{output}");
    assert!(output.contains("line 2: reg-delta differ"), "{output}");
}

#[test]
fn the_same_partial_row_in_both_files_is_not_a_match() {
    let row = "90,1,vmexit:37,cpu_len:1,3,10,20,0,0,0,0,rip:0xa000";
    // two runs interrupted while writing the same row
    let (status, output) = csvdiff("partial", &[row, "0f0b,2,vmex"], &[row, "0f0b,2,vmex"]);
    assert_eq!(status, 1, "{output}");
    assert!(output.contains("line 3: incomplete row"), "{output}");
    assert!(output.contains("2 rows compared, 1 different"), "{output}");
}

#[test]
fn differences_are_located() {
    let (status, output) = csvdiff(
        "differences",
        &[
            "90,1,vmexit:37,cpu_len:1,3,10,20,0,0,0,0,rip:0xa000",
            "0f0b,2,vmexit:37,cpu_len:2,3,10,20,0,0,0,0,rip:0xa000",
            // insn_info matters outside I/O exits
            "0f01c1,3,vmexit:18,cpu_len:3 insn_info:5,3,10,20,0,0,0,0,rip:0x9ffd",
            "cc,1,vmexit:37,cpu_len:1,3,10,20,0,0,0,0,rip:0xa000 rax:0x1",
            "c3,1,vmexit:37,cpu_len:1,3,10,20,0,0,0,0,rip:0x1",
        ],
        &[
            "90,1,vmexit:37,cpu_len:1,3,10,20,0,0,0,0,rip:0xa000",
            "0f0b,2,vmexit:0 interrupt_type:hw_exc interrupt_vector:invalid_opcode,cpu_len:2,3,10,20,0,0,0,0,rip:0x9ffe",
            "0f01c1,3,vmexit:18,cpu_len:3 insn_info:6,3,10,20,0,0,0,0,rip:0x9ffd",
            "cc,1,vmexit:37,cpu_len:1,3,10,20,0,0,0,0,rip:0xa000 rax:0x2",
        ],
    );
    assert_eq!(status, 1, "{output}");
    assert!(output.contains("line 3: exit-type, reg-delta differ"), "{output}");
    assert!(output.contains("line 4: misc differ"), "{output}");
    assert!(output.contains("line 5: reg-delta differ"), "{output}");
    assert!(output.contains("a.csv has 1 more row(s)"), "{output}");
    assert!(output.contains("4 rows compared, 4 different"), "{output}");
}
