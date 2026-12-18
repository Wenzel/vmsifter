// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

//! Compare two results files row by row: two runs of the same fuzzer, two versions
//! of VMSifter or two machines. Reads both files once, whatever their size.
//!
//! usage: csvdiff <a.csv> <b.csv>
//!
//! Rows differ when their instruction, length, exit-type, misc or reg-delta differ.
//! What changes from one run to the next on the same CPU is not a difference:
//! - the performance counters: mismatches are counted per counter;
//! - the order of the registers in reg-delta (the Python version has no fixed one);
//! - `insn_info` on I/O exits (vmexit:30), where the CPU leaves most of its bits undefined;
//! - `cpu_len` on hardware exceptions, where the CPU leaves the instruction length undefined;
//! - the values RDTSC, RDTSCP, RDRAND and RDSEED leave in the registers.
//!
//! Exit status: 0 same, 1 different, 2 cannot compare.

use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::process::ExitCode;

use iced_x86::{Decoder, DecoderOptions, Mnemonic};

const COLUMNS: [&str; 12] = [
    "insn",
    "length",
    "exit-type",
    "misc",
    "pfct1",
    "pfct2",
    "pfct3",
    "pfct4",
    "pfct5",
    "pfct6",
    "pfct7",
    "reg-delta",
];
/// Differences printed in full.
const SHOWN: u64 = 20;

fn sorted_tokens(field: &str) -> Vec<&str> {
    let mut tokens: Vec<&str> = field.split(' ').collect();
    tokens.sort_unstable();
    tokens
}

/// The tokens of a misc field, but the one of this key.
fn without<'a>(misc: &'a str, key: &'a str) -> impl Iterator<Item = &'a str> {
    misc.split(' ').filter(move |token| !token.starts_with(key))
}

/// An instruction that reads the time or a random number: what it leaves in the registers
/// is another value at each execution.
fn time_or_random(insn: &str) -> bool {
    let bytes: Option<Vec<u8>> = (0..insn.len())
        .step_by(2)
        .map(|at| insn.get(at..at + 2).and_then(|byte| u8::from_str_radix(byte, 16).ok()))
        .collect();
    let Some(bytes) = bytes else { return false };
    // these four are the same instructions in 32-bit
    let decoded = Decoder::new(64, &bytes, DecoderOptions::NONE).decode();
    decoded.len() == bytes.len()
        && matches!(
            decoded.mnemonic(),
            Mnemonic::Rdtsc | Mnemonic::Rdtscp | Mnemonic::Rdrand | Mnemonic::Rdseed
        )
}

/// The registers of a reg-delta, without their values.
fn sorted_registers(field: &str) -> Vec<&str> {
    sorted_tokens(field)
        .into_iter()
        .map(|token| token.split_once(':').map_or(token, |(register, _)| register))
        .collect()
}

/// Read a row without its line end. None at the end of the file.
fn read_row(reader: &mut impl BufRead, row: &mut String) -> io::Result<Option<()>> {
    row.clear();
    if reader.read_line(row)? == 0 {
        return Ok(None);
    }
    row.truncate(row.trim_end_matches(['\r', '\n']).len());
    Ok(Some(()))
}

fn run(path_a: &str, path_b: &str) -> io::Result<bool> {
    let open = |path: &str| {
        File::open(path)
            .map(|f| BufReader::with_capacity(1 << 20, f))
            .map_err(|e| io::Error::other(format!("{path}: {e}")))
    };
    let (mut a, mut b) = (open(path_a)?, open(path_b)?);
    let (mut row_a, mut row_b) = (String::new(), String::new());
    for (path, reader, row) in [(path_a, &mut a, &mut row_a), (path_b, &mut b, &mut row_b)] {
        read_row(reader, row)?;
        if *row != COLUMNS.join(",") {
            return Err(io::Error::other(format!(
                "{path}: not a results file, its first line is {row:?}"
            )));
        }
    }

    let (mut rows, mut different) = (0u64, 0u64);
    // per column: rows that differ, or for the counters, rows where they do not match
    let mut by_column = [0u64; COLUMNS.len()];
    let mut insn_info_ignored = 0u64;
    let mut cpu_len_ignored = 0u64;
    let mut time_or_random_ignored = 0u64;
    let mut line = 1u64;
    loop {
        let (more_a, more_b) = (read_row(&mut a, &mut row_a)?, read_row(&mut b, &mut row_b)?);
        if more_a.is_none() || more_b.is_none() {
            // count what one file has more
            let (path, reader, row, mut extra) = match (more_a, more_b) {
                (None, None) => break,
                (Some(()), _) => (path_a, &mut a, &mut row_a, 1u64),
                _ => (path_b, &mut b, &mut row_b, 1u64),
            };
            while read_row(reader, row)?.is_some() {
                extra += 1;
            }
            println!("{path} has {extra} more row(s)");
            different += extra;
            break;
        }
        line += 1;
        rows += 1;
        // the same partial row at the end of two interrupted runs is not a row that matches
        if row_a == row_b && row_a.split(',').count() == COLUMNS.len() {
            continue;
        }
        let (fields_a, fields_b): (Vec<&str>, Vec<&str>) = (row_a.split(',').collect(), row_b.split(',').collect());
        if fields_a.len() != COLUMNS.len() || fields_b.len() != COLUMNS.len() {
            // a run that was interrupted ends on a partial row
            println!("line {line}: incomplete row\n  a: {row_a}\n  b: {row_b}");
            different += 1;
            continue;
        }
        let mut differs = vec![];
        for (column, name) in COLUMNS.iter().enumerate() {
            let (field_a, field_b) = (fields_a[column], fields_b[column]);
            if field_a == field_b {
                continue;
            }
            match *name {
                "reg-delta" if sorted_tokens(field_a) == sorted_tokens(field_b) => {}
                "reg-delta"
                    if time_or_random(fields_a[0]) && sorted_registers(field_a) == sorted_registers(field_b) =>
                {
                    time_or_random_ignored += 1
                }
                "misc"
                    if fields_a[2] == "vmexit:30"
                        && without(field_a, "insn_info:").eq(without(field_b, "insn_info:")) =>
                {
                    insn_info_ignored += 1
                }
                "misc"
                    if fields_a[2].contains("interrupt_type:hw_exc")
                        && without(field_a, "cpu_len:").eq(without(field_b, "cpu_len:")) =>
                {
                    cpu_len_ignored += 1
                }
                name if name.starts_with("pfct") => by_column[column] += 1,
                _ => {
                    by_column[column] += 1;
                    differs.push(*name);
                }
            }
        }
        if !differs.is_empty() {
            different += 1;
            if different <= SHOWN {
                println!("line {line}: {} differ\n  a: {row_a}\n  b: {row_b}", differs.join(", "));
            }
        }
    }

    println!("{rows} rows compared, {different} different");
    for (name, count) in COLUMNS.iter().zip(by_column) {
        if count != 0 && !name.starts_with("pfct") {
            println!("  {name}: {count} rows differ");
        }
    }
    if insn_info_ignored != 0 {
        println!("  insn_info of I/O exits: {insn_info_ignored} rows not matching, ignored");
    }
    if cpu_len_ignored != 0 {
        println!("  cpu_len of hardware exceptions: {cpu_len_ignored} rows not matching, ignored");
    }
    if time_or_random_ignored != 0 {
        println!("  registers of RDTSC, RDTSCP, RDRAND, RDSEED: {time_or_random_ignored} rows not matching, ignored");
    }
    for (name, count) in COLUMNS.iter().zip(by_column) {
        if name.starts_with("pfct") {
            println!(
                "  {name}: {count} rows not matching ({:.1}%), ignored",
                count as f64 * 100.0 / rows.max(1) as f64
            );
        }
    }
    Ok(different == 0)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let [_, a, b] = args.as_slice() else {
        eprintln!("usage: csvdiff <a.csv> <b.csv>");
        return ExitCode::from(2);
    };
    match run(a, b) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("csvdiff: {e}");
            ExitCode::from(2)
        }
    }
}
