// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

//! VMSifter: differential CPU instruction fuzzing.
//!
//! A `Fuzzer` proposes instructions, an `Injector` runs them and reports an
//! `ExecResult`, one worker thread per injector ties both together and logs to CSV.

pub mod config;
pub mod fuzzer;
pub mod injector;
pub mod output;
pub mod result;
pub mod worker;

/// Hexadecimal form used in the CSV and the logs: `0f0b`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The same with a space between the bytes, for the logs and the display that show them one by one: `0f 0b`.
pub fn hex_spaced(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}
