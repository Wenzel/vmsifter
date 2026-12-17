// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

//! Stands in for the C injector (injector/main.c) in integration tests: same command
//! line, same socket protocol, a model instead of a VM.
//!
//! `--setup`: succeeds, or fails when DUMMY_INJECTOR_FAIL_SETUP is set.
//! DUMMY_INJECTOR_STALL: `setup` never ends the setup, `exec` never answers an instruction,
//! like an injector whose VM hangs.
//! `--socket <path>`: answers instructions until the socket is closed.
//!
//! The model is a disassembler, 64-bit when VMSIFTER_X86__EXEC_MODE is 64, 32-bit
//! otherwise. With DUMMY_INJECTOR_MODEL=hash:<seed>:<incomplete>, results are made
//! up from a hash of the instruction instead: every kind of result a CPU can give,
//! `incomplete` instructions out of 1024 needing more bytes. Two fuzzers given the
//! same model can then be compared on paths a real instruction set seldom takes.
//!
//! DUMMY_INJECTOR_MAX=<n>: close the socket after n instructions.
//! DUMMY_INJECTOR_TRACE: write every instruction received to `<socket>.trace`.

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::process::ExitCode;
use std::{array, env};

use socket2::{Domain, SockAddr, Socket, Type};
use vmsifter::hex;
use vmsifter::injector::disasm;
use vmsifter::result::{
    ExecResult, CR2, EPT_EXECUTE, EXIT_EPT, EXIT_EXTERNAL_INTERRUPT, EXIT_NMI, INSN_END, INTR_TYPE_HW_EXC, INTR_VALID,
    REG_CANARY, RIP, VECTOR_INVALID_OPCODE,
};

// splitmix64 finalizer
fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

struct HashModel {
    seed: u64,
    /// Instructions out of 1024 that are incomplete.
    incomplete: u64,
    count: u64,
}

impl HashModel {
    fn exec(&mut self, insn: &[u8]) -> ExecResult {
        let len = insn.len() as u64;
        let mut res = ExecResult {
            regs: array::from_fn(|i| REG_CANARY + i as u64),
            ..Default::default()
        };
        res.regs[RIP] = INSN_END - len;
        // interrupted now and then, whatever the instruction: it is sent again
        self.count += 1;
        if mix(self.seed ^ self.count.wrapping_mul(0x9E37_79B9_7F4A_7C15)).is_multiple_of(16) {
            res.reason = EXIT_EXTERNAL_INTERRUPT;
            return res;
        }
        // The result depends on all the bytes but, for some instructions, not on the low
        // 4 or 8 bits of the last one: results then come in runs, as they do on a CPU.
        let (last, head) = insn.split_last().unwrap();
        let head_hash = head.iter().fold(mix(self.seed), |h, &b| mix(h ^ (b as u64 + 1)));
        let ignored_bits = [0, 0, 4, 8][(head_hash % 4) as usize];
        let mut bits = mix(head_hash ^ ((*last as u64 >> ignored_bits) + 0x100));
        let mut take = |n: u64| {
            bits = mix(bits);
            bits % n
        };

        res.insn_length = match take(8) {
            0..=4 => len,
            5 => 0,
            6 => take(len + 1),
            _ => len + 1,
        } as u32;
        res.perfct = array::from_fn(|_| take(1000));
        res.stack_value = take(1 << 40);
        if take(4) == 0 {
            res.regs[1 + take(16) as usize] = take(1 << 40);
            res.regs[RIP] += take(3);
        }
        let kind = take(1024);
        if kind < self.incomplete {
            res.reason = EXIT_EPT;
            res.qualification = EPT_EXECUTE | take(2) | take(64) << 3;
        } else if kind < self.incomplete + 64 {
            // read / write EPT violation, with or without a valid linear address
            res.reason = EXIT_EPT;
            res.qualification = (1 + take(3)) | take(64) << 3;
            res.gla = take(1 << 32);
        } else if kind < self.incomplete + 264 {
            res.reason = EXIT_NMI;
            res.intr_info = INTR_VALID | INTR_TYPE_HW_EXC << 8 | VECTOR_INVALID_OPCODE;
        } else if kind < self.incomplete + 384 {
            // another exception, with or without an error code
            res.reason = EXIT_NMI;
            let vector = [0, 1, 3, 4, 5, 8, 12, 13, 14, 14, 17][take(11) as usize];
            res.intr_info =
                INTR_VALID | INTR_TYPE_HW_EXC << 8 | vector | (take(2) as u32) << 11 | (take(2) as u32) << 12;
            res.intr_error = take(32) as u32;
            res.qualification = take(1 << 32);
            res.regs[CR2] = take(1 << 32);
        } else if kind < self.incomplete + 404 {
            // no valid event
            res.reason = EXIT_NMI;
            res.intr_info = 0x306;
        } else if kind < self.incomplete + 424 {
            // external interrupt, NMI, software exceptions
            res.reason = EXIT_NMI;
            res.intr_info = INTR_VALID | [0, 2, 5, 6][take(4) as usize] << 8 | [2, 3, 4][take(3) as usize];
        } else {
            res.reason = [37, 37, 37, 37, 30, 12, 10, 2, 18, 55, 9999][take(11) as usize];
            res.insn_info = (take(3) * take(1 << 30)) as u32;
            if take(8) == 0 {
                res.vec_info = take(1 << 31) as u32;
                res.vec_error = take(3) as u32;
            }
        }
        res
    }
}

fn serve(socket: &str) -> io::Result<()> {
    let bitness = if env::var("VMSIFTER_X86__EXEC_MODE").is_ok_and(|m| m == "64") {
        64
    } else {
        32
    };
    let mut hash_model = match env::var("DUMMY_INJECTOR_MODEL") {
        Ok(model) => {
            let mut params = model
                .strip_prefix("hash:")
                .unwrap_or_default()
                .split(':')
                .map(str::parse);
            match (params.next(), params.next()) {
                (Some(Ok(seed)), Some(Ok(incomplete))) => Some(HashModel {
                    seed,
                    incomplete,
                    count: 0,
                }),
                _ => {
                    return Err(io::Error::other(format!(
                        "DUMMY_INJECTOR_MODEL={model}: expected hash:<seed>:<incomplete>"
                    )))
                }
            }
        }
        Err(_) => None,
    };
    let max: Option<u64> = env::var("DUMMY_INJECTOR_MAX").ok().and_then(|max| max.parse().ok());
    let mut trace = match env::var_os("DUMMY_INJECTOR_TRACE") {
        Some(_) => Some(BufWriter::new(File::create(format!("{socket}.trace"))?)),
        None => None,
    };

    let mut conn = Socket::new(Domain::UNIX, Type::SEQPACKET, None)?;
    conn.connect(&SockAddr::unix(socket)?)?;
    conn.write_all(&ExecResult::default().to_bytes())?;
    // room for a Drizzler test
    let mut insn = [0; 1 << 16];
    let mut count = 0;
    while max.is_none_or(|max| count < max) {
        let n = conn.read(&mut insn)?;
        if n == 0 {
            break;
        }
        if env::var("DUMMY_INJECTOR_STALL").as_deref() == Ok("exec") {
            loop {
                std::thread::park();
            }
        }
        count += 1;
        let insn = &insn[..n];
        if let Some(trace) = &mut trace {
            writeln!(trace, "{}", hex(insn))?;
        }
        let res = match &mut hash_model {
            Some(model) => model.exec(insn),
            None => disasm::exec(bitness, insn),
        };
        conn.write_all(&res.to_bytes())?;
    }
    match &mut trace {
        Some(trace) => trace.flush(),
        None => Ok(()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--setup") {
        if env::var("DUMMY_INJECTOR_STALL").as_deref() == Ok("setup") {
            loop {
                std::thread::park();
            }
        }
        return if env::var_os("DUMMY_INJECTOR_FAIL_SETUP").is_some() {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    }
    let Some(socket) = args.iter().position(|a| a == "--socket").and_then(|i| args.get(i + 1)) else {
        eprintln!("Need either --setup or --socket");
        return ExitCode::FAILURE;
    };
    match serve(socket) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("dummy-injector: {e}");
            ExitCode::FAILURE
        }
    }
}
