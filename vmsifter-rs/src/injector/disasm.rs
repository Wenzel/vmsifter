// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

use std::{array, io};

use iced_x86::{Decoder, DecoderError, DecoderOptions};

use super::{Backend, Injector};
use crate::result::{
    ExecResult, EPT_EXECUTE, EXIT_EPT, EXIT_MTF, EXIT_NMI, INSN_END, INTR_TYPE_HW_EXC, INTR_VALID, REG_CANARY, RIP,
    VECTOR_INVALID_OPCODE,
};

/// Decodes instead of executing, and reports what the Xen injector would for an
/// instruction without side effect: no VM needed.
#[derive(Clone, Copy)]
pub struct Disasm {
    pub bitness: u32,
}

/// Incomplete: EPT execute fault. Invalid: #UD. Otherwise: monitor trap after the instruction.
// shortcut: iced reports an invalid instruction ending the buffer as incomplete, where a CPU
// raises #UD; to fix before a fuzzer relies on the incomplete signal (tunnel).
pub fn exec(bitness: u32, insn: &[u8]) -> ExecResult {
    let start = INSN_END - insn.len() as u64;
    let mut res = ExecResult {
        regs: array::from_fn(|i| REG_CANARY + i as u64),
        ..Default::default()
    };
    res.regs[RIP] = start;
    let mut decoder = Decoder::new(bitness, insn, DecoderOptions::NONE);
    let decoded = decoder.decode();
    match decoder.last_error() {
        DecoderError::NoMoreBytes => {
            res.reason = EXIT_EPT;
            res.qualification = EPT_EXECUTE;
        }
        DecoderError::InvalidInstruction => {
            res.reason = EXIT_NMI;
            res.intr_info = INTR_VALID | INTR_TYPE_HW_EXC << 8 | VECTOR_INVALID_OPCODE;
        }
        _ => {
            res.reason = EXIT_MTF;
            res.insn_length = decoded.len() as u32;
            res.regs[RIP] = start + decoded.len() as u64;
        }
    }
    res
}

impl Injector for Disasm {
    fn exec(&mut self, insn: &[u8]) -> io::Result<ExecResult> {
        Ok(exec(self.bitness, insn))
    }
}

impl Backend for Disasm {
    fn slots(&self, jobs: usize) -> io::Result<Vec<u32>> {
        Ok((0..jobs as u32).collect())
    }

    fn injector(&self, _slot: u32) -> io::Result<Box<dyn Injector>> {
        Ok(Box::new(*self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcomes() {
        let nop = exec(64, &[0x90, 0x90]);
        assert_eq!((nop.reason, nop.insn_length, nop.regs[RIP]), (EXIT_MTF, 1, 0x9fff));
        assert_eq!(nop.reg_delta_str(), "rip:0x9fff");
        assert_eq!(exec(64, &[0x0f]).type_str(), "vmexit:48 ept:xPTW");
        // push es: valid in 32-bit only
        assert!(exec(64, &[0x06, 0x90]).is_invalid_opcode());
        assert_eq!(exec(32, &[0x06, 0x90]).reason, EXIT_MTF);
    }
}
