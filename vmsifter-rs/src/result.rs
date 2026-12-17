// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

//! What an injector reports for one execution, in VMX terms: every backend
//! describes its outcome as the VMEXIT the Xen injector would have seen.

use std::array;

pub const NB_PERFCT: usize = 7;
pub const NB_REGS: usize = 18;
/// Size of `struct InjectorResultMessage` (injector/main.c).
pub const MSG_SIZE: usize = 256;

pub const REG_NAMES: [&str; NB_REGS] = [
    "rip", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15", "cr2",
];
pub const RIP: usize = 0;
pub const CR2: usize = 17;
/// Register `i` holds `REG_CANARY + i` before each instruction.
pub const REG_CANARY: u64 = 0x1100;
/// The instruction is written so that it ends here; the page after is not executable.
pub const INSN_END: u64 = 0xa000;

pub const EXIT_NMI: u64 = 0;
pub const EXIT_EXTERNAL_INTERRUPT: u64 = 1;
pub const EXIT_MTF: u64 = 37;
pub const EXIT_EPT: u64 = 48;

pub const INTR_VALID: u32 = 1 << 31;
pub const INTR_ERROR_CODE_VALID: u32 = 1 << 11;
pub const INTR_TYPE_EXTERNAL: u32 = 0;
pub const INTR_TYPE_HW_EXC: u32 = 3;
pub const VECTOR_INVALID_OPCODE: u32 = 6;
const VECTOR_DOUBLE_FAULT: u32 = 8;
const VECTOR_PAGE_FAULT: u32 = 14;

pub const EPT_READ: u64 = 1;
pub const EPT_WRITE: u64 = 1 << 1;
pub const EPT_EXECUTE: u64 = 1 << 2;
pub const EPT_GLA_VALID: u64 = 1 << 7;
pub const EPT_GLA_TRANSLATE_ACCESS: u64 = 1 << 8;

const VECTOR_NAMES: [&str; 22] = [
    "div_by_zero",
    "single_step_interrupt",
    "nmi",
    "breakpoint",
    "overflow",
    "bound_range_exceeded",
    "invalid_opcode",
    "coprocessor_unavailable",
    "double_fault",
    "coprocessor_segment_overrun",
    "invalid_task_segment",
    "segment_not_present",
    "stack_segment_fault",
    "general_protection_fault",
    "page_fault",
    "reserved",
    "floating_point_exception",
    "alignment_check",
    "machine_check",
    "simd_floating_point_exception",
    "virtualization_exception",
    "control_protection_exception",
];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExecResult {
    pub reason: u64,
    pub qualification: u64,
    pub stack_value: u64,
    pub perfct: [u64; NB_PERFCT],
    pub regs: [u64; NB_REGS],
    pub gla: u64,
    pub intr_info: u32,
    pub intr_error: u32,
    pub vec_info: u32,
    pub vec_error: u32,
    pub insn_length: u32,
    pub insn_info: u32,
}

/// The u32 fields start after the 29 u64 ones.
const U32_OFFSET: usize = (3 + NB_PERFCT + NB_REGS + 1) * 8;

impl ExecResult {
    pub fn from_bytes(bytes: &[u8; MSG_SIZE]) -> Self {
        let mut u64s = bytes.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap()));
        let mut next = || u64s.next().unwrap();
        let (reason, qualification, stack_value) = (next(), next(), next());
        let perfct = array::from_fn(|_| next());
        let regs = array::from_fn(|_| next());
        let gla = next();
        let [intr_info, intr_error, vec_info, vec_error, insn_length, insn_info] =
            array::from_fn(|i| u32::from_le_bytes(bytes[U32_OFFSET + 4 * i..][..4].try_into().unwrap()));
        Self {
            reason,
            qualification,
            stack_value,
            perfct,
            regs,
            gla,
            intr_info,
            intr_error,
            vec_info,
            vec_error,
            insn_length,
            insn_info,
        }
    }

    pub fn to_bytes(&self) -> [u8; MSG_SIZE] {
        let mut bytes = [0; MSG_SIZE];
        let u64s = [self.reason, self.qualification, self.stack_value]
            .into_iter()
            .chain(self.perfct)
            .chain(self.regs)
            .chain([self.gla]);
        for (chunk, v) in bytes.chunks_exact_mut(8).zip(u64s) {
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        let u32s = [
            self.intr_info,
            self.intr_error,
            self.vec_info,
            self.vec_error,
            self.insn_length,
            self.insn_info,
        ];
        for (chunk, v) in bytes[U32_OFFSET..].chunks_exact_mut(4).zip(u32s) {
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        bytes
    }

    /// Nothing was learned about the instruction: it has to run again.
    pub fn is_interrupted(&self) -> bool {
        self.reason == EXIT_EXTERNAL_INTERRUPT
    }

    /// What makes two results "the same" for a fuzzer watching for a change: the exit
    /// reason, with the access of an EPT violation or the type and vector of an event.
    pub fn kind(&self) -> (u64, u64) {
        let detail = match self.reason {
            EXIT_EPT => self.qualification & (EPT_READ | EPT_WRITE | EPT_EXECUTE),
            EXIT_NMI if self.intr_info & INTR_VALID != 0 => (self.intr_info & (INTR_VALID | 0x7ff)) as u64,
            _ => 0,
        };
        (self.reason, detail)
    }

    pub fn is_invalid_opcode(&self) -> bool {
        self.reason == EXIT_NMI && self.intr_info & INTR_VALID != 0 && self.vector() == VECTOR_INVALID_OPCODE
    }

    fn intr_type(&self) -> u32 {
        (self.intr_info >> 8) & 7
    }

    fn vector(&self) -> u32 {
        self.intr_info & 0xff
    }

    /// `exit-type` CSV column.
    pub fn type_str(&self) -> String {
        match self.reason {
            EXIT_EXTERNAL_INTERRUPT => "interrupted".to_string(),
            EXIT_NMI if self.intr_info & INTR_VALID == 0 => "vmexit:0 interrupt_type:invalid".to_string(),
            EXIT_NMI => {
                let ty = match self.intr_type() {
                    INTR_TYPE_EXTERNAL => "external".to_string(),
                    2 => "nmi".to_string(),
                    INTR_TYPE_HW_EXC => "hw_exc".to_string(),
                    5 => "priv_sw_exc".to_string(),
                    6 => "sw_exc".to_string(),
                    n => format!("undefined{n}"),
                };
                let vector = self.vector();
                if self.intr_type() == INTR_TYPE_EXTERNAL {
                    return format!("vmexit:0 interrupt_type:{ty} external_vector:{vector:#x}");
                }
                let name = VECTOR_NAMES
                    .get(vector as usize)
                    .map_or_else(|| format!("undefined{vector}"), |n| n.to_string());
                let mut s = format!("vmexit:0 interrupt_type:{ty} interrupt_vector:{name}");
                if vector == VECTOR_PAGE_FAULT && self.intr_info & INTR_ERROR_CODE_VALID != 0 {
                    // page fault error code: bit 0 present, 1 write, 3 reserved, 4 execute
                    let ec = self.intr_error;
                    s += if ec & 2 != 0 { ":w" } else { ":r" };
                    s += if ec & 16 != 0 { "x" } else { "" };
                    s += if ec & 1 != 0 { "p" } else { "" };
                    s += if ec & 8 != 0 { "RSVD" } else { "" };
                }
                s
            }
            EXIT_EPT => {
                let q = self.qualification;
                let mut s = "vmexit:48 ept:".to_string();
                s += if q & EPT_READ != 0 { "r" } else { "" };
                s += if q & EPT_WRITE != 0 { "w" } else { "" };
                s += if q & EPT_EXECUTE != 0 { "x" } else { "" };
                // the fault happened during the page table walk
                if q & EPT_GLA_VALID == 0 || q & EPT_GLA_TRANSLATE_ACCESS == 0 {
                    s += "PTW";
                }
                s
            }
            reason => format!("vmexit:{reason}"),
        }
    }

    /// `misc` CSV column.
    pub fn misc_str(&self) -> String {
        let mut s = format!("cpu_len:{}", self.insn_length);
        for (name, v) in [
            ("insn_info", self.insn_info),
            ("vec_info", self.vec_info),
            ("vec_error", self.vec_error),
        ] {
            if v != 0 {
                s += &format!(" {name}:{v}");
            }
        }
        match self.reason {
            EXIT_NMI if self.intr_info & INTR_VALID != 0 && self.intr_type() != INTR_TYPE_EXTERNAL => {
                if self.vector() != VECTOR_PAGE_FAULT {
                    s += &format!(" stack:{:#x}", self.stack_value);
                }
                s += &format!(" cr2:{:#x}", self.regs[CR2]);
                let double_fault = self.intr_type() == INTR_TYPE_HW_EXC && self.vector() == VECTOR_DOUBLE_FAULT;
                if !double_fault && self.intr_info & (1 << 12) != 0 {
                    s += " nmi_unblocking_due_to_iret";
                }
            }
            EXIT_EPT if self.qualification & EPT_GLA_VALID != 0 && self.gla != 0 => {
                s += &format!(" gla:{:#x}", self.gla)
            }
            _ => {}
        }
        s
    }

    /// `reg-delta` CSV column: RIP, then every register that lost its canary. CR2 is in `misc`.
    pub fn reg_delta_str(&self) -> String {
        let delta: Vec<String> = (0..CR2)
            .filter(|&i| i == RIP || self.regs[i] != REG_CANARY + i as u64)
            .map(|i| format!("{}:{:#x}", REG_NAMES[i], self.regs[i]))
            .collect();
        delta.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canaries(rip: u64) -> [u64; NB_REGS] {
        let mut regs = array::from_fn(|i| REG_CANARY + i as u64);
        regs[RIP] = rip;
        regs
    }

    #[test]
    fn wire_layout() {
        let res = ExecResult {
            reason: 48,
            perfct: [1, 2, 3, 4, 5, 6, 7],
            regs: canaries(0x9fff),
            gla: 0xb000,
            intr_info: 0x8000_0306,
            insn_info: 9,
            ..Default::default()
        };
        let bytes = res.to_bytes();
        assert_eq!(bytes[80..88], 0x9fffu64.to_le_bytes()); // regs[0]
        assert_eq!(bytes[232..236], 0x8000_0306u32.to_le_bytes()); // intr_info
        assert_eq!(bytes[252..256], 9u32.to_le_bytes()); // insn_info
        assert_eq!(ExecResult::from_bytes(&bytes), res);
    }

    #[test]
    fn invalid_opcode() {
        let res = ExecResult {
            intr_info: 0x8000_0306,
            stack_value: 0x1234,
            regs: canaries(0x9fff),
            ..Default::default()
        };
        assert!(res.is_invalid_opcode());
        assert_eq!(
            res.type_str(),
            "vmexit:0 interrupt_type:hw_exc interrupt_vector:invalid_opcode"
        );
        assert_eq!(res.misc_str(), "cpu_len:0 stack:0x1234 cr2:0x1111");
        assert_eq!(res.reg_delta_str(), "rip:0x9fff");
    }

    #[test]
    fn page_fault() {
        let mut regs = canaries(0x9ffd);
        regs[CR2] = 0xdead;
        let res = ExecResult {
            intr_info: 0x8000_1b0e,
            intr_error: 3,
            insn_length: 3,
            regs,
            ..Default::default()
        };
        assert!(!res.is_invalid_opcode());
        assert_eq!(
            res.type_str(),
            "vmexit:0 interrupt_type:hw_exc interrupt_vector:page_fault:wp"
        );
        assert_eq!(res.misc_str(), "cpu_len:3 cr2:0xdead nmi_unblocking_due_to_iret");
    }

    #[test]
    fn nmi_exit_without_event() {
        let res = ExecResult::default();
        assert_eq!(res.type_str(), "vmexit:0 interrupt_type:invalid");
        assert_eq!(res.misc_str(), "cpu_len:0");
        let external = ExecResult {
            intr_info: 0x8000_0020,
            ..Default::default()
        };
        assert_eq!(
            external.type_str(),
            "vmexit:0 interrupt_type:external external_vector:0x20"
        );
    }

    #[test]
    fn ept() {
        let fetch = ExecResult {
            reason: EXIT_EPT,
            qualification: EPT_EXECUTE,
            ..Default::default()
        };
        assert_eq!(fetch.type_str(), "vmexit:48 ept:xPTW");
        let read = ExecResult {
            reason: EXIT_EPT,
            qualification: EPT_READ | EPT_GLA_VALID | EPT_GLA_TRANSLATE_ACCESS,
            gla: 0xb000,
            insn_length: 3,
            vec_info: 5,
            ..Default::default()
        };
        assert_eq!(read.type_str(), "vmexit:48 ept:r");
        assert_eq!(read.misc_str(), "cpu_len:3 vec_info:5 gla:0xb000");
    }

    #[test]
    fn other_exit_and_register_delta() {
        let mut regs = canaries(0xa000);
        regs[1] = 0;
        regs[16] = 0xffff_ffff;
        regs[CR2] = 0;
        let res = ExecResult {
            reason: EXIT_MTF,
            regs,
            ..Default::default()
        };
        assert_eq!(res.type_str(), "vmexit:37");
        assert_eq!(res.reg_delta_str(), "rip:0xa000 rax:0x0 r15:0xffffffff");
        assert!(!res.is_interrupted());
    }
}
