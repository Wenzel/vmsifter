// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

use std::io;

use crate::config::{Config, InjectorMode};
use crate::result::ExecResult;

pub mod disasm;
pub mod xenvm;

/// Runs instructions for one worker.
pub trait Injector: Send {
    fn exec(&mut self, insn: &[u8]) -> io::Result<ExecResult>;
}

/// What the injectors of a run share (Xen: the parent VM). Created once,
/// dropped after the last injector.
pub trait Backend {
    /// Where workers can run, at most `jobs` of them (Xen: PCPU numbers).
    fn slots(&self, jobs: usize) -> io::Result<Vec<u32>>;
    fn injector(&self, slot: u32) -> io::Result<Box<dyn Injector>>;
}

pub fn backend(cfg: &Config) -> io::Result<Box<dyn Backend>> {
    Ok(match cfg.injector_mode {
        InjectorMode::Xenvm => Box::new(xenvm::XenVm::new(cfg)?),
        InjectorMode::Disasm => Box::new(disasm::Disasm {
            bitness: cfg.exec_mode.bitness(),
        }),
    })
}
