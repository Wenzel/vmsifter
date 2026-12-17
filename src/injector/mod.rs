// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

use std::io;
use std::sync::atomic::AtomicBool;

use crate::config::{Config, InjectorMode};
use crate::result::ExecResult;

pub mod disasm;
pub mod xenvm;

/// Runs instructions for one worker.
pub trait Injector: Send {
    fn exec(&mut self, insn: &[u8]) -> io::Result<ExecResult>;
}

/// What the injectors of a run share (Xen: the parent VM, created for the first of them).
/// Created once, dropped after the last injector.
pub trait Backend {
    /// Where workers can run, at most `jobs` of them (Xen: PCPU numbers).
    fn slots(&self, jobs: usize) -> io::Result<Vec<u32>>;
    fn injector(&self, slot: u32) -> io::Result<Box<dyn Injector>>;
}

/// `stop` is set to end the run: an injector that waits gives up with `ErrorKind::Interrupted`.
pub fn backend(cfg: &Config, stop: &'static AtomicBool) -> io::Result<Box<dyn Backend>> {
    Ok(match cfg.injector_mode {
        InjectorMode::Xenvm => Box::new(xenvm::XenVm::new(cfg, stop)?),
        InjectorMode::Disasm => Box::new(disasm::Disasm {
            bitness: cfg.exec_mode.bitness(),
        }),
    })
}
