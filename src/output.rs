// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

use crate::result::ExecResult;

// \r\n: what Python's csv module writes, kept so that both versions produce the same files
const HEADER: &str = "insn,length,exit-type,misc,pfct1,pfct2,pfct3,pfct4,pfct5,pfct6,pfct7,reg-delta\r\n";

/// Per worker: `results_{id}.csv`, and `invalid_instructions_{id}.csv` for the invalid opcodes.
pub struct CsvOutput<W: Write = BufWriter<File>> {
    results: W,
    invalid: W,
}

impl CsvOutput {
    pub fn create(workdir: &Path, id: usize) -> io::Result<Self> {
        let open = |name: &str| File::create(workdir.join(format!("{name}_{id}.csv"))).map(BufWriter::new);
        Self::new(open("results")?, open("invalid_instructions")?)
    }
}

impl<W: Write> CsvOutput<W> {
    fn new(mut results: W, mut invalid: W) -> io::Result<Self> {
        results.write_all(HEADER.as_bytes())?;
        invalid.write_all(HEADER.as_bytes())?;
        Ok(Self { results, invalid })
    }

    /// Record the final result of an instruction.
    pub fn log(&mut self, insn: &[u8], res: &ExecResult) -> io::Result<()> {
        self.log_with(insn, res, "")
    }

    /// Same, `misc` added to the column of that name.
    pub fn log_with(&mut self, insn: &[u8], res: &ExecResult, misc: &str) -> io::Result<()> {
        let w = if res.is_invalid_opcode() {
            &mut self.invalid
        } else {
            &mut self.results
        };
        for b in insn {
            write!(w, "{b:02x}")?;
        }
        write!(w, ",{},{},{}{misc}", insn.len(), res.type_str(), res.misc_str())?;
        for counter in res.perfct {
            write!(w, ",{counter}")?;
        }
        write!(w, ",{}\r\n", res.reg_delta_str())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.results.flush()?;
        self.invalid.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::result::{EXIT_MTF, RIP};

    #[test]
    fn rows_go_to_the_right_file() {
        let mut out = CsvOutput::new(Vec::new(), Vec::new()).unwrap();
        let mut valid = ExecResult {
            reason: EXIT_MTF,
            perfct: [1, 2, 3, 4, 5, 6, 7],
            insn_length: 1,
            ..Default::default()
        };
        valid.regs[RIP] = 0xa000;
        // every other register is 0 instead of its canary: only check the start of the delta
        out.log(&[0x90], &valid).unwrap();
        out.log(
            &[0x0f, 0xff],
            &ExecResult {
                intr_info: 0x8000_0306,
                ..Default::default()
            },
        )
        .unwrap();

        let results = String::from_utf8(out.results).unwrap();
        let row = results.strip_prefix(HEADER).unwrap();
        assert!(
            row.starts_with("90,1,vmexit:37,cpu_len:1,1,2,3,4,5,6,7,rip:0xa000 rax:0x0 "),
            "{row}"
        );
        assert!(row.ends_with("\r\n"));
        let invalid = String::from_utf8(out.invalid).unwrap();
        assert!(invalid
            .strip_prefix(HEADER)
            .unwrap()
            .starts_with("0fff,2,vmexit:0 interrupt_type:hw_exc interrupt_vector:invalid_opcode,"));
    }
}
