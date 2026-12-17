# VMSifter in Rust

Rust version of VMSifter. It drives the same C injector (`injector/main.c`) and writes
the same files as the Python version, with its fuzzers: `TUNNEL`, `RANDOM`, `CSV` and `DRIZZLER`.

## Build and test

```bash
cargo build --release   # target/release/vmsifter
cargo test              # no Xen needed
```

Each fuzzer is also compared with its Python version: both are given the same injector
(`dummy-injector`) and must send the same instructions, write the same CSV rows and log
the same progress. It needs a Python interpreter that can import `vmsifter`:

```bash
VMSIFTER_PYTHON=/path/to/python cargo test --release -- --ignored --nocapture
```

The `DRIZZLER` fuzzer assembles its tests with [keystone](https://www.keystone-engine.org) (GPL-2.0),
built from source with the `drizzler` feature, on by default: the build needs `cmake`, a C++
compiler and Python 3 with its headers (`python3-dev`), the binary needs `libstdc++` at run
time. The static build has every other fuzzer:

```bash
cargo build --release --target x86_64-unknown-linux-musl --no-default-features
```

## Run

On a Xen host set up as described in the top-level README, from the repository root:

```bash
vmsifter-rs/target/release/vmsifter --jobs 4 --injector-path /path/to/injector
```

It creates the parent XTF VM, forks it once per worker, fuzzes until interrupted
(or `--max-insn`), and destroys the parent VM on exit, CTRL-C and errors included.

Without Xen, `--injector-mode DISASM` decodes the instructions instead of executing them.

The default fuzzer, `TUNNEL`, searches the instruction space byte by byte, each worker
taking a range of first bytes.

`-m CSV -e results_0.csv` replays the `insn` column of a results file, in order, and stops
at its end. With `--csv-log-diff-only`, only the instructions whose `exit-type` or
`reg-delta` differ from the file are logged. `--min-prefix-count` and `--extra-byte` also
run each instruction behind prefixes and with extra bytes.

`csvdiff a.csv b.csv` compares two results files of any size row by row, leaving out what
changes from one run to the next on the same CPU (performance counters, order of the
registers, `insn_info` of I/O exits).

`-m DRIZZLER --insn-buf-size 8192` runs tests of hundreds of instructions around `lzcnt` and
`movsb`: 240 per seed (`--drizzler-seed`, `--drizzler-num-seeds`). A test larger than the
buffer ends the run; the first one refuses to start it.

Every setting is an option (`--help`) and an environment variable, named as in the
Python version: `VMSIFTER_JOBS`, `VMSIFTER_X86__EXEC_MODE`, `VMSIFTER_INJECTOR__XENVM__PERFCTS`, ...
`settings.toml` is not read.

## Output

In the workdir: `results_{id}.csv`, `invalid_instructions_{id}.csv` and `worker_{id}.log`
per worker, plus `config.txt`, `cpuinfo`, `dmidecode` and `parent_vm.cfg`.

## Differences with the Python version

- The Drizzler seed defaults to the seed of the run (`--seed`). Where the Python version stops
  on an exception (first test larger than the buffer, test starting with a prefix byte), the
  run fails with a message.
- The CSV fuzzer replays its file once, with one worker whatever `--jobs` is: the Python
  version replays it once per job.
- `x86.min_buffer` and `x86.max_end_first_byte` have no option: the Python version cannot
  be given a usable value for them either.
- The configuration is dumped to `config.txt`, not `config.yaml`.
- The random fuzzer is seeded (`--seed`): the seed is logged and stored in `config.txt`.
- Workers are threads, each with its own socket (`injector_{pcpu}.sock`).
- Injectors are stopped by closing their socket rather than with SIGTERM, and run in
  their own process group so that CTRL-C does not kill them before they destroy their fork VM.
- `reg-delta` lists the registers in a fixed order: `rip`, `rax`, `rbx`, ...

## Adding a fuzzer or an injector

- Fuzzer: implement `fuzzer::Fuzzer`, add it to `FuzzerMode` and `fuzzer::new`.
- Injector: implement `injector::Backend` (what a run shares) and `injector::Injector`
  (one per worker), add it to `InjectorMode` and `injector::backend`. Results are
  expressed as the VMEXIT the Xen injector would report (`result::ExecResult`).
- `dummy-injector` stands in for the C injector in `tests/xenvm.rs`.
