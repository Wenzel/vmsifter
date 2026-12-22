# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Important: Read Documentation First

Before exploring the codebase with broad searches or launching subagents, **always read the existing documentation first**:

- `docs/source/index.md` — documentation index
- `docs/source/reference/architecture.md` — full architecture reference (components, memory layout, protocols, data flow)
- `docs/source/reference/configuration.md` — all configuration options
- `docs/source/reference/xen-patches.md` — Xen patches required and their purpose
- `README.md` — setup instructions

These docs are comprehensive and will answer most architectural questions without needing to grep through source code.

## Project Overview

VMSifter is a differential fuzzing CPU instruction framework, based on an enhanced sandsifter with performance counter monitoring and ring0 execution capabilities.
It's a research tool for CPU instruction fuzzing that runs on Xen hypervisor with VM forking features. The system generates and executes CPU instructions in virtualized environments to discover undocumented behavior.

## Development Commands

### Setup
```bash
# Setup Xen (requires root access - see README.md for full setup)
git submodule update --init --recursive

# Build (target/release/vmsifter, csvdiff, dummy-injector)
cargo build --release
```

The default `drizzler` feature builds keystone from source: it needs `cmake`, a C++ compiler and `python3-dev`. `--no-default-features` leaves the `DRIZZLER` fuzzer out.

### Code Quality
```bash
# Check formatting
cargo fmt --check

# Lint code
cargo clippy --all-targets
```

### Testing
```bash
# Run all tests (no Xen needed)
cargo test

# Comparison with the former Python version (ignored by default).
# VMSIFTER_PYTHON: an interpreter where the Python vmsifter package is installed
VMSIFTER_PYTHON=/path/to/python cargo test --release -- --ignored --nocapture
```

### Running VMSifter
```bash
# Docker: builds the image, then runs vmsifter with the arguments after --
./run.sh
./run.sh -- -m TUNNEL -j 4

# Directly, on a Xen host
target/release/vmsifter --fuzzer-mode TUNNEL --injector-mode XENVM --jobs 4 \
    --injector-path /path/to/injector --xtf-path /path/to/xtf

# Without Xen: decode instead of executing
target/release/vmsifter --injector-mode DISASM -m RANDOM --max-insn 100000
```

### Documentation
```bash
cd docs
make html
xdg-open build/html/index.html
```

## Architecture Overview

### Two-Tier Design: Rust + C

VMSifter is split into two layers:

- **Rust crate** (`src/`): Orchestration, fuzzing logic, result collection, configuration.
- **C injector** (`injector/main.c`, `injector/forkvm.c`, `injector/vmi.c`): Low-level VM interaction via LibVMI and Xen hypercalls, instruction injection into guest memory, performance counter readout.

The two layers communicate over **Unix domain sockets** (`AF_UNIX`, `SOCK_SEQPACKET`), one per worker, with a tight synchronous loop: Rust sends raw instruction bytes, C injects them into the VM, catches the VMEXIT, collects metrics, and sends back a fixed-size `InjectorResultMessage` (256 bytes).

### Core Components

**`main`** (`src/main.rs`): Main orchestrator. Parses the configuration, creates the workdir, writes `config.txt` and `cpuinfo`, installs the SIGINT/SIGTERM handler. Creates the injector backend, asks it for the slots workers can run on (Xen: PCPUs), creates one injector per slot, then spawns one worker thread per injector (`std::thread::scope`), each with its own fuzzer instance (`fuzzer::new(cfg, seed, id, nb_workers, entries)`). Reports the statistics of each worker; the injectors, then the backend (parent VM), are dropped on every path out.

**Worker** (`src/worker.rs`): Per-CPU execution loop running in a thread. Core loop in `worker::run()`:
1. `fuzzer.current()` — the instruction to run, `None` when the fuzzer is done; when `fuzzer.waiting()`, `fuzzer.wait()` first: what comes next depends on another worker
2. `injector.exec(insn)` — send it, receive the `ExecResult`
3. `fuzzer.feedback(&res, &mut csv)` — the fuzzer logs to CSV what is final (not a retry) and moves on
4. Repeat until the fuzzer is done, the injector closes its socket, `--max-insn` is reached or a signal is received

Each worker logs to `{workdir}/worker_{id}.log` (for the tunnel, one line per entry it took: `Entry ...` once finished, `Unfinished entry ...` for the one it is stopped on) and returns `worker::Stats` on completion (execution count, `exit-type` distribution, execution speed: the time spent waiting for the prefix discovery of worker 0 is left out of it).

**Injectors** (`src/injector/`): Interface between VMSifter and execution backends. `injector::Backend` is what a run shares, `injector::Injector` runs instructions for one worker.

*XenVm* (`src/injector/xenvm.rs`):
- **Once per run** (with the first injector, once the settings of the fuzzers have been checked): creates a "parent" XTF test VM (`xl create -p`) and runs the C injector's `--setup` mode on it. The parent initializes registers with canary values (`0x1100 + offset`), and configures performance counters via a magic CPUID leaf (`0x13371337`). The parent VM is destroyed when the backend is dropped.
- **Slots**: one PCPU per core of the configured type (`--core-type pcore|ecore`, P-cores by default), from `xl info -n` (topology), `xl cpupool-list -c` (online CPUs) and `xl vcpu-list Domain-0` (cores to leave to Dom0). Xen boots with `smt=0`: two CPUs online on one core is a fatal error.
- **Per worker** (`SocketInjector`): listens on `{workdir}/injector_{pcpu}.sock` and spawns the C injector with `--socket`, `--pin-cpu`, and `--mtf` (`--drizzler` for the Drizzler fuzzer). The C injector forks the parent VM using `xc_memshr_fork()` (lightweight COW clone) and pins the fork to the PCPU. Dropping the injector closes the socket: the C injector destroys its fork and exits.

*Disasm* (`src/injector/disasm.rs`): decodes with iced-x86 instead of executing, and reports the VMEXIT the Xen injector would report for an instruction without side effect. No Xen needed.

**C Injector** (`injector/main.c`):
- Connects to the Unix socket
- Sets up guest memory: deduplicates critical pages (IDT, GDT, stack, code), configures EPT permissions
- Event loop: on each VMEXIT, reads perf counters via `xc_vcpu_get_msrs()`, captures all GP registers + CR2, sends `InjectorResultMessage`, receives next instruction, puts back the pages an instruction can write to (the reset of the fork does not), writes it to guest memory at `0xa000 - insn_size`, resets registers to canary state, resumes with `VMI_EVENT_RESPONSE_RESET_FORK_STATE`

**Fuzzers** (`src/fuzzer.rs`, `src/fuzzer/`): All fuzzers implement the `fuzzer::Fuzzer` trait (`current()` / `feedback()`), so the next instruction can depend on the previous execution result.
- **TUNNEL** (`src/fuzzer/tunnel.rs`): Primary algorithm. Systematically explores x86 instruction space byte-by-byte using a "marker" index. EPT execute fault = incomplete instruction (needs more bytes). A complete instruction ending with a zero byte triggers a backwards search to find its shortest encoding. Nibble-skipping optimization after 10 similar results. Shared between workers as a list of entries (`tunnel::Entries`): an entry is `--min-prefix-count` to `--max-prefix-count` prefixes followed by one opcode (behind an escape byte of the manual, `tunnel::nb_opcodes()`, the opcode is the next byte: `0f a2`, `0f 38 00`, `c4 e2`, so that no worker searches a whole opcode map alone), entry `n` is computed from `n`, and the workers share its two counters, the next entry to take and the entries done, and behind a lock taken once per entry the prefixes and the opcodes (`Arc<Entries>` from `main`, `Entries::shared()`). Each entry is a search of its own, with no previous result, over when its opcode would change: the rows do not depend on the number of workers. A prefix alone and instructions with more prefixes than the maximum are not run. `--tunnel-fixed-split` keeps the former search (first-byte ranges split once, `tunnel::partition()`), used by the Python comparison tests. Prefix discovery (`src/fuzzer/prefixes.rs`): without `--prefix`, the tunnel of worker 0 first finds the prefixes of the CPU from instruction lengths (a prefix: the instruction is exactly one byte longer behind it for 75% or more of the bytes that follow), writes the scores to `prefix_scores.csv` and one line to its log (`Prefix discovery: 11 prefix(es) found (...)`), then the list of entries is made of what it found. The other workers do not wait for the end of it when no prefix is asked for: each opcode is an entry as soon as worker 0 has told it from a prefix (`Entries::add_opcode()`), the same entry `n` as in the complete list. A worker whose entry is not known yet (`Fuzzer::waiting()`) logs `Waiting for the prefix discovery of worker 0`, shows as `waiting` in the live view and blocks in `Fuzzer::wait()` (`Entries::wait()`); it fails, and the run with it, when worker 0 ends before the end of the discovery (its `Discovery` is dropped) without the run being stopped. Nothing of the discovery goes to the results files. With `--prefix`, the CSV fuzzer or `--tunnel-fixed-split`: no discovery, the list given or the 11 prefixes of the manual (`config::MANUAL_PREFIXES`).
- **RANDOM** (`Random` in `src/fuzzer.rs`): Random length + random bytes, from a seeded generator (`--seed`).
- **CSV** (`Csv` in `src/fuzzer.rs`): Replays the `insn` column of a CSV file (`-e <file>`) for differential testing, with one worker. Can generate prefix and extra-byte variations and log only the differences with the file.
- **DRIZZLER** (`src/fuzzer/drizzler.rs`): Multi-instruction tests around `lzcnt` and `movsb`, assembled with keystone (`drizzler` cargo feature).

### Socket Protocol

```
Worker (Rust)                   Injector (C)
     |                               |
     |<-- send(InjectorResultMessage)-|  [result of the injector's own setup, discarded]
     |                               |
     |--- send(instruction bytes) -->|
     |                               | [inject into VM at 0xa000]
     |                               | [VM executes, VMEXITs]
     |                               | [collect regs, perf ctrs, exit reason]
     |<-- send(InjectorResultMessage)-|
     |                               |
  [process result, advance fuzzer]   |
     |         ...repeat...          |
```

- Instruction: one message of 1 to `insn_buf_size` bytes (default 15)
- Result: 256-byte `InjectorResultMessage` struct containing: VMEXIT reason + qualification, stack value, 7 performance counters, 18 registers (17 GP + CR2), GLA, interrupt/vectoring info, instruction size + info fields.

### Result Classification

`result::ExecResult` (`src/result.rs`) is the parsed message. Its methods classify it from the VMEXIT reason:
- **Interrupted** (reason 1, `is_interrupted()`): external interrupt — retry same instruction
- **Exception or NMI** (reason 0): interrupt type and vector, page fault error code, CR2, stack value. `is_invalid_opcode()` selects `#UD`.
- **EPT** (reason 48): EPT violation with R/W/X qualification (execute fault = incomplete instruction)
- **Other**: all remaining VMX exit reasons, reported as `vmexit:<reason>` (37, monitor trap flag: the instruction completed)

`ExecResult::from_bytes()` maps the C struct; `type_str()`, `misc_str()` and `reg_delta_str()` produce the CSV columns.

### Output Format

`CsvOutput` (`src/output.rs`) writes per-worker CSV files:
- `results_{id}.csv` — valid instructions
- `invalid_instructions_{id}.csv` — invalid opcodes (separated out)

Columns: `insn` (hex), `length`, `exit-type`, `misc` (cpu_len, insn_info, vectoring info, stack value, CR2, GLA), `pfct1-7` (perf counter deltas), `reg-delta` (RIP, then register changes from canary values, in a fixed order).

The `csvdiff` binary (`src/bin/csvdiff.rs`) compares two results files row by row. Two tunnel runs: merge the files of each run and sort them first (README, "Comparing results").

### Data Flow

```
main: run()
  |-- writes config.txt, cpuinfo
  |-- injector::backend(): XenVm reads the PCPUs of the host (or Disasm)
  |-- backend.slots(jobs): available PCPUs
  |-- for each slot: backend.injector(slot), the first one creates the parent VM
  |     \-- SocketInjector: listens on injector_{pcpu}.sock, spawns the C injector
  |           \-- C injector: connects, forks the parent VM (COW), pins the fork
  |-- for each injector: worker thread
  |     |-- fuzzer::new(): the worker's share of the search space (tunnel: entries of the shared list)
  |     |-- fuzzer.current() -> injector.exec() -> fuzzer.feedback()
  |     \-- CsvOutput logs final results per instruction
  \-- prints worker::Stats, drops the injectors (forks destroyed), then the parent VM
```

### Key Configuration

Every setting is a command-line option (clap, `src/config.rs`) and a `VMSIFTER_*` environment variable; `settings.toml` is not read. Key settings include:
- `--jobs` / `VMSIFTER_JOBS`: Number of parallel workers
- `--fuzzer-mode` / `VMSIFTER_FUZZER_MODE`: Type of instruction generation (TUNNEL, RANDOM, CSV, DRIZZLER)
- `--injector-mode` / `VMSIFTER_INJECTOR_MODE`: Execution backend (XENVM, DISASM)
- `--insn-buf-size` / `VMSIFTER_INSN_BUF_SIZE`: Max instruction length (default 15)
- `--min-prefix-count`, `--max-prefix-count` / `VMSIFTER_MIN_PREFIX_COUNT`, `VMSIFTER_MAX_PREFIX_COUNT`: Prefixes of the tunnel entries (default 0)
- `--prefix` / `VMSIFTER_X86__PREFIX`: Prefix bytes (default: none, the tunnel discovers them; CSV and fixed split use the 11 of the manual)
- `--tunnel-fixed-split` / `VMSIFTER_TUNNEL_FIXED_SPLIT`: Former tunnel search, split once by first-byte range
- `--exec-mode` / `VMSIFTER_X86__EXEC_MODE`: 32, 32pae, or 64-bit execution
- `--perfcts` / `VMSIFTER_INJECTOR__XENVM__PERFCTS`: PERFEVTSEL values of the programmable performance counters
- `--workdir` / `VMSIFTER_WORKDIR`: Output directory for results

### File Structure

- `src/`: Rust crate `vmsifter`
  - `main.rs`, `worker.rs`: Orchestration and per-CPU execution
  - `tui.rs`: Live view of a run (`--ui`), fed by the `worker::Snapshot` each worker publishes every 50 ms and, for the bar of the tunnel, by the entries done of the shared `tunnel::Entries`
  - `config.rs`: Options and environment variables
  - `injector/`: `Backend` and `Injector` traits (`mod.rs`), Xen (`xenvm.rs`) and disassembler (`disasm.rs`) implementations
  - `fuzzer.rs`, `fuzzer/`: `Fuzzer` trait, Random and CSV fuzzers; Tunnel (`tunnel.rs`) and its prefix discovery (`prefixes.rs`), Drizzler (`drizzler.rs`)
  - `result.rs`: Result message and its CSV form
  - `output.rs`: CSV result logging
  - `bin/csvdiff.rs`: Comparison of two results files
  - `bin/dummy-injector.rs`: Stand-in for the C injector in tests
- `tests/`: Integration tests; `tests/python_fuzzer.py` is the Python side of the ignored comparison tests
- `injector/`: C injector code — VM interaction, instruction injection, perf counter collection (built with the `meson.build` at the root)
  - `main.c`: Core logic (setup, event handlers, instruction injection loop)
  - `forkvm.c`: VM forking via `xc_memshr_fork()`, CPU pinning
  - `vmi.c`: LibVMI initialization wrapper
- `patches/`: Xen, LibVMI and XTF patches
- `xen/`, `xtf/`, `libvmi/`: Git submodules for dependencies
- `Dockerfile`, `run.sh`: Docker image `vmsifter` and its launcher
- `deploy/`: Ansible deployment configuration
- `docs/`: Sphinx documentation

## Important Notes

- Requires custom Xen build with VM forking patches
- Uses Unix domain sockets (`SOCK_SEQPACKET`) for Rust-C inter-process communication, one per worker
- Workers are threads; C injectors are processes in their own process group, stopped by closing their socket
- CPU affinity pinning via `xl vcpu-pin` (done by the C injector) for performance isolation
- VM forks use Xen memory sharing (COW) for lightweight cloning
- Registers are initialized with canary values (`0x1100 + offset`) to detect changes
- Performance counters are read via MSRs after each instruction execution
- Results are logged to CSV format in workdir (valid + invalid separated)
- `vmsifter` runs `xl create`, `xl domid`, `xl destroy`, `xenpm`, `dmidecode` and the injector's `--setup` through `sudo`
- The parent VM is destroyed on exit, CTRL-C and errors included

## Agent skills

### Issue tracker

GitHub issues on the fork `Wenzel/vmsifter`. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.
