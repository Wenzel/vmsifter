# Architecture

VMSifter uses a two-tier architecture: a **Rust crate** (`src/`) for orchestration, fuzzing logic, and result collection, and a **C injector** (`injector/`) for low-level VM interaction, instruction injection, and performance counter readout. The two layers communicate over Unix domain sockets, one per worker.

## Components

### Orchestrator

**File:** `src/main.rs`

`run()` is the main orchestrator. Responsibilities:

1. Parses the configuration (`src/config.rs`), creates the workdir, writes `config.txt` (the settings, with the seed of the run) and `cpuinfo`
2. Installs a SIGINT/SIGTERM handler setting a stop flag the workers check
3. Creates the injector backend (`injector::backend()`); with Xen, this reads the CPU topology. The parent VM is created with the first injector, once the fuzzers have been checked
4. Asks the backend for the slots workers can run on (`Backend::slots()`): with Xen, the available physical CPUs (PCPUs), one per core of the configured type (`core_type`), excluding the cores Dom0 runs on
5. Creates one injector per slot (`Backend::injector()`), one after the other
6. Spawns one worker thread per injector, each creating its own fuzzer (`fuzzer::new(cfg, seed, id, nb_workers, entries)`), which takes its share of the search space. `entries` is the list the tunnel fuzzers of a run share (`tunnel::Entries::shared()`)
7. On completion: prints the statistics of each worker. The injectors are dropped with their worker thread, the backend after them: forks, then the parent VM, are destroyed on every path out, CTRL-C and errors included

The `CSV` fuzzer always runs with one worker: a file is replayed once, in order.

### Worker

**File:** `src/worker.rs`

Runs the per-CPU instruction execution loop in a thread. Core loop (`worker::run()`):

1. Get the instruction to run from the fuzzer (`Fuzzer::current()`); `None` ends the loop. A fuzzer whose next instruction depends on another worker says so (`Fuzzer::waiting()`): the worker logs what it waits for, publishes it for the live view, and blocks in `Fuzzer::wait()`, which also returns when the stop flag is set
2. Send it to the injector and receive the result (`Injector::exec()`), an `ExecResult`
3. Feed the result to the fuzzer (`Fuzzer::feedback()`), which logs it to CSV if it is "final" (not a retry) and moves to the next instruction
4. Repeat until the fuzzer is done, the injector closes the communication, `max_insn` executions are reached or the stop flag is set

Each worker logs to `{workdir}/worker_{id}.log` (search range, current instruction and speed every `refresh_frequency` executions, one line per finished tunnel entry with the entry, its executions and its seconds, a last one starting with `Unfinished entry` when the worker is stopped before the end of its entry, so that these lines add up to the executions of the worker, for worker 0 the line of the [prefix discovery](#prefix-discovery-fuzzerprefixesrs) and its executions, for the others a line `Waiting for the prefix discovery of worker 0` each time they wait for it, final statistics) and returns `worker::Stats` on completion containing execution count, `exit-type` distribution, and execution speed. The time a worker spends waiting for the prefix discovery is not time spent running instructions: it is left out of that speed.

### Injectors

**File:** `src/injector/`

Interface between VMSifter and execution backends (`src/injector/mod.rs`):

- `Backend`: what the injectors of a run share. Created once, dropped after the last injector.
- `Injector`: runs instructions for one worker (`exec(insn) -> ExecResult`).

Every backend expresses its results as the VMEXIT the Xen injector would report.

#### XenVm (`xenvm.rs`)

- **Once per run** (with the first injector): saves the output of `dmidecode` to the workdir, copies the XTF test VM configuration (`{xtf_path}/tests/vmsifter/test-{xl_config}-vmsifter.cfg`) to `{workdir}/parent_vm.cfg` with a VM name unique to the run, creates the "parent" VM paused (`xl create -p`), and runs the C injector's `--setup` mode on it. The parent VM configures performance counters and CPU features through a magic CPUID leaf (`0x13371337`), and has its registers initialized with canary values (`0x1100 + register_offset`). The parent VM is destroyed (`xl destroy`) when the backend is dropped.
- **Per worker** (`SocketInjector`): listens on `{workdir}/injector_{pcpu}.sock`, spawns the C injector with `--socket`, `--domid`, `--insn-buf-size`, `--pin-cpu` and `--mtf` (`--drizzler` instead for the Drizzler fuzzer), and waits up to 30 seconds for it to connect, or until the run is stopped. The C injector forks the parent VM using `xc_memshr_fork()` (lightweight copy-on-write clone) and pins the fork to the PCPU via `xl vcpu-pin`.
- **Shutdown**: dropping the injector closes the socket; the C injector then destroys its fork VM and exits. If it is still running after 5 seconds it gets SIGTERM, on which it destroys its fork VM as well, and SIGKILL 5 seconds later, which may leave the fork VM behind. C injectors run in their own process group, so that CTRL-C in the terminal reaches `vmsifter` only.

`xl create`, `xl domid`, `xl destroy`, `xenpm`, `dmidecode` and the injector's `--setup` are run through `sudo`.

#### Disasm (`disasm.rs`)

Decodes instructions with [iced-x86](https://github.com/icedland/iced) instead of executing them, and reports what the Xen injector would for an instruction without side effect: an EPT execute fault for an incomplete instruction, `#UD` for an invalid one, a monitor trap after the instruction otherwise. No VM and no C injector are involved; one slot per job.

An invalid instruction ending the buffer is reported as incomplete, where a CPU raises `#UD`.

#### C Injector (`injector/main.c`, `injector/forkvm.c`, `injector/vmi.c`)

The C injector is the low-level component that directly interacts with the VM:

- **`main.c`**: Core logic including parent VM setup (`setup_parent()`), guest memory preparation (`setup_memory()`), VMEXIT event handler (`exit_cb()`), and the instruction injection loop
- **`forkvm.c`**: VM forking via `xc_memshr_fork()` — creates new HVM domains with HAP and memory sharing, and pins them to a PCPU
- **`vmi.c`**: LibVMI initialization wrapper

With `--mtf`, the fork is single-stepped (monitor trap flag): an instruction that completes without any other event exits with reason 37.

On each VMEXIT, the C injector:
1. Reads performance counters via `xc_vcpu_get_msrs()`
2. Captures all general-purpose registers and CR2, and the value at the top of the guest stack
3. Sends the `InjectorResultMessage` (256-byte struct) to the worker via socket
4. Receives the next instruction bytes
5. Puts back the pages an instruction can write to (the stack page, the Drizzler data pages)
6. Writes the instruction to guest memory at address `0xa000 - insn_size`
7. Resets registers to canary state
8. Resumes the VM with `VMI_EVENT_RESPONSE_RESET_FORK_STATE`

### Fuzzers

**File:** `src/fuzzer.rs`, `src/fuzzer/`

All fuzzers implement the `Fuzzer` trait: `current()` gives the instruction to run, `feedback()` takes its result, allowing the next instruction to depend on the previous execution result. There is one instance per worker, created by `fuzzer::new()`.

#### Tunnel (`fuzzer/tunnel.rs`)

The primary fuzzing algorithm. Systematically explores the x86 instruction space byte-by-byte using a "marker" index:

- Maintains a position (`marker`) in the instruction byte sequence: the byte being incremented
- **EPT execute fault** = instruction incomplete, needs more bytes
- **Complete instruction** = if it ends with a zero byte and the CPU reports another length, check for shortest encoding via backwards search (shorten until EPT fault)
- **Interrupted** = retry same instruction
- Nibble-skipping optimization: after 10 similar results (same exit reason and detail, same length), skip chunks of the search space

The search is shared between the workers as a list of **entries** (`tunnel::Entries`):

- **Entry**: a chain of `min_prefix_count` to `max_prefix_count` prefixes, followed by an opcode, one byte that is not a prefix: `01`, `26 01`, `26 26 01`. A prefix alone is never an entry
- **Escapes**: the manual says of some bytes that they are not an opcode alone (`tunnel::nb_opcodes()`). Such a byte is not an entry: each byte behind it is, so that no worker searches a whole opcode map alone. `0f` is `0f 00` to `0f ff` (254 entries), where `0f 38` and `0f 3a` are cut again (256 entries each). The manual only says where the list is cut, not what is run: every instruction starts with one entry, but an escape with nothing behind it (`0f` alone), which is not run. No entry is cut further than the buffer goes behind the longest chains. VEX, EVEX, XOP and the x87 are not cut: an entry is a search with no previous result, and behind those bytes each of the 256 entries would walk what one search skips
- **Order**: shorter chains first, then chains in the order of their bytes, then opcodes in ascending order. The prefixes are those worker 0 found (see [Prefix discovery](#prefix-discovery-fuzzerprefixesrs)), or those of `x86.prefix` when it is given, sorted

  ```
  max 0:    00 ... 0e 0f 00 ... 0f 37 0f 38 00 ... 25 27 ... ff 1,010 entries (32-bit)
  max 1:    00 01 ... ff | 26 00 26 01 ... 26 ff | 2e 00 ...    12,120 entries
  max 2:    ... | 26 26 00 ...                                  134,330 entries
  ```

- **No stored list**: entry `n` is computed from `n`, the opcodes and the prefixes. The workers share one `tunnel::Entries` (an `Arc` created by `main`), that is the number of the next entry to take, the count of the entries searched to their end and, behind a lock taken once per entry, the prefixes and the opcodes (those worker 0 has told so far during the [prefix discovery](#prefix-discovery-fuzzerprefixesrs)) with the condition variable the waiting workers are woken by
- **Worker**: its fuzzer takes the next number, searches that entry to its end, takes the next one, and is done when the list is. The worker keeps its injector and its CSV files for the whole run. More workers than entries is fine: those with nothing to take are done at once
- **One search per entry**: the search starts on the entry with no previous result (no similar results counted, nothing skipped), marker on the opcode, and the entry is over when the search would change the opcode. Skipping after 10 similar results applies to the bytes after the opcode
- The completion rate of a worker is the share of the list taken before its current entry, `?%` while worker 0 is finding the prefixes: the list has no end yet. The live view shows one progress bar for the run, entries done out of the total (`3 / ? (prefix discovery)` until then), and the current entry of each worker

The results do not depend on the number of workers nor on timing: the same instructions run and the same rows are logged, in another order and in other files. To compare two runs, merge the files of each one and sort them before `csvdiff` (commands in the README). A prefix alone, and an instruction with more prefixes than `max_prefix_count`, are not run.

Entries take from 1 to more than a million executions (`0f`), so the longest entry bounds the duration of a run whatever the number of workers.

With `tunnel_fixed_split`, the former search runs instead, the one of the Python version: the first bytes are split once between the workers in ranges of equal width (`tunnel::partition()`), each range is one search whose results are compared from one opcode to the next, and with `min_prefix_count` the search starts behind that many prefixes. The ranges are not equal in work, and the rows logged depend on the number of workers. The comparison tests with the Python version use it.

#### Prefix discovery (`fuzzer/prefixes.rs`)

What the tunnel takes for a prefix decides what it tests: a prefix missing from the list is searched as an opcode, through every chain of prefixes that fits in the buffer (`41 26 26 26 ...`), and its entry practically never ends. So the list is not read from the manual: without `x86.prefix`, the tunnel of worker 0 runs `prefixes::Discovery` before it takes its first entry.

A prefix is a byte after which the length of the instruction follows what comes next:

```
01 c0 is 2 bytes, 26 01 c0 is 3        26: one more, whatever follows
a2 .. is 5 bytes, 0f a2 is 2           0f: another instruction altogether
```

Lengths only, bytes in ascending order:

1. For each byte `x`, the length of the shortest complete instruction starting with `x`: zeros after it, one more byte while the result is an EPT execute fault. Anything else is complete, faults included
2. For each byte `p`, the same for `p x`, for each follower `x`: a byte that has a length, and room for one more byte in the buffer. The search of `p x` stops at one more byte than `x` alone. The **score** of `p` is the share of the followers whose length is exactly one more
3. `p` is a prefix when its score is 75% or more. Under that it is an opcode: a prefix taken for an opcode shows (its entry does not end), an opcode taken for a prefix would be left out of the campaign without a trace

The result is two lists, opcodes and prefixes, 256 bytes together, the same for a CPU and an execution mode whatever `max_prefix_count` is: the discovery runs instructions with a prefix even when the campaign has none. They are what the list of entries is made of.

- **Workers**: nobody waits for the end of the discovery when no prefix is asked for (`min_prefix_count` is `0`). The first entries of the list are then the opcodes alone, in ascending order, which is the order worker 0 scores the bytes in: as soon as every follower was tried behind a byte, it is told from a prefix, and an opcode is given to `tunnel::Entries`, where it is the next entry for whichever worker takes it. Entry `n` is the same bytes whether it is taken during the discovery or after it, so the rows of a run depend neither on timing nor on the number of workers
- **Waiting**: an entry with a prefix needs both lists complete, and the next opcode needs the score of the next bytes. A worker whose entry is not known yet has taken its number and has nothing to run (`Fuzzer::waiting()`): it writes `Waiting for the prefix discovery of worker 0` to its log, shows as `waiting` in the live view, and blocks in `Entries::wait()` until worker 0 has told enough. It reads the stop flag itself while it waits, every 50 ms: it is stopped with the run, whatever worker 0 does
- **Worker 0 ends first**, before the end of its discovery, whatever ends it (`max_insn`, injector gone, error): the opcodes it had told are still entries, and a worker that waits for more fails with `Tunnel: worker 0 ended before the end of its prefix discovery`. The run is reported as failed, with a non-zero exit status. When the run is stopped, the workers that wait are stopped as the others are
- **Too many entries**: whether the prefixes found make a list is known at the end of the discovery only (see [`max_prefix_count`](configuration.md#max_prefix_count)). When they do not, worker 0 fails with the error, no entry is left to take, of the opcodes told so far either, and every other worker fails with the same error: at once when it waits, at the end of its entry otherwise
- **Output**: `prefix_scores.csv` in the workdir, one line per byte (`byte,length,followers,one_more,score,prefix`: `66,3,256,230,89.8,yes`). The executions of the discovery are not in the results files; they count in the executions and the statistics of worker 0. Its log has one line: `Prefix discovery: 11 prefix(es) found (26 2e 36 3e 64 65 66 67 f0 f2 f3), 88216 executions, 0.052 s; left out of the campaign: MAX_PREFIX_COUNT is 0`, the last part when no prefix is asked for. `main` prints the same line once on the terminal: when worker 0 has it, or after the live view
- **Errors**: `min_prefix_count` and `max_prefix_count` are first checked with the 11 prefixes of the manual, before a VM is created, then with those found. A discovery that leaves nothing to search (no opcode, or no prefix when one is asked for) fails worker 0
- **Not prefixes**: with `x86.prefix` given, that list is used and there is no discovery. The CSV fuzzer and `tunnel_fixed_split` never run it: they use `x86.prefix`, by default the 11 prefixes of the manual

With the disassembler, which knows x86: the 11 prefixes of the manual in 32-bit (lowest score `66`, 89.8%; highest of the other bytes 42.2%), the same and the REX bytes `40` to `4f` in 64-bit (`66`: 91.4%; highest of the other bytes 48.0%), in less than 100,000 executions. What a CPU answers, where many followers fault, is not known yet ([#11](https://github.com/Wenzel/vmsifter/issues/11)).

#### Random (`fuzzer.rs`)

Generates random instruction bytes: random length (1 to `insn_buf_size`) filled with random bytes, from a generator seeded with the seed of the run and the worker number. A run is reproducible with `--seed`.

#### Csv (`fuzzer.rs`)

Replays the `insn` column of a CSV file (`-e <file>`), in the order of the file, for differential testing. Supports prefix variation generation (`min_prefix_count`, `max_prefix_count`), extra trailing bytes (`extra_byte`) and baseline comparison (`csv_log_diff_only`: only the results whose `exit-type` or `reg-delta` differ from the file are logged).

#### Drizzler (`fuzzer/drizzler.rs`)

A specification-aware multi-instruction fuzzer. Where the Tunnel fuzzer generates and executes **one instruction at a time**, Drizzler generates **sequences of multiple instructions** assembled together and executed as a single test case in the VM. This approach is similar to Google's [SiliFuzz](https://arxiv.org/abs/2110.11519) project, which also runs multi-instruction sequences on real CPUs to find hardware issues — though SiliFuzz generates tests by fuzzing a CPU emulator (Unicorn) and compares end state against the emulator's prediction, while Drizzler uses direct specification-aware generation and detects anomalies through VMEXIT behavior and register/performance counter deltas.

The multi-instruction approach can find issues that single-instruction testing misses: pipeline interactions, state dependencies between instructions, and behavior that only manifests under specific microarchitectural conditions.

It is only built with the `drizzler` cargo feature (default), which builds the [Keystone](https://www.keystone-engine.org/) assembler from source.

**Test generation:**

- **Operands**: registers across all widths (8/16/32/64-bit, excluding RSP/RBP to avoid corrupting the stack), immediates, register-memory references (`WORD PTR [reg + offset]`), and direct memory references (`[0xb000 + offset]`). Operand combinations are restricted to valid ones per bitwidth, and to what can be encoded (e.g., avoiding REX + high-byte register conflicts). Memory operands target the 0xB000 region, which the C injector maps with read/write permissions when the `--drizzler` flag is set.

- **Background instructions**: 6 instruction groups: arithmetic (add/sub), data movement (mov), multiplication/division (div/mul), increment/decrement (inc/dec), nop variants, and cache flushing (clflush).

- **Target instructions**: `lzcnt` (with register and memory operands across 16/32/64-bit widths) and `movsb` (preceded by instructions that initialize RCX, RDI, RSI). They are defined in the `TARGETS` table.

- **Prefixes**: data size (`0x66`), `repne`, `rep`, and every REX prefix: 19 in total.

For each seed, the fuzzer:
1. Builds an **injection pool** from the target instructions (and, in aggressive mode, their single-prefix and randomly chained prefix variants, up to 160 entries)
2. Generates 0–512 random **background instructions** from the instruction groups
3. For each target instruction, emits a **test set**: one base test (no prefix) + one test per prefix

**Test execution cycle:**

A test is the background instructions followed by one target instruction. Each test in a test set is run through 6 variations — 2 phases × 3 injection modes:

1. **Base phase** (no injection): the background instructions + target instruction, without randomly injected variants
2. **Injection phase**: same, but target instructions from the injection pool are randomly inserted among the background instructions (1% chance per position, up to 6 injections per seed)

Each phase runs in 3 modes:
- **Plain** (type 0): instructions as-is
- **Serialized** (type 1): `lfence` after each instruction
- **Flushed** (type 2): `clflush` for memory operands

That is 240 executions per seed: 2 targets × 20 tests × 6 variations.

The assembly string is converted to machine code using Keystone. Raw prefix bytes (`db 0xNN`) that Keystone cannot assemble directly are split out, the remaining instructions assembled, and the result stitched back together.

A test that does not fit in the instruction buffer (`insn_buf_size`) ends the worker; if it is the first one, the run fails at startup.

Each CSV row gets `drizzler:<seed>.<test set>.<test>.<phase>.<mode>` and `assembler_count:<statements>` added to its `misc` column.

**C-side support:** When the `--drizzler` flag is passed to the C injector, it maps additional guest memory pages (0xB000–0x1FFFF) with read/write permissions and fills them with canary bytes (0x41). This supports Drizzler's memory operands which reference `[0xb000 + offset]`. Single-stepping (`--mtf`) is not enabled: a test runs whole, until an event exits to the hypervisor.

**Not partitioned** across workers (unlike Tunnel): every worker runs the same tests. Test generation is deterministic for a given seed (`--drizzler-seed`, by default the seed of the run); `--drizzler-num-seeds` runs the tests of several seeds.

## Guest Memory Layout and Setup

The guest VM's memory layout is established in two phases: first by the XTF test harness (which runs inside the guest), then by the C injector (which manipulates the guest from outside via LibVMI).

### Memory Map

The following guest physical address ranges are relevant to VMSifter's operation:

| GPA Range | Size | Purpose | EPT Permissions |
|-----------|------|---------|-----------------|
| `0x0000–0x0FFF` | 4 KB | Null page (guard) | No access (`RWX` denied) |
| `0x1000–0x1FFF` | 4 KB | Low memory (not explicitly managed) | — |
| `0x2000–0x9FFF` | 32 KB | Code region (8 pages) | Execute-only (read + write denied) |
| `0x9FF1–0x9FFF` | up to 15 B | Instruction injection zone with the default `insn_buf_size` (within code page 9) | Same as code region |
| `0xA000` | — | Boundary address: instructions are written *backwards* from here | — |
| `0xB000–0x1FFFF` | 84 KB | Drizzler data pages (only in drizzler mode) | Read+Write (execute denied) |
| IDT base (runtime) | 4 KB | Interrupt Descriptor Table | Read-only (write + execute denied) |
| GDT base (runtime) | 4 KB | Global Descriptor Table | Read-only (write + execute denied) |
| Stack (RSP, runtime) | 4 KB | Guest stack page | Read+Write (execute denied) |
| `0x100000+` | — | XTF binary (`XTF_VIRT_START`) | — |

The IDT, GDT, and stack addresses are not hardcoded — the C injector reads them from the VM's register state (`idtr_base`, `gdtr_base`, `rsp`) after forking.

### EPT Permission Scheme

EPT (Extended Page Tables) permissions control what the guest can do with each physical page. VMSifter restricts permissions to generate precise VMEXITs. The `VMI_MEMACCESS_*` value given for a page lists the accesses that cause an EPT violation:

- **Code pages (0x2000–0x9FFF)**: `VMI_MEMACCESS_RW` — execute is allowed, but reads and writes cause an EPT violation. This protects the code region where instructions are injected.
- **IDT/GDT pages**: `VMI_MEMACCESS_WX` — read is allowed, but writes and executes cause EPT violations.
- **Stack page**: `VMI_MEMACCESS_X` — read and write allowed, execute causes an EPT violation.
- **Null page (0x0)**: `VMI_MEMACCESS_RWX` — all access denied, acting as a null pointer guard.
- **Drizzler data pages (0xB000–0x1FFFF)**: `VMI_MEMACCESS_X` — read and write allowed, execute denied. Filled with `0x41` canary bytes.

The key insight is that an EPT execute fault signals that an instruction fetch crossed the `0xA000` boundary, into a page that is not executable — meaning the instruction encoding was incomplete and needed more bytes. The Tunnel fuzzer relies on this to distinguish complete from incomplete instructions.

### Page Deduplication

VM forks created by `xc_memshr_fork()` share all memory pages with the parent via copy-on-write (COW). Before fuzzing begins, the C injector forces deduplication of critical pages using the `page_dedup()` helper:

```c
// Force COW copy, then set EPT permissions
vmi_read_8_pa(vmi, addr, &tmp);       // read from hypervisor
vmi_write_8_pa(vmi, addr, &tmp);      // write back (triggers COW)
vmi_set_mem_event(vmi, addr>>12, perm, 0);  // set EPT permissions
```

This ensures the fork has its own copies of pages that will be modified during fuzzing, and that EPT permissions are correctly configured before the first instruction executes.

### Pagetable Deduplication

In addition to data pages, the C injector deduplicates all guest pagetable pages that map the working address range (0x1000–0x9FFF and the stack, plus the Drizzler data pages in drizzler mode). This is critical because x86 processors set Access (A) and Dirty (D) bits in pagetable entries on memory access, which would trigger unwanted EPT violations on shared pages.

The `populate_pagetable_pages()` function walks the guest pagetable hierarchy for each relevant virtual address and deduplicates every level:

- **Legacy (32-bit)**: PGD and PTE pages
- **PAE**: adds PDPE page
- **IA-32e (64-bit)**: adds PML4E page

All pagetable pages are marked with `VMI_MEMACCESS_WX` (read-only), since the processor only needs read access to walk pagetables, but A/D bit updates require write access from the hardware — which VMSifter has already handled by deduplicating the pages.

### Instruction Injection

Instructions are injected into the guest at the boundary of code page 9 (GPA `0x9000–0x9FFF`), written backwards from address `0xA000`:

```
Guest Physical Memory (code page 9):

0x9000 ┌────────────────────────┐
       │                        │
       │    (unused space)      │
       │                        │
       ├────────────────────────┤
       │ insn byte 0            │ ← 0xA000 - insn_size (= RIP)
       │ insn byte 1            │
       │ ...                    │
       │ insn byte N-1          │ ← 0x9FFF
0xA000 └────────────────────────┘ ← page boundary
       │ (next page — code ends │
       │  here, EPT exec fault  │
       │  if fetch crosses)     │
```

For a 3-byte instruction, it is written at `0x9FFD–0x9FFF` and RIP is set to `0x9FFD`. If the CPU attempts to fetch beyond `0x9FFF` (e.g., because it decoded a prefix and needs more bytes), the fetch crosses into page `0xA000` and triggers an EPT execute violation — signaling that the instruction encoding was incomplete.

A buffer larger than a page (Drizzler tests) starts in the code pages below page 9.

### Register Initialization (Canary Values)

Before each instruction executes, all registers are reset to deterministic "canary" values. This allows VMSifter to detect which registers an instruction modified by comparing post-execution values against the known baseline.

| Register | Canary Value | | Register | Canary Value |
|----------|-------------|---|----------|-------------|
| RIP | Set to instruction address | | R8 | `0x1109` |
| RAX | `0x1101` | | R9 | `0x110A` |
| RBX | `0x1102` | | R10 | `0x110B` |
| RCX | `0x1103` | | R11 | `0x110C` |
| RDX | `0x1104` | | R12 | `0x110D` |
| RSI | `0x1105` | | R13 | `0x110E` |
| RDI | `0x1106` | | R14 | `0x110F` |
| RSP | `0x1107` | | R15 | `0x1110` |
| RBP | `0x1108` | | CR2 | `0x1111` |

The formula is `0x1100 + enum_index`, where the enum order is: RIP(0), RAX(1), RBX(2), RCX(3), RDX(4), RSI(5), RDI(6), RSP(7), RBP(8), R8(9), ..., R15(16), CR2(17). RIP is special-cased: it is set to `0xA000 - insn_size` rather than a canary. The C injector's setup mode accepts other initial values with its `--regs-init-value` flag; `vmsifter` does not pass it.

After each instruction executes and VMEXITs, the fork's state is reset to the parent snapshot (`VMI_EVENT_RESPONSE_RESET_FORK_STATE`), undoing the register modifications the instruction caused. This does not reset the memory of the fork. The canary `rsp` (`0x1107`) makes `0x1000` the stack page, where every canary register points: it is the one page an instruction writes to without a fault (with the Drizzler data pages), every other page being write-protected or not populated. The C injector keeps these pages mapped and copies their initial content back before each instruction, so that a result does not depend on the instructions that ran before. It then overwrites registers with the canary values and writes the next instruction to memory before resuming.

### XTF Guest Initialization (CPUID Handshake)

The XTF test harness running inside the guest VM configures the CPU environment before the C injector takes over. Communication between the guest and the injector uses a magic CPUID leaf (`0x13371337`), which triggers a VMEXIT that the C injector intercepts:

| Subleaf | Direction | Purpose |
|---------|-----------|---------|
| 0 | Guest → Injector | Setup complete signal. Injector pauses VM, clears HVM params, initializes register canaries, reads perf counter baseline. |
| 1 | Injector → Guest | Performance counter configuration. Returns 4 `PERFEVTSEL` values in RAX/RBX/RCX/RDX. Guest writes them to MSRs `0x186–0x189`. |
| 2 | Injector → Guest | SSE/AVX enablement flag in RAX. Guest sets CR4 flags (`OSFXSR`, `OSXSAVE`, `OSXMMEXCPT`) and XCR0 (`SSE`, `YMM`). |
| 3 | Injector → Guest | SYSCALL enablement flag in RAX. Guest configures `EFER.SCE`, `MSR_STAR`, `MSR_LSTAR`, `MSR_CSTAR`, `MSR_SYSENTER_*`. |
| 4 | Injector → Guest | FPU emulation flag in RAX. Guest sets `CR0.EM` to enable FPU emulation. |

The guest initialization sequence:
1. Query subleaf 2 → optionally enable SSE/AVX
2. Query subleaf 3 → optionally enable SYSCALL/SYSRET
3. Query subleaf 4 → optionally enable FPU emulation
4. Query subleaf 1 → configure performance counters
5. Call subleaf 0 → signal ready; injector takes over execution from this point

```{mermaid}
sequenceDiagram
    participant G as Guest (XTF)
    participant I as Injector (C)
    G->>I: CPUID leaf 0x13371337, subleaf 2
    I-->>G: SSE/AVX flag → sets CR4, XCR0
    G->>I: CPUID subleaf 3
    I-->>G: SYSCALL flag → sets EFER, MSR_STAR, etc.
    G->>I: CPUID subleaf 4
    I-->>G: FPU emulation flag → sets CR0.EM
    G->>I: CPUID subleaf 1
    I-->>G: PERFEVTSEL values in RAX-RDX → writes MSRs
    G->>I: CPUID subleaf 0
    Note over I: Setup complete — pause VM, clear HVM params, init canaries
```

After subleaf 0, the injector pauses the VM, unsets HVM parameters (Xenstore, IOREQ, console, etc.) to minimize hypervisor interference, and the guest never executes its own code again — all subsequent execution is injected instructions.

## Socket Protocol

Each worker and its C injector communicate over a Unix domain socket (`AF_UNIX`, `SOCK_SEQPACKET`: one read is one whole message), `{workdir}/injector_{pcpu}.sock`, in a synchronous request-response loop. The worker listens, the injector connects.

```{mermaid}
sequenceDiagram
    participant W as Worker (Rust)
    participant I as Injector (C)
    I->>W: send(InjectorResultMessage) of the injector's setup, discarded
    W->>I: send(instruction bytes)
    Note right of I: Inject into VM at 0xA000
    Note right of I: VM executes, VMEXITs
    Note right of I: Collect regs, perf ctrs, exit reason
    I->>W: send(InjectorResultMessage)
    Note left of W: Process result, advance fuzzer
    W->>I: send(next instruction)
    Note over W,I: ...repeat until the fuzzer is done...
    W->>I: close the socket
    Note right of I: Destroy the fork VM, exit
```

**Message sizes:**
- Instruction: 1-15 bytes (configurable via `insn_buf_size`)
- Result: 256-byte `InjectorResultMessage` struct (packed, little-endian), parsed by `ExecResult::from_bytes()` in `src/result.rs`

### InjectorResultMessage Structure

| Field | Type | Description |
|-------|------|-------------|
| `reason` | uint64 | VMEXIT reason |
| `qualification` | uint64 | VMEXIT qualification |
| `stack_value` | uint64 | Value read from guest stack |
| `perfct[7]` | uint64[7] | Performance counters (3 fixed + 4 programmable) |
| `regs[18]` | uint64[18] | 17 GP registers + CR2 |
| `gla` | uint64 | Guest linear address |
| `intr_info` | uint32 | Interrupt info field |
| `intr_error` | uint32 | Interrupt error code |
| `vec_info` | uint32 | IDT vectoring info |
| `vec_error` | uint32 | IDT vectoring error |
| `insn_size` | uint32 | Instruction length reported by CPU |
| `insn_info` | uint32 | Instruction info field |

## Result Classification

`ExecResult` (`src/result.rs`) holds the fields of the message. Results are classified from the VMEXIT reason:

- **Interrupted** (reason 1, `is_interrupted()`): External interrupt received — retry same instruction
- **Exception or NMI** (reason 0): Includes interrupt type and vector, page fault error code, CR2, stack value. `is_invalid_opcode()` is true for `#UD`.
- **EPT** (reason 48): EPT violation with R/W/X qualification (execute fault = incomplete instruction)
- **Other**: All remaining VMX exit reasons, among which the monitor trap flag (reason 37) of an instruction that completed

`type_str()`, `misc_str()` and `reg_delta_str()` give the `exit-type`, `misc` and `reg-delta` CSV columns. `kind()` is what the Tunnel fuzzer compares to tell similar results.

## Output Format

`CsvOutput` (`src/output.rs`) writes per-worker CSV files:

- `results_{id}.csv` — valid instructions
- `invalid_instructions_{id}.csv` — invalid opcodes

**Columns:** `insn` (hex-encoded bytes), `length`, `exit-type`, `misc` (cpu_len, insn_info, vectoring info, stack value, CR2, GLA), `pfct1`-`pfct7` (performance counter deltas), `reg-delta` (RIP, then the registers that changed from their canary value, in the order of the message).

Examples of `exit-type`: `vmexit:37`, `vmexit:48 ept:x`, `vmexit:0 interrupt_type:hw_exc interrupt_vector:invalid_opcode`.

The workdir also receives `worker_{id}.log` per worker, `config.txt`, `cpuinfo`, `prefix_scores.csv` after a [prefix discovery](#prefix-discovery-fuzzerprefixesrs), and with the Xen injector `dmidecode` and `parent_vm.cfg`.

`csvdiff` (`src/bin/csvdiff.rs`) compares two results files row by row, ignoring the performance counters, the order of the registers in `reg-delta`, `insn_info` on I/O exits, `cpu_len` on hardware exceptions and the values `RDTSC`, `RDTSCP`, `RDRAND` and `RDSEED` leave in the registers.

## Data Flow

```{mermaid}
flowchart TD
    E["main: run()"] --> B["injector::backend(): XenVm reads the PCPUs of the host"]
    B --> P["Backend::slots(): available PCPUs"]
    P --> |"for each PCPU"| INJ["Backend::injector(): create the parent VM (first call), listen on injector_{pcpu}.sock"]
    INJ --> C["Spawn C injector: connect, fork parent (COW), pin to PCPU"]
    INJ --> W["Worker (thread): current / exec / feedback loop"]
    W --> F["fuzzer::new(): share of the search space (tunnel: entries of the shared list)"]
    W --> X["Fuzzer ↔ socket ↔ C injector ↔ VM fork"]
    W --> CSV["CsvOutput logs results"]
    E --> CL["Print worker::Stats, cleanup (destroy forks, then parent VM)"]
```

## CPU Allocation

Two threads of one core share its execution resources, and the P-cores and E-cores of a hybrid CPU are different microarchitectures: both would pollute the results. Xen is booted with `smt=0`, and a run uses one CPU per core, on one type of core.

1. Query `xl info -n` for the topology: the core of each CPU, offline ones included
2. Query `xl cpupool-list -c` for the online CPUs: with `smt=0`, the second thread of a core stays offline. Two CPUs online on one core is a fatal error: SMT is enabled
3. Query `xl vcpu-list Domain-0` for the CPUs Dom0's VCPUs run on
4. Tell the cores apart: on a hybrid CPU, the P-cores are the cores with two threads and the E-cores the ones with a single thread. Any other CPU only has P-cores
5. Available = the online CPU of each core of the configured type (`core_type`, P-cores by default), without the cores Dom0 runs on
6. The last `jobs` available CPUs are used, one worker each
7. Each VM fork is pinned to its assigned PCPU by the C injector via `xl vcpu-pin --ignore-global-affinity-masks`

A hybrid CPU whose hyperthreading is disabled in the firmware has one thread on every core: its E-cores are then taken for P-cores.

Xen pins Dom0 on the first PCPUs (`dom0_vcpus_pin`), which are P-cores on a hybrid CPU. To leave every P-core to the workers, Dom0 is moved to E-cores after boot with `xl vcpu-pin`: the `xen` Ansible role installs `vmsifter-dom0-pin.service` for that (`xen_dom0_pcpus`).
