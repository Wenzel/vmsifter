# Configuration

Every VMSifter setting is a command line option and, with one exception (`--fuzzer-param`), an environment variable. `vmsifter --help` lists them.

## Configuration sources and precedence

From the lowest to the highest precedence:

1. Default value
2. Environment variable prefixed by `VMSIFTER_`. (Ex: `VMSIFTER_DEBUG=TRUE`)
3. Command line option

No configuration file is read: `settings.toml` is not read.

Nested names are written with a double underscore (`VMSIFTER_X86__EXEC_MODE`). The same names with dots (`VMSIFTER_X86.EXEC_MODE`) are also accepted, when the double underscore form is not set.

Boolean variables:

- `VMSIFTER_DEBUG`, `VMSIFTER_CSV_LOG_DIFF_ONLY` and `VMSIFTER_FUZZER__DRIZZLER__AGGRESSIVE` belong to options without a value (`--debug`). As variables they are off when empty or one of `0`, `false`, `no`, `off`, `n`, `f`, and on with any other value.
- `--sse`, `--syscall` and `--fpu-emulation` take a value, `true` or `false`, on the command line (`--sse false`) and in their variable.

The settings of a run, with its seed, are written to `config.txt` in the [workdir](#workdir).

## Options

### `jobs`

Option: `-j`, `--jobs` — Variable: `VMSIFTER_JOBS`

How many workers VMSifter runs in parallel, at most. With the Xen injector, each worker needs an available PCPU: fewer workers run when fewer PCPUs are available. The `CSV` fuzzer always runs with one worker.

Default: `1`

### `fuzzer_mode`

Option: `-m`, `--fuzzer-mode` — Variable: `VMSIFTER_FUZZER_MODE`

Select which fuzzing mode to use. Case is ignored.

Choices:
- `RANDOM`: run random instructions
- `TUNNEL`: sandsifter-style black-box instruction discovery
- `CSV`: run instruction(s) from CSV file, given with [`--fuzzer-param`](#fuzzer_param)
- `DRIZZLER`: sequences of random instructions around the tested ones. Only in a build with the `drizzler` cargo feature (default).

Default: `TUNNEL`

### `injector_mode`

Option: `-i`, `--injector-mode` — Variable: `VMSIFTER_INJECTOR_MODE`

Select what executes the instructions. Case is ignored.

Choices:
- `XENVM`: forks of an XTF VM on Xen, through the C injector
- `DISASM`: decode instead of executing; runs without Xen

Default: `XENVM`

### `fuzzer_param`

Option: `-e`, `--fuzzer-param` — no variable

Extra parameter for the fuzzer. `CSV` fuzzer: the file to replay (required).

### `refresh_frequency`

Option: `-r`, `--refresh-freq` — Variable: `VMSIFTER_REFRESH_FREQUENCY`

Each worker logs its current instruction and its speed every `x` instructions.

Default: `10000`

### `insn_buf_size`

Option: `--insn-buf-size` — Variable: `VMSIFTER_INSN_BUF_SIZE`

Size of the instruction buffer: the maximum length of what is sent to the injector. The `DRIZZLER` fuzzer needs thousands of bytes.

Default: `15`

### `min_prefix_count`

Option: `--min-prefix-count` — Variable: `VMSIFTER_MIN_PREFIX_COUNT`

Minimum amount of prefixes an instruction starts with.

- `TUNNEL` fuzzer: the [entries](#tunnel_fixed_split) of the search have `min_prefix_count` to `max_prefix_count` leading [prefixes](#prefix). Instructions with fewer are not run.
- `CSV` fuzzer: when not `0`, each instruction also runs behind every sequence of `min_prefix_count` to `max_prefix_count` prefixes that fits in the buffer.

Default: `0`

### `max_prefix_count`

Option: `--max-prefix-count` — Variable: `VMSIFTER_MAX_PREFIX_COUNT`

Maximum amount of prefixes an instruction starts with (`TUNNEL` and `CSV` fuzzers). The `TUNNEL` fuzzer does not run instructions with more, nor a prefix alone. This only applies to its campaign: the discovery of the [prefixes](#prefix) runs instructions with one whatever the value, and with `0` the log of worker 0 and the terminal say that the prefixes found are left out.

The entries are counted on 64 bits: `Tunnel: too many entries, decrease MAX_PREFIX_COUNT` otherwise. With a list of [prefixes](#prefix) given, this is checked before anything runs. With the prefixes of the CPU, their number is not assumed: the error comes at the end of the discovery, once the VM is created, from every worker, and the run fails. With the 27 prefixes the disassembler has in 64-bit, that is from `12`.

Default: `0`

### `tunnel_fixed_split`

Option: `--tunnel-fixed-split` — Variable: `VMSIFTER_TUNNEL_FIXED_SPLIT`

How the `TUNNEL` fuzzer shares its search between the workers.

By default, the search is a list of entries that all workers take from. An entry is `min_prefix_count` to `max_prefix_count` prefixes followed by an opcode, one byte that is not a prefix: `01`, `26 01`. Behind an escape byte of the manual, the opcode is the next byte: `0f a2`, `0f 38 00`, `c4 e2` (see the [architecture](architecture.md)). The list has shorter prefix chains first, then chains and opcodes in ascending order: 4,070 entries with 11 [prefixes](#prefix) and no prefix asked for, 48,840 with up to 1, 541,310 with up to 2. A worker searches every instruction starting with its entry, then takes the next one. The results do not depend on the number of workers: the same rows are logged, in another order and in other files. There can be more jobs than entries.

With this option, the former search runs, the one of the Python version: the first bytes are split once between the workers, in ranges of equal width. Most workers finish early, and the results depend on the number of workers, since a search compares each result with the previous one across opcodes. A search behind prefixes (`min_prefix_count` not `0`) then needs one worker. Its [prefixes](#prefix) are not discovered. The comparison tests with the Python version use this option.

Default: `false`

### `workdir`

Option: `--workdir` — Variable: `VMSIFTER_WORKDIR`

VMSifter's working directory containing runtime information (logs, `config.txt`, the sockets `injector_{pcpu}.sock`) and CSV files output. Created if missing.

Default: `workdir`, in the current directory (`/workdir` in the Docker image)

### `debug`

Option: `-d`, `--debug` — Variable: `VMSIFTER_DEBUG`

Toggle debug output logging: each worker logs every buffer sent and message received, and the C injector is run with `--debug`.

### `max_insn`

Option: `--max-insn` — Variable: `VMSIFTER_MAX_INSN`

Stop each worker after that many executions. Those of the discovery of the [prefixes](#prefix) count for worker 0: stopped before its end, the workers that wait for it fail, and so does the run.

Default: none, run until the fuzzer is done or the run is interrupted

### `seed`

Option: `--seed` — Variable: `VMSIFTER_SEED`

Seed of the `RANDOM` fuzzer, and default seed of the `DRIZZLER` fuzzer.

Default: random; logged at startup and stored in `config.txt`

### `csv_log_diff_only`

Option: `--csv-log-diff-only` — Variable: `VMSIFTER_CSV_LOG_DIFF_ONLY`

`CSV` fuzzer: log only the results whose `exit-type` or `reg-delta` differ from the ones of the replayed file.

Default: off

### `extra_byte`

Option: `--extra-byte` — Variable: `VMSIFTER_EXTRA_BYTE`

`CSV` fuzzer: the number of extra byte(s) to add at the end of each instruction. The last one takes its values in the range `0x0 .. 0xff` sequentially, the others are zero.

Default: `0`

### `ui`

Option: `--ui <auto|tui|plain>` — Variable: `VMSIFTER_UI`

What a run shows while the workers fuzz. `tui` is a live view of the workers and of the statistics of the run, in which `q` and CTRL-C stop the run. For the `TUNNEL` fuzzer it shows one progress bar, entries done out of the total, and the current entry of each worker; while worker 0 finds the [prefixes](#prefix), the total is not known, and a worker with no entry to take yet is `waiting`. `plain` only prints messages. `auto` is `tui` when the input and the error output are a terminal, `plain` otherwise.

The logs and the results are the same in both.

Default: `auto`

### `core_type`

Option: `--core-type <pcore|ecore>` — Variable: `VMSIFTER_CORE_TYPE`

The type of core the workers run on. The P-cores and E-cores of a hybrid CPU are different microarchitectures, so a run uses one type. A CPU that is not hybrid only has P-cores.

Workers get one PCPU per core: see [CPU allocation](architecture.md#cpu-allocation).

:::{Note}
Xen has to boot with `smt=0`, so that nothing runs on the second thread of a core while an instruction executes on the first. VMSifter refuses to start when two threads of a core are online.
:::

Default: `pcore`

### `completion_rate_precision`

Option: `--completion-rate-precision` — Variable: `VMSIFTER_COMPLETION_RATE_PRECISION`

`TUNNEL` fuzzer: number of decimals of the completion rate shown in the worker log, and with [`tunnel_fixed_split`](#tunnel_fixed_split) the number of leading instruction bytes it is computed on. From `1` to `6`.

Default: `4`

### `x86`

#### `prefix`

Option: `--prefix` — Variable: `VMSIFTER_X86__PREFIX`

List of x86 prefix bytes used by the `TUNNEL` and `CSV` fuzzers, written as a list of decimal or `0x` hexadecimal bytes: `[0xf0, 102]`. The list is sorted.

Default: none.

- `TUNNEL` fuzzer: worker 0 finds the prefixes of the CPU by running instructions before its campaign. The other workers do not wait for the end of it when no prefix is asked for: they search each opcode as soon as it is told from a prefix. They wait for the entries that have a prefix. A prefix is a byte after which the instruction gets exactly one byte longer, for 75% or more of the bytes that follow it. The score of every byte is written to `prefix_scores.csv` in the [workdir](#workdir), and the log of worker 0 says what was found. With the disassembler: the 11 prefixes below in 32-bit, the same and the REX bytes (`0x40`-`0x4f`) in 64-bit. Given, the list is used as it is and there is no discovery. See the [architecture](architecture.md#prefix-discovery-fuzzerprefixesrs).
- `CSV` fuzzer, and `TUNNEL` fuzzer with [`tunnel_fixed_split`](#tunnel_fixed_split): the prefixes of the manual.

```
[
    0xF0,  # lock
    0xF2,  # repne / bound
    0xF3,  # rep
    0x2E,  # cs / branch taken
    0x36,  # ss / branch not taken
    0x3E,  # ds
    0x26,  # es
    0x64,  # fs
    0x65,  # gs
    0x66,  # data
    0x67,  # addr
]
```

The REX prefixes (`0x40`-`0x4f`) are not in that list, whatever the execution mode. There is no `x86.prefix_64` setting.

:::{note}
The last Python version (with `dynaconf` 3.3) did add `x86.prefix_64` to the list in 64-bit mode. Earlier ones ignored that setting by mistake, which is the behaviour kept here for the `CSV` fuzzer and `tunnel_fixed_split`.
:::

#### `exec_mode`

Option: `--exec-mode` — Variable: `VMSIFTER_X86__EXEC_MODE`

Desired x86 execution mode: `32`, `32pae` or `64`.

Default: `32`

### `fuzzer`

#### `drizzler`

##### `seed`

Option: `--drizzler-seed` — Variable: `VMSIFTER_FUZZER__DRIZZLER__SEED`

Seed of the tests.

Default: the [seed](#seed) of the run

##### `num_seeds`

Option: `--drizzler-num-seeds` — Variable: `VMSIFTER_FUZZER__DRIZZLER__NUM_SEEDS`

Run the tests of that many seeds. With more than one, the seeds are drawn from a generator initialized with the first one.

Default: `1`

##### `injections`

Option: `--drizzler-injections` — Variable: `VMSIFTER_FUZZER__DRIZZLER__INJECTIONS`

Accepted, and has no effect.

Default: `300`

##### `aggressive`

Option: `--drizzler-aggressive` — Variable: `VMSIFTER_FUZZER__DRIZZLER__AGGRESSIVE`

Also inject the tested instructions with their prefixes between the random instructions.

Default: off

### `injector`

#### `xenvm`

##### `injector_path`

Option: `--injector-path` — Variable: `VMSIFTER_INJECTOR__XENVM__INJECTOR_PATH`

Path to the Xen injector.

Default: `injector`, searched in `PATH`

##### `xtf_path`

Option: `--xtf-path` — Variable: `VMSIFTER_INJECTOR__XENVM__XTF_PATH`

Path to [`XTF`](https://xenbits.xenproject.org/docs/xtf/) framework with VMsifter patches applied and compiled. The configuration of the parent VM is read from `tests/vmsifter/test-<xl_config>-vmsifter.cfg` in it.

Default: `./xtf` (`/code/xtf` in the Docker image)

##### `xl.config`

Option: `--xl-config` — Variable: `VMSIFTER_INJECTOR__XENVM__XL__CONFIG`

XTF test VM flavor.

Default: from the [execution mode](#exec_mode): `hvm32`, `hvm32pae` or `hvm64`

##### `perfcts`

Option: `--perfcts` — Variable: `VMSIFTER_INJECTOR__XENVM__PERFCTS`

Chose the value to be set for the 4 configurable performance counters. These values are CPU specific and should be set accordingly.
Performance counters are automatically configured to freeze counting when in VMM or SMM modes and no PMI is enabled.

See `SDM Chapter 20 Performance Monitoring` for detailed documentation on performance counter settings and [`https://perfmon-events.intel.com`](https://perfmon-events.intel.com)

For example, to select `UOPS_ISSUED.ANY` on a Ice Lake processor we can find `EventSel=0EH UMask=01H`, therefore we would set `0x43010e` for one of the performance counters to enable it in both OS and USR modes.

```TOML
24-31b:     CMask
22b:        Enable
17b:        OS  // monitor active in OS mode (ring0)
16b:        USR // monitor active in USR mode (ring3)
8-15b:      UMask
0-7b:       EventSel
```

Default: `"0x043010e,0x04301c2,0x04307c1,0x44304a3"`

##### `sse`

Option: `--sse <true|false>` — Variable: `VMSIFTER_INJECTOR__XENVM__SSE`

Toggle to enable SSE and AVX instructions. Specificially enable the following control register bits:

```TOML
CR4: X86_CR4_OSFXSR | X86_CR4_OSXSAVE | X86_CR4_OSXMMEXCPT
XCR0: XSTATE_SSE | XSTATE_YMM
```

Default: `true`

##### `syscall`

Option: `--syscall <true|false>` — Variable: `VMSIFTER_INJECTOR__XENVM__SYSCALL`

Toggle to enable syscall instructions.

Default: `true`

##### `fpu_emulation`

Option: `--fpu-emulation <true|false>` — Variable: `VMSIFTER_INJECTOR__XENVM__FPU_EMULATION`

Toggle to enable x87 FPU emulation. Specifically enable to set the following control register bit:

```TOML
CR0: X86_CR0_EM
```

Default: `false`
