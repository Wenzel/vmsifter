<h1 align="center">
  <br>vmsifter</br>
</h1>

<h3 align="center">
Enhanced sandsifter with performance counter monitoring and ring0 execution
</h3>

<p align="center">
  <a href="https://intel.github.io/vmsifter/">
    <img src="https://img.shields.io/badge/📖-Documentation-green">
  <a>
  <a href="https://github.com/intel/vmsifter/actions?query=workflow%3ACI">
    <img src="https://github.com/intel/vmsifter/workflows/CI/badge.svg" alt="CI badge"/>
  </a>
</p>

## Requirements

- git
- build-essential
- docker
- a Rust toolchain (`cargo`), to build outside Docker

## Setup

### Xen

clone the repo and submodules
```shell
git submodule update --init --recursive
```

Install Xen with VM forking features
```shell
sudo apt-get update
sudo apt-get install -y iasl libyajl-dev libsystemd-dev ninja-build build-essential uuid-dev libncurses-dev pkg-config libglib2.0-dev libpixman-1-dev flex bison python3 python3-dev
cd xen
find ../patches/ -type f -name '*-xen-*' -print0 | sort -z | xargs -0 -n1 git apply
echo CONFIG_EXPERT=y > xen/.config
echo CONFIG_MEM_SHARING=y >> xen/.config
make -C xen olddefconfig
./configure --enable-systemd --disable-docs --disable-stubdom --disable-pvshim --enable-githttp
make -j$(nproc) debball
sudo dpkg -i dist/xen-upstream-*.deb
sudo systemctl enable xencommons.service
sudo systemctl enable xen-qemu-dom0-disk-backend.service
sudo systemctl enable xen-init-dom0.service
sudo systemctl enable xenconsoled.service
echo "/usr/local/lib" | sudo tee -a /etc/ld.so.conf.d/xen.conf
echo "none /proc/xen xenfs defaults,nofail 0 0" | sudo tee -a /etc/fstab
ldconfig
make distclean
git clean -xdf
git reset --hard $(git describe --tags --abbrev=0)
```

Update Grub and adapt `dom0_mem` and `dom0_max_vcpus` settings as needed:
```shell
echo "GRUB_CMDLINE_XEN_DEFAULT=\"hap_1gb=false hap_2mb=false ept=ad=0 altp2m=1 apicv=0 smt=0 console=vga hpet=legacy-replacement dom0_mem=8096M dom0_max_vcpus=8 dom0_vcpus_pin=1 iommu=no-sharept spec-ctrl=0 xpti=0 vpmu=bts \\\"cpufreq=hwp:hdc=0;xen:performance,verbose\\\"\"" >> /etc/default/grub
sudo mv /etc/grub.d/20_linux_xen /etc/grub.d/09_linux_xen
sudo update-grub
```

`smt=0` is required: VMSifter refuses to run with two threads of a core online.

VMSifter leaves alone the cores Dom0 runs on, and `dom0_vcpus_pin` puts Dom0 on the first PCPUs:
on a hybrid CPU, P-cores. To fuzz on every P-core, move Dom0 to E-cores after boot
(`xl vcpu-pin Domain-0 <vcpu> <pcpu>` for each VCPU). The Ansible role installs a systemd unit
doing so, `vmsifter-dom0-pin.service`, when `xen_dom0_pcpus` is set.

### VMSifter

VMSifter is a Rust crate at the root of the repository (binaries `vmsifter` and `csvdiff`),
driving a C injector (`injector/`) that talks to Xen through LibVMI.

With Docker, nothing else has to be built: `run.sh` builds the `vmsifter` image, which
contains the Xen tools, LibVMI, the patched XTF test VM, the injector and the `vmsifter` binary.

Without Docker:

```shell
cargo build --release   # target/release/vmsifter, target/release/csvdiff
cargo test              # no Xen needed
```

The `DRIZZLER` fuzzer assembles its tests with [keystone](https://www.keystone-engine.org) (GPL-2.0),
built from source with the `drizzler` feature, on by default: the build needs `cmake`, a C++
compiler and Python 3 with its headers (`python3-dev`), the binary needs `libstdc++` at run
time. The static build has every other fuzzer:

```shell
cargo build --release --target x86_64-unknown-linux-musl --no-default-features
```

The injector is built with meson, against the Xen libraries and the patched LibVMI
(see the `Dockerfile` for the complete sequence, XTF included):

```shell
meson setup build
ninja -C build
```

## Run

With Docker, what follows `--` is given to `vmsifter`:

```shell
./run.sh
./run.sh -- -m TUNNEL -j 4
```

The results are in `./workdir` (`./run.sh -w <dir>` to change it).

Directly, on a Xen host set up as described above:

```shell
target/release/vmsifter --jobs 4 --injector-path /path/to/injector --xtf-path /path/to/xtf
```

`--xtf-path` is the XTF tree, patched and built (`patches/0001-xtf-VMSifter-test-execution-VM.patch`,
`make TESTS=tests/vmsifter`). `vmsifter` calls `xl`, `xenpm`, `dmidecode` and the injector's setup
through `sudo`.

It creates the parent XTF VM, forks it once per worker, fuzzes until interrupted
(or `--max-insn`), and destroys the parent VM on exit, CTRL-C and errors included.

On a terminal, a live view shows where each worker is (speed, current instruction, and for
the tunnel its current entry), the progress of a tunnel run as one bar (entries done out of
the total) and the statistics of the run, refreshed 10 times per second; `q` or CTRL-C stop
the run. `--ui plain` keeps the plain messages, which is also what a run prints when its
output is not a terminal (`./run.sh -t false`).

Every setting is an option (`vmsifter --help`) and an environment variable: `VMSIFTER_JOBS`,
`VMSIFTER_X86__EXEC_MODE`, `VMSIFTER_INJECTOR__XENVM__PERFCTS`, ... `settings.toml` is not read.
See the [configuration reference](docs/source/reference/configuration.md).

### Fuzzers

The default fuzzer, `TUNNEL`, searches the instruction space byte by byte. The search is a
list of entries that all workers take from: an entry is `--min-prefix-count` to
`--max-prefix-count` prefixes followed by one opcode (`01`, `26 01`; behind an escape byte
of the manual, the opcode goes on: `0f a2`, `0f 38 00`, `c4 e2`), and a worker
searches every instruction starting with its entry before it takes the next one. The results
do not depend on the number of workers: same rows, in another order and in other files (see
[Comparing results](#comparing-results)). More jobs than entries is fine. A prefix alone and
instructions with more prefixes than `--max-prefix-count` are not run. Each worker log has one
line per finished entry: the entry, its executions and its seconds
(`Entry 660f: 1179524 executions, 138.768 s`). A worker stopped before the end of its entry
(`--max-insn`, CTRL-C, injector gone) ends with a line `Unfinished entry ...`, so the lines of
a log always add up to the executions of its worker.

The prefixes are not read from the manual: worker 0 finds those of the CPU before its campaign,
by running instructions. With no prefix asked for, the other workers do not wait for the end of
it: they search each opcode as soon as worker 0 has told it from a prefix. A worker whose next
entry needs more waits, says so in its log (`Waiting for the prefix discovery of worker 0`) and
shows as `waiting` in the live view; if worker 0 ends before the end of its discovery
(`--max-insn`, injector gone), it fails, and the run with it. A prefix is a byte after which the
instruction gets exactly one byte longer, for 75% or more of the bytes that follow it. The
score of each byte goes to `prefix_scores.csv` in the workdir, nothing of this discovery goes
to the results files, and the log of worker 0 and the terminal say what was found, and that it is left out of
the campaign with the default `--max-prefix-count`, 0:
`Prefix discovery: 11 prefix(es) found (26 2e 36 3e 64 65 66 67 f0 f2 f3), 88216 executions, 0.052 s; left out of the campaign: MAX_PREFIX_COUNT is 0`.
With the disassembler these are the 11 prefixes of the manual in 32-bit, and the same with the
REX bytes `40` to `4f` in 64-bit. `--prefix` gives the list instead: there is no discovery.

`--tunnel-fixed-split` runs the former search, the one of the Python version: the first bytes
are split once between the workers, and the results depend on their number.

`-m RANDOM` runs random bytes of random length. The seed (`--seed`) is logged and stored
in `config.txt`.

`-m CSV -e results_0.csv` replays the `insn` column of a results file, in order, and stops
at its end. With `--csv-log-diff-only`, only the instructions whose `exit-type` or
`reg-delta` differ from the file are logged. `--min-prefix-count` and `--extra-byte` also
run each instruction behind prefixes and with extra bytes.

`-m DRIZZLER --insn-buf-size 8192` runs tests of hundreds of instructions around `lzcnt` and
`movsb`: 240 per seed (`--drizzler-seed`, `--drizzler-num-seeds`). A test larger than the
buffer ends the run; the first one refuses to start it.

### Without Xen

`--injector-mode DISASM` decodes the instructions instead of executing them: no VM, no
injector, no `sudo`.

```shell
target/release/vmsifter -i DISASM -m RANDOM --max-insn 100000
```

### Comparing results

`csvdiff a.csv b.csv` compares two results files of any size row by row, leaving out what
changes from one run to the next on the same CPU (performance counters, order of the
registers, `insn_info` of I/O exits, `cpu_len` of hardware exceptions, values read by `RDTSC`,
`RDTSCP`, `RDRAND` and `RDSEED`).
Exit status: 0 same, 1 different, 2 cannot compare.

Two tunnel runs log the same rows, but the rows of an entry can be in the file of any worker,
and `csvdiff` compares row by row: merge the files of each run and sort them first. Both
files must start with the header line, so it is kept out of the sort. Here for the workdirs
`run1` and `run4`:

```shell
merge() { head -n 1 "$1_0.csv"; tail -q -n +2 "$1"_*.csv | LC_ALL=C sort; }
merge run1/results > run1.csv
merge run4/results > run4.csv
target/release/csvdiff run1.csv run4.csv
```

The invalid opcodes are in files of their own, compared the same way:

```shell
merge run1/invalid_instructions > run1_invalid.csv
merge run4/invalid_instructions > run4_invalid.csv
target/release/csvdiff run1_invalid.csv run4_invalid.csv
```

This is for runs that ended by themselves: an interrupted run stops in the middle of its
entries, and of a row.

## Output

In the workdir: `results_{id}.csv`, `invalid_instructions_{id}.csv` and `worker_{id}.log`
per worker, plus `config.txt`, `cpuinfo`, `prefix_scores.csv` when the tunnel found the prefixes
itself, and with the Xen injector `dmidecode` and `parent_vm.cfg`.

## Adding a fuzzer or an injector

- Fuzzer: implement `fuzzer::Fuzzer`, add it to `FuzzerMode` and `fuzzer::new`.
- Injector: implement `injector::Backend` (what a run shares) and `injector::Injector`
  (one per worker), add it to `InjectorMode` and `injector::backend`. Results are
  expressed as the VMEXIT the Xen injector would report (`result::ExecResult`).
- `dummy-injector` stands in for the C injector in `tests/xenvm.rs`.

## Differences with the former Python version

- The Drizzler seed defaults to the seed of the run (`--seed`). Where the Python version stops
  on an exception (first test larger than the buffer, test starting with a prefix byte), the
  run fails with a message.
- The CSV fuzzer replays its file once, with one worker whatever `--jobs` is: the Python
  version replays it once per job.
- `x86.min_buffer` and `x86.max_end_first_byte` have no option: the Python version cannot
  be given a usable value for them either.
- The tunnel shares a list of entries between its workers, each entry a search of its own:
  the Python version splits the first bytes once between them. A prefix alone and
  instructions with more prefixes than `--max-prefix-count` are not run.
  `--tunnel-fixed-split` gives the search of the Python version.
- The tunnel finds the prefixes by running instructions, where the Python version reads them
  from `x86.prefix`: in 64-bit the REX bytes are among them. `--prefix` has no default, and
  `x86.prefix_64` no option. The CSV fuzzer and `--tunnel-fixed-split` keep the 11 prefixes of
  the manual when `--prefix` is not given, without the REX bytes in 64-bit, as the Python
  version did before its update to dynaconf 3.3.
- The configuration is dumped to `config.txt`, not `config.yaml`.
- The random fuzzer is seeded (`--seed`): the seed is logged and stored in `config.txt`.
- Workers are threads, each with its own socket (`injector_{pcpu}.sock`).
- Injectors are stopped by closing their socket rather than with SIGTERM, and run in
  their own process group so that CTRL-C does not kill them before they destroy their fork VM.
- `reg-delta` lists the registers in a fixed order: `rip`, `rax`, `rbx`, ...

### Comparison tests

Each fuzzer is also compared with its Python version: both are given the same injector
(`dummy-injector`) and must send the same instructions, write the same CSV rows and log
the same progress; the tunnel is compared with `--tunnel-fixed-split`. These tests are
ignored by default (`tests/python_fuzzer.py` is their Python side). They need
`VMSIFTER_PYTHON`, a Python interpreter in which the Python
`vmsifter` package is installed (the one of git commit `98822b0`):

```shell
VMSIFTER_PYTHON=/path/to/python cargo test --release -- --ignored --nocapture
```

## Building the documentation

```shell
cd docs
make html
xdg-open build/html/index.html
```

## Disclaimer

Note: All components are provided for research and validation purposes only. Use at your own risk.

## References

- [sandsifter](https://github.com/xoreaxeaxeax/sandsifter)
