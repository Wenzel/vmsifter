//! A Xen host without Xen: `sudo`, `xl`, `xenpm` and `dmidecode` are scripts
//! recording their calls, the C injector is `dummy-injector`.
#![allow(dead_code)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs, process};

pub const VMSIFTER: &str = env!("CARGO_BIN_EXE_vmsifter");
pub const DUMMY_INJECTOR: &str = env!("CARGO_BIN_EXE_dummy-injector");

// Dom0 has PCPUs 0 and 1
const XL: &str = r#"#!/bin/sh
echo "xl $*" >> "$CALLS"
case "$1" in
    domid) echo 7 ;;
    info)
        echo "cpu_topology           :"
        echo "cpu:    core    socket     node"
        cpu=0
        while [ $cpu -le ${FAKE_MAX_CPU_ID:-7} ]; do echo "  $cpu: $cpu 0 0"; cpu=$((cpu + 1)); done
        echo "numa_info              :" ;;
    cpupool-list)
        echo "Name               CPU list"
        echo "Pool-0             0-${FAKE_MAX_CPU_ID:-7}" ;;
    vcpu-list)
        echo "Name ID VCPU CPU State Time(s) Affinity (Hard / Soft)"
        echo "Domain-0 0 0 0 r-- 1.0 all / all"
        echo "Domain-0 0 1 1 -b- 1.0 all / all" ;;
esac
"#;

/// A fresh directory holding the fake Xen host.
pub fn fake_host(test: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("vmsifter-test-{test}-{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("bin")).unwrap();
    for (name, script) in [
        ("sudo", "#!/bin/sh\nexec \"$@\"\n"),
        ("xl", XL),
        ("xenpm", "#!/bin/sh\n"),
        ("dmidecode", "#!/bin/sh\necho fake-dmi\n"),
    ] {
        let path = dir.join("bin").join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::create_dir_all(dir.join("xtf/tests/vmsifter")).unwrap();
    for flavor in ["hvm32", "hvm64"] {
        fs::write(
            dir.join(format!("xtf/tests/vmsifter/test-{flavor}-vmsifter.cfg")),
            format!("name=\"test-{flavor}-vmsifter\"\ntype=\"hvm\"\n"),
        )
        .unwrap();
    }
    dir
}

/// `vmsifter` on the fake host, writing to its `workdir`.
pub fn vmsifter(host: &Path) -> Command {
    let mut cmd = Command::new(VMSIFTER);
    cmd.env(
        "PATH",
        format!("{}:{}", host.join("bin").display(), env::var("PATH").unwrap()),
    )
    .env("CALLS", host.join("calls"))
    .env("VMSIFTER_INJECTOR__XENVM__INJECTOR_PATH", DUMMY_INJECTOR)
    .env("VMSIFTER_INJECTOR__XENVM__XTF_PATH", host.join("xtf"))
    .arg("--workdir")
    .arg(host.join("workdir"));
    cmd
}

/// The same fuzzer run by both versions against `dummy-injector`: they must send it
/// the same instructions, write the same CSV rows and log the same progress.
pub struct Differential<'a> {
    pub name: &'a str,
    /// Fuzzer mode and parameters (`-e`).
    pub mode: &'a str,
    pub params: Vec<String>,
    /// Variables both versions and the injector read their settings from.
    pub settings: Vec<(&'a str, String)>,
    pub workers: usize,
}

/// What was found identical.
#[derive(Default)]
pub struct Same {
    pub executions: usize,
    pub valid: usize,
    pub invalid: usize,
    pub progress: usize,
}

impl Differential<'_> {
    fn settings(&self, cmd: &mut Command) {
        cmd.env("VMSIFTER_REFRESH_FREQUENCY", "1000")
            .env("DUMMY_INJECTOR_TRACE", "1");
        cmd.envs(self.settings.iter().map(|(name, value)| (name, value)));
    }

    /// Run the Rust version: its directory of results, and the trace of each worker.
    pub fn rust(&self, host: &Path) -> (PathBuf, Vec<PathBuf>) {
        let mut cmd = vmsifter(host);
        self.settings(&mut cmd);
        // the search of the Python version
        cmd.env("VMSIFTER_TUNNEL_FIXED_SPLIT", "1");
        // PCPUs 2 to workers + 1
        cmd.env("FAKE_MAX_CPU_ID", (self.workers + 1).to_string());
        cmd.args(["-m", self.mode, "--jobs", &self.workers.to_string()]);
        cmd.args(self.params.iter().flat_map(|param| ["-e", param]));
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "{}: {}",
            self.name,
            String::from_utf8_lossy(&output.stderr)
        );
        let workdir = host.join("workdir");
        let traces = (0..self.workers)
            .map(|id| workdir.join(format!("injector_{}.sock.trace", id + 2)))
            .collect();
        (workdir, traces)
    }

    /// Run the Python version, with the interpreter of VMSIFTER_PYTHON.
    pub fn python(&self, host: &Path) -> (PathBuf, Vec<PathBuf>) {
        let workdir = host.join("python");
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut cmd = Command::new(env::var("VMSIFTER_PYTHON").unwrap_or("python3".to_string()));
        self.settings(&mut cmd);
        cmd.arg(manifest.join("tests/python_fuzzer.py"))
            .args([DUMMY_INJECTOR, self.mode, &self.workers.to_string()])
            .args(&self.params)
            .env("PYTHONPATH", manifest.parent().unwrap())
            .env("VMSIFTER_WORKDIR", &workdir)
            .env("VMSIFTER_INJECTOR__XENVM__INJECTOR_PATH", DUMMY_INJECTOR)
            .current_dir(host);
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "{}: {}",
            self.name,
            String::from_utf8_lossy(&output.stderr)
        );
        let traces = (0..self.workers)
            .map(|id| workdir.join(format!("injector_{id}.sock.trace")))
            .collect();
        (workdir, traces)
    }

    /// Run both versions and panic on the first difference.
    pub fn compare(&self) -> Same {
        let host = fake_host(&format!("diff-{}", self.name));
        let (rust_dir, rust_traces) = self.rust(&host);
        let (python_dir, python_traces) = self.python(&host);
        let mut same = Same::default();
        for id in 0..self.workers {
            let what = |file: &str| format!("{}, worker {id}, {file}", self.name);
            // every instruction sent, in order
            let (rust, python) = (lines(&rust_traces[id]), lines(&python_traces[id]));
            assert_same(&what("instructions sent"), &rust, &python);
            assert!(!rust.is_empty(), "{}", what("no instruction sent"));
            same.executions += rust.len();
            for (file, count) in [
                ("results", &mut same.valid),
                ("invalid_instructions", &mut same.invalid),
            ] {
                let file = format!("{file}_{id}.csv");
                let rust = rows(&rust_dir.join(&file));
                assert_same(&what(&file), &rust, &rows(&python_dir.join(&file)));
                *count += rust.len() - 1;
            }
            let file = format!("worker_{id}.log");
            let rust = progress(&rust_dir.join(&file));
            assert_same(&what(&file), &rust, &progress(&python_dir.join(&file)));
            assert!(rust[0].starts_with("Fuzzing range: "), "{rust:?}");
            same.progress += rust.len();
        }
        fs::remove_dir_all(host).unwrap();
        same
    }
}

pub fn lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path).unwrap().lines().map(str::to_string).collect()
}

/// CSV rows, with the `reg-delta` column sorted: Python writes it in no fixed order.
fn rows(path: &Path) -> Vec<String> {
    let csv = fs::read_to_string(path).unwrap();
    csv.lines()
        .map(|row| {
            let (rest, reg_delta) = row.rsplit_once(',').unwrap();
            let mut regs: Vec<&str> = reg_delta.split(' ').collect();
            regs.sort_unstable();
            format!("{rest},{}", regs.join(" "))
        })
        .collect()
}

/// What a worker log says of the search: its range, and where it was every 1000 instructions.
fn progress(path: &Path) -> Vec<String> {
    let log = fs::read_to_string(path).unwrap();
    log.lines()
        .filter_map(|line| {
            if let Some(at) = line.find("Fuzzing range: ") {
                return Some(line[at..].to_string());
            }
            // "[1000]insn: 00 [c0] 00   | 0.2930% | 51234 exec/sec", after the logging prefix in Python
            let line = &line[line.find("]insn: ")?..];
            Some(line[..line.rfind(" | ")?].to_string())
        })
        .collect()
}

/// The first difference between two lists, with what is around.
fn assert_same(what: &str, rust: &[String], python: &[String]) {
    if let Some(at) = (0..rust.len().max(python.len())).find(|&i| rust.get(i) != python.get(i)) {
        let from = at.saturating_sub(3);
        panic!(
            "{what}: first difference at line {} of {} (Rust) / {} (Python)\nRust:   {:#?}\nPython: {:#?}",
            at + 1,
            rust.len(),
            python.len(),
            &rust[from..rust.len().min(at + 2)],
            &python[from..python.len().min(at + 2)]
        );
    }
}
