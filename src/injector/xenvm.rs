// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

//! Xen backend: one parent XTF VM for the run, and per worker a C injector
//! process (injector/main.c) that forks the parent and executes our instructions in the fork.

use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};
use std::{env, fs};

use socket2::{Domain, SockAddr, Socket, Type};

use super::{Backend, Injector};
use crate::config::{Config, CoreType, FuzzerMode};
use crate::result::{ExecResult, MSG_SIZE};

/// Given to a new injector to connect to our socket.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Given to an injector to destroy its fork VM once its socket is closed.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// How often an injector that does not answer lets us see that the run is being stopped.
const STOP_POLL: Duration = Duration::from_millis(200);

fn failed(cmd: &Command, why: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("{cmd:?}: {why}"))
}

fn check(cmd: &mut Command) -> io::Result<()> {
    let status = cmd.status().map_err(|e| failed(cmd, e))?;
    if status.success() {
        Ok(())
    } else {
        Err(failed(cmd, status))
    }
}

/// `check`, given up when `stop` is set: a setup whose guest never gets ready would wait for ever.
fn check_until(cmd: &mut Command, stop: &AtomicBool) -> io::Result<()> {
    let mut child = cmd.spawn().map_err(|e| failed(cmd, e))?;
    loop {
        match child.try_wait().map_err(|e| failed(cmd, e))? {
            Some(status) if status.success() => return Ok(()),
            Some(status) => return Err(failed(cmd, status)),
            None if stop.load(Ordering::Relaxed) => {
                terminate(&mut child);
                return Err(failed(cmd, "stopped"));
            }
            None => sleep(Duration::from_millis(50)),
        }
    }
}

/// Ask a process to end (the C injector destroys its fork VM on SIGTERM), then make it.
/// False when it had to be killed, or could not be.
fn terminate(child: &mut Child) -> bool {
    let exited = |child: &mut Child| {
        let deadline = Instant::now() + STOP_TIMEOUT;
        while let Ok(None) = child.try_wait() {
            if Instant::now() > deadline {
                return false;
            }
            sleep(Duration::from_millis(10));
        }
        true
    };
    // SAFETY: a signal to a child that has not been waited for: its PID is still its own
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    if exited(child) {
        return true;
    }
    // behind sudo it may be out of our reach: not waited for without limit either
    let _ = child.kill();
    exited(child);
    false
}

/// A program as we would run it: `sudo` looks it up in its own `secure_path`, where an
/// injector found through PATH may not be.
fn resolve(program: &Path) -> PathBuf {
    if program.components().count() > 1 {
        return program.to_path_buf();
    }
    env::var_os("PATH")
        .and_then(|paths| {
            env::split_paths(&paths)
                .map(|dir| dir.join(program))
                .find(|path| path.is_file())
        })
        .unwrap_or_else(|| program.to_path_buf())
}

fn stdout_of(cmd: &mut Command) -> io::Result<Vec<u8>> {
    let out = cmd.stderr(Stdio::inherit()).output().map_err(|e| failed(cmd, e))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(failed(cmd, out.status))
    }
}

/// Destroys the VM when dropped.
struct ParentVm {
    name: String,
}

impl Drop for ParentVm {
    fn drop(&mut self) {
        eprintln!("Destroying parent VM ({})", self.name);
        if let Err(e) = check(Command::new("sudo").args(["xl", "destroy", &self.name])) {
            eprintln!("Parent VM left behind: {e}");
        }
    }
}

/// Give the VM of an xl config file a name no other run uses: VMs left behind
/// by another run cannot be mistaken for ours. Returns the new config and the name.
fn rename_vm(xl_cfg: &str, suffix: &str) -> Option<(String, String)> {
    let mut name = None;
    let lines: Vec<String> = xl_cfg
        .lines()
        .map(
            |line| match line.strip_prefix("name=\"").and_then(|rest| rest.strip_suffix('"')) {
                Some(old) => {
                    let new = format!("{old}-{suffix}");
                    let line = format!("name=\"{new}\"");
                    name = Some(new);
                    line
                }
                None => line.to_string(),
            },
        )
        .collect();
    Some((lines.join("\n"), name?))
}

/// PCPUs injectors can use: the one of each core of the wanted type, and no core Dom0 runs on.
/// A second thread on a core would pollute the results: Xen has to be booted with smt=0,
/// which leaves it offline, and two CPUs online on a core is an error.
///
/// From `xl info -n` (the core of each CPU, offline ones included), `xl cpupool-list -c`
/// (the online CPUs) and `xl vcpu-list Domain-0`.
fn available_pcpus(topology: &str, pools: &str, dom0_vcpus: &str, core_type: CoreType) -> Result<Vec<u32>, String> {
    // "cpu_topology :", "cpu: core socket node", then one line per CPU: "  0: 0 0 0"
    let mut cores: BTreeMap<(u32, u32), Vec<u32>> = BTreeMap::new();
    for line in topology
        .lines()
        .skip_while(|line| !line.starts_with("cpu_topology"))
        .skip(2)
    {
        let Some((cpu, core_socket)) = line.split_once(':') else {
            break;
        };
        let mut ids = core_socket.split_whitespace().map(str::parse::<u32>);
        let (Ok(cpu), Some(Ok(core)), Some(Ok(socket))) = (cpu.trim().parse(), ids.next(), ids.next()) else {
            break;
        };
        cores.entry((socket, core)).or_default().push(cpu);
    }
    // header, then: Name CPU-list, the list being "0,2,4-7"
    let online: Vec<u32> = pools
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().last())
        .flat_map(|list| list.split(','))
        .filter_map(|range| {
            let (first, last) = range.split_once('-').unwrap_or((range, range));
            Some(first.parse::<u32>().ok()?..=last.parse().ok()?)
        })
        .flatten()
        .collect();
    // header, then: Name ID VCPU CPU State Time(s) Affinity
    let dom0: Vec<u32> = dom0_vcpus
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().nth(3)?.parse().ok())
        .collect();
    // shortcut: a hybrid CPU is told by its cores with two threads (P) next to cores with
    // one (E), so with hyperthreading disabled in the firmware its E-cores count as P-cores;
    // read the core type of each CPU (CPUID leaf 0x1a) when that has to work.
    let hybrid = cores.values().any(|cpus| cpus.len() == 1) && cores.values().any(|cpus| cpus.len() > 1);
    if let Some(cpus) = cores
        .values()
        .find(|cpus| cpus.iter().filter(|cpu| online.contains(cpu)).count() > 1)
    {
        return Err(format!(
            "SMT is enabled: PCPUs {cpus:?} are two threads of one core, and what runs on one changes \
             the results of the other. Boot Xen with smt=0"
        ));
    }
    let mut pcpus: Vec<u32> = cores
        .values()
        .filter(|cpus| (hybrid && cpus.len() == 1) == (core_type == CoreType::Ecore))
        .filter(|cpus| !cpus.iter().any(|cpu| dom0.contains(cpu)))
        .filter_map(|cpus| cpus.iter().copied().find(|cpu| online.contains(cpu)))
        .collect();
    pcpus.sort_unstable();
    Ok(pcpus)
}

pub struct XenVm {
    cfg: Config,
    pcpus: Vec<u32>,
    stop: &'static AtomicBool,
    // Created for the first injector: what can be refused before, is, with no VM to destroy.
    // Dropped with the backend, after the last injector: the forks need their parent.
    parent: OnceCell<(u32, ParentVm)>,
}

impl XenVm {
    /// The PCPUs of the host that workers can use. No VM yet.
    pub fn new(cfg: &Config, stop: &'static AtomicBool) -> io::Result<Self> {
        let topology = stdout_of(Command::new("xl").args(["info", "-n"]))?;
        let pools = stdout_of(Command::new("xl").args(["cpupool-list", "-c"]))?;
        let dom0 = stdout_of(Command::new("xl").args(["vcpu-list", "Domain-0"]))?;
        let pcpus = available_pcpus(
            &String::from_utf8_lossy(&topology),
            &String::from_utf8_lossy(&pools),
            &String::from_utf8_lossy(&dom0),
            cfg.core_type,
        )
        .map_err(io::Error::other)?;
        if pcpus.is_empty() {
            return Err(io::Error::other(format!(
                "no {:?} is free for a worker (xl info -n, xl cpupool-list -c, xl vcpu-list Domain-0)",
                cfg.core_type
            )));
        }
        let mut cfg = cfg.clone();
        cfg.injector_path = resolve(&cfg.injector_path);
        Ok(Self {
            cfg,
            pcpus,
            stop,
            parent: OnceCell::new(),
        })
    }

    /// Create the parent VM and run it until it is ready to be forked.
    fn create_parent(&self) -> io::Result<(u32, ParentVm)> {
        let cfg = &self.cfg;
        // only needed when hwp is used, otherwise already set from the Xen command line
        let _ = Command::new("sudo")
            .args(["xenpm", "set-cpufreq-cppc", "performance"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        // the machine under test goes with the results
        fs::write(
            cfg.workdir.join("dmidecode"),
            stdout_of(Command::new("sudo").arg("dmidecode"))?,
        )?;

        let template = cfg
            .xtf_path
            .join(format!("tests/vmsifter/test-{}-vmsifter.cfg", cfg.xl_config()));
        let content =
            fs::read_to_string(&template).map_err(|e| io::Error::other(format!("{}: {e}", template.display())))?;
        let uuid = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
        let (content, name) = rename_vm(&content, uuid.trim())
            .ok_or_else(|| io::Error::other(format!("No VM name in {}", template.display())))?;
        let xl_cfg = cfg.workdir.join("parent_vm.cfg");
        fs::write(&xl_cfg, content)?;

        check(Command::new("sudo").args(["xl", "create", "-p"]).arg(&xl_cfg))?;
        let parent = ParentVm { name };
        let domid = stdout_of(Command::new("sudo").args(["xl", "domid", &parent.name]))?;
        let domid: u32 = String::from_utf8_lossy(&domid)
            .trim()
            .parse()
            .map_err(|e| io::Error::other(format!("xl domid {}: {e}", parent.name)))?;

        eprintln!("Setup parent");
        let mut setup = Command::new("sudo");
        setup
            .arg(&cfg.injector_path)
            .args(["--setup", "--domid", &domid.to_string(), "--perfcts", &cfg.perfcts]);
        for (enabled, flag) in [
            (cfg.debug, "--debug"),
            (cfg.sse, "--sse"),
            (cfg.syscall, "--syscall"),
            (cfg.fpu_emulation, "--fpu-emulation"),
        ] {
            if enabled {
                setup.arg(flag);
            }
        }
        check_until(&mut setup, self.stop)?;
        eprintln!("Parent VM: {domid}");
        Ok((domid, parent))
    }
}

impl Backend for XenVm {
    fn slots(&self, jobs: usize) -> io::Result<Vec<u32>> {
        let used = jobs.min(self.pcpus.len());
        eprintln!("PCPU available: {} <=> Max jobs: {jobs} => {used}", self.pcpus.len());
        // the last ones, like the Python version
        Ok(self.pcpus[self.pcpus.len() - used..].to_vec())
    }

    fn injector(&self, pcpu: u32) -> io::Result<Box<dyn Injector>> {
        let domid = match self.parent.get() {
            Some((domid, _)) => *domid,
            None => {
                let parent = self.create_parent()?;
                self.parent.get_or_init(|| parent).0
            }
        };
        let mut cmd = Command::new(&self.cfg.injector_path);
        cmd.args([
            "--domid",
            &domid.to_string(),
            "--insn-buf-size",
            &self.cfg.insn_buf_size.to_string(),
        ])
        .args(["--pin-cpu", &pcpu.to_string()])
        // one instruction at a time, but for Drizzler: its tests run whole, with memory to work on
        .arg(if self.cfg.fuzzer_mode == FuzzerMode::Drizzler {
            "--drizzler"
        } else {
            "--mtf"
        });
        if self.cfg.debug {
            cmd.arg("--debug");
        }
        let socket = self.cfg.workdir.join(format!("injector_{pcpu}.sock"));
        Ok(Box::new(SocketInjector::new(cmd, &socket, self.stop)?))
    }
}

/// A C injector process and the socket it answers on.
struct SocketInjector {
    conn: Socket,
    child: Child,
    stop: &'static AtomicBool,
}

impl SocketInjector {
    /// Start `cmd --socket <socket>` and wait for it to connect.
    fn new(mut cmd: Command, socket: &Path, stop: &'static AtomicBool) -> io::Result<Self> {
        let _ = fs::remove_file(socket);
        // SOCK_SEQPACKET: message boundaries are kept, one read is one whole message
        let listener = Socket::new(Domain::UNIX, Type::SEQPACKET, None)?;
        listener.bind(&SockAddr::unix(socket)?)?;
        listener.listen(1)?;
        // the wait for an injector is cut in slices, between which a stop is seen
        listener.set_read_timeout(Some(STOP_POLL))?;

        cmd.arg("--socket").arg(socket).stderr(io::stdout());
        // Own process group: CTRL-C in the terminal must not reach the injector, which would
        // end under its worker. The worker sees the stop first, then we stop it (see drop).
        cmd.process_group(0);
        let mut child = cmd.spawn().map_err(|e| failed(&cmd, e))?;
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let conn = loop {
            let why = match listener.accept() {
                Ok((conn, _)) => break conn,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                    ) =>
                {
                    if stop.load(Ordering::Relaxed) {
                        "stopped".to_string()
                    } else if Instant::now() > deadline {
                        format!("nothing after {CONNECT_TIMEOUT:?}")
                    } else {
                        continue;
                    }
                }
                Err(e) => e.to_string(),
            };
            // Not killed at once: it forks the parent VM as soon as it is connected, which it
            // may be by now, and only destroys its fork when it is asked to end.
            if !terminate(&mut child) {
                eprintln!("Injector did not stop, killed: its fork VM may be left behind");
            }
            return Err(failed(&cmd, format!("did not connect to {}: {why}", socket.display())));
        };
        // from here the injector is stopped on error
        let mut injector = Self { conn, child, stop };
        // An injector whose VM hangs never answers: this wait is cut in slices as well, so that
        // the run still ends and the VMs are destroyed.
        injector.conn.set_read_timeout(Some(STOP_POLL))?;
        // result of the injector's own setup: no instruction of ours ran yet
        injector.recv()?;
        Ok(injector)
    }

    fn recv(&mut self) -> io::Result<ExecResult> {
        // one byte more than a message: a longer one is cut to the buffer, and would pass for one
        let mut msg = [0; MSG_SIZE + 1];
        let read = loop {
            match self.conn.read(&mut msg) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                    ) =>
                {
                    if self.stop.load(Ordering::Relaxed) {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "stopped while the injector was not answering",
                        ));
                    }
                }
                read => break read?,
            }
        };
        match read {
            MSG_SIZE => Ok(ExecResult::from_bytes(msg.first_chunk().unwrap())),
            0 => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Injector has closed the communication",
            )),
            // injector built with a different InjectorResultMessage layout ?
            n => Err(io::Error::other(format!(
                "Injector sent {}{n} bytes, expected a {MSG_SIZE} bytes message",
                if n > MSG_SIZE { "at least " } else { "" }
            ))),
        }
    }
}

impl Injector for SocketInjector {
    fn exec(&mut self, insn: &[u8]) -> io::Result<ExecResult> {
        self.conn.write_all(insn)?;
        self.recv()
    }
}

impl Drop for SocketInjector {
    fn drop(&mut self) {
        // the injector reads 0 bytes instead of an instruction, destroys its fork VM and exits
        let _ = self.conn.shutdown(Shutdown::Both);
        let deadline = Instant::now() + STOP_TIMEOUT;
        while let Ok(None) = self.child.try_wait() {
            if Instant::now() > deadline {
                // It only looks at its socket on a VMEXIT, which a guest that hangs does not give.
                if !terminate(&mut self.child) {
                    eprintln!("Injector did not stop, killed: its fork VM may be left behind");
                }
                return;
            }
            sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_gets_a_unique_name() {
        let (cfg, name) = rename_vm("name=\"test-hvm32-vmsifter\"\ntype=\"hvm\"\nvcpus=1", "abc").unwrap();
        assert_eq!(name, "test-hvm32-vmsifter-abc");
        assert_eq!(cfg, "name=\"test-hvm32-vmsifter-abc\"\ntype=\"hvm\"\nvcpus=1");
        assert_eq!(rename_vm("type=\"hvm\"", "abc"), None);
    }

    /// Stopped while it has not connected: at once, and with the signal it can clean up on.
    #[test]
    fn injector_that_does_not_connect_is_stopped() {
        static STOP: AtomicBool = AtomicBool::new(false);
        let dir = env::temp_dir().join(format!("vmsifter-test-no-connect-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut cmd = Command::new("sh");
        cmd.current_dir(&dir).args([
            "-c",
            "trap 'touch terminated; exit' TERM; touch ready; while :; do sleep 0.05; done",
        ]);
        let begin = Instant::now();
        let result = std::thread::scope(|s| {
            s.spawn(|| {
                while !dir.join("ready").exists() && begin.elapsed() < CONNECT_TIMEOUT {
                    sleep(Duration::from_millis(10));
                }
                STOP.store(true, Ordering::Relaxed);
            });
            SocketInjector::new(cmd, &dir.join("injector.sock"), &STOP)
        });
        assert!(result.is_err());
        assert!(begin.elapsed() < CONNECT_TIMEOUT / 2, "{:?}", begin.elapsed());
        assert!(dir.join("terminated").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pcpus_are_one_per_core_of_the_wanted_type_without_dom0() {
        // `threads` CPUs on each core, in the order of their numbers
        let topology = |threads: &[u32]| {
            let mut out =
                "nr_cpus                : 8\ncpu_topology           :\ncpu:    core    socket     node\n".to_string();
            let mut cpu = 0;
            for (core, &n) in threads.iter().enumerate() {
                for _ in 0..n {
                    out += &format!("{cpu:>3}:{core:>8}        0        0\n");
                    cpu += 1;
                }
            }
            // numbered lines as well, which are not CPUs
            out + "numa_info              :\nnode:    memsize    memfree    distances\n   0:     65536      1024      10\n"
        };
        let pools = |cpus: &str| format!("Name               CPU list\nPool-0             {cpus}\n");
        let dom0 = "Name                                ID  VCPU   CPU State   Time(s) Affinity (Hard / Soft)\n\
                    Domain-0                             0     0    0   r--      12.3  all / all\n\
                    Domain-0                             0     1    2   -b-       9.9  all / all\n";

        // hybrid, smt=0: P-cores are 0-1, 2-3, 4-5, 6-7 with their odd CPU offline, E-cores 8 to 11
        let hybrid = topology(&[2, 2, 2, 2, 1, 1, 1, 1]);
        let online = pools("0,2,4,6,8,9,10,11");
        assert_eq!(
            available_pcpus(&hybrid, &online, dom0, CoreType::Pcore).unwrap(),
            [4, 6]
        );
        assert_eq!(
            available_pcpus(&hybrid, &online, dom0, CoreType::Ecore).unwrap(),
            [8, 9, 10, 11]
        );

        // SMT left on, hybrid CPU or not: refused
        assert!(available_pcpus(&hybrid, &pools("0-11"), dom0, CoreType::Ecore).is_err());
        let smt = topology(&[2, 2, 2, 2]);
        let refused = available_pcpus(&smt, &pools("0-7"), dom0, CoreType::Pcore).unwrap_err();
        assert!(
            refused.contains("PCPUs [0, 1]") && refused.contains("smt=0"),
            "{refused}"
        );
        assert_eq!(
            available_pcpus(&smt, &pools("0,2,4,6"), dom0, CoreType::Pcore).unwrap(),
            [4, 6]
        );

        // one thread per core everywhere: no E-core to tell apart
        let flat = topology(&[1, 1, 1, 1]);
        assert_eq!(
            available_pcpus(&flat, &pools("0-3"), dom0, CoreType::Pcore).unwrap(),
            [1, 3]
        );
        assert_eq!(
            available_pcpus(&flat, &pools("0-3"), dom0, CoreType::Ecore).unwrap(),
            []
        );
    }
}
