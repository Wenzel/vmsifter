// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

//! Xen backend: one parent XTF VM for the run, and per worker a C injector
//! process (injector/main.c) that forks the parent and executes our instructions in the fork.

use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use socket2::{Domain, SockAddr, Socket, Type};

use super::{Backend, Injector};
use crate::config::{Config, FuzzerMode};
use crate::result::{ExecResult, MSG_SIZE};

/// Given to a new injector to connect to our socket.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Given to an injector to destroy its fork VM once its socket is closed.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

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

/// PCPUs injectors can use, from `xl info` and `xl vcpu-list Domain-0`:
/// not Dom0's, and without SMT only the even ones.
fn available_pcpus(xl_info: &str, dom0_vcpus: &str, smt: bool) -> Option<Vec<u32>> {
    let max_cpu_id: u32 = xl_info
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim() == "max_cpu_id")
        .and_then(|(_, value)| value.trim().parse().ok())?;
    // header, then: Name ID VCPU CPU State Time(s) Affinity
    let dom0: Vec<u32> = dom0_vcpus
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().nth(3)?.parse().ok())
        .collect();
    Some(
        (0..=max_cpu_id)
            .filter(|cpu| !dom0.contains(cpu) && (smt || cpu % 2 == 0))
            .collect(),
    )
}

pub struct XenVm {
    cfg: Config,
    domid: u32,
    // dropped by the executor after the last injector: the forks need their parent
    _parent: ParentVm,
}

impl XenVm {
    /// Create the parent VM and run it until it is ready to be forked.
    pub fn new(cfg: &Config) -> io::Result<Self> {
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
        check(&mut setup)?;
        eprintln!("Parent VM: {domid}");
        Ok(Self {
            cfg: cfg.clone(),
            domid,
            _parent: parent,
        })
    }
}

impl Backend for XenVm {
    fn slots(&self, jobs: usize) -> io::Result<Vec<u32>> {
        let info = stdout_of(Command::new("xl").arg("info"))?;
        let dom0 = stdout_of(Command::new("xl").args(["vcpu-list", "Domain-0"]))?;
        let mut pcpus = available_pcpus(
            &String::from_utf8_lossy(&info),
            &String::from_utf8_lossy(&dom0),
            self.cfg.smt,
        )
        .ok_or_else(|| io::Error::other("no max_cpu_id in the output of xl info"))?;
        let used = jobs.min(pcpus.len());
        eprintln!("PCPU available: {} <=> Max jobs: {jobs} => {used}", pcpus.len());
        // the last ones, like the Python version
        pcpus.drain(..pcpus.len() - used);
        Ok(pcpus)
    }

    fn injector(&self, pcpu: u32) -> io::Result<Box<dyn Injector>> {
        let mut cmd = Command::new(&self.cfg.injector_path);
        cmd.args([
            "--domid",
            &self.domid.to_string(),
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
        Ok(Box::new(SocketInjector::new(cmd, &socket)?))
    }
}

/// A C injector process and the socket it answers on.
struct SocketInjector {
    conn: Socket,
    child: Child,
}

impl SocketInjector {
    /// Start `cmd --socket <socket>` and wait for it to connect.
    fn new(mut cmd: Command, socket: &Path) -> io::Result<Self> {
        let _ = fs::remove_file(socket);
        // SOCK_SEQPACKET: message boundaries are kept, one read is one whole message
        let listener = Socket::new(Domain::UNIX, Type::SEQPACKET, None)?;
        listener.bind(&SockAddr::unix(socket)?)?;
        listener.listen(1)?;
        listener.set_read_timeout(Some(CONNECT_TIMEOUT))?;

        cmd.arg("--socket").arg(socket).stderr(io::stdout());
        // Own process group: CTRL-C in the terminal must not reach the injector. It has no
        // signal handler, and killed it leaves its fork VM behind: we stop it (see drop).
        cmd.process_group(0);
        let child = cmd.spawn().map_err(|e| failed(&cmd, e))?;
        // from here the injector is stopped on error
        let mut injector = match listener.accept() {
            Ok((conn, _)) => Self { conn, child },
            Err(e) => {
                let mut child = child;
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed(&cmd, format!("did not connect to {}: {e}", socket.display())));
            }
        };
        // result of the injector's own setup: no instruction of ours ran yet
        injector.recv()?;
        Ok(injector)
    }

    fn recv(&mut self) -> io::Result<ExecResult> {
        let mut msg = [0; MSG_SIZE];
        match self.conn.read(&mut msg)? {
            MSG_SIZE => Ok(ExecResult::from_bytes(&msg)),
            0 => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Injector has closed the communication",
            )),
            // injector built with a different InjectorResultMessage layout ?
            n => Err(io::Error::other(format!(
                "Injector sent {n} bytes, expected a {MSG_SIZE} bytes message"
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
                eprintln!("Injector did not stop, killing it: its fork VM may be left behind");
                let _ = self.child.kill();
                let _ = self.child.wait();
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

    #[test]
    fn pcpus_exclude_dom0_and_smt_siblings() {
        let info = "host                   : xen\nnr_cpus                : 8\nmax_cpu_id             : 7\n";
        let dom0 = "Name                                ID  VCPU   CPU State   Time(s) Affinity (Hard / Soft)\n\
                    Domain-0                             0     0    0   r--      12.3  all / all\n\
                    Domain-0                             0     1    1   -b-       9.9  all / all\n";
        assert_eq!(available_pcpus(info, dom0, false), Some(vec![2, 4, 6]));
        assert_eq!(available_pcpus(info, dom0, true), Some(vec![2, 3, 4, 5, 6, 7]));
        assert_eq!(available_pcpus("nr_cpus : 8", dom0, true), None);
    }
}
