//! The Xen backend end to end, without Xen: `sudo`, `xl`, `xenpm` and `dmidecode`
//! are scripts recording their calls, the C injector is `dummy-injector`.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use std::{fs, thread};

mod common;
use common::{fake_host, VMSIFTER};

/// The random fuzzer on the fake host, 2 workers.
fn vmsifter(host: &Path) -> Command {
    let mut cmd = common::vmsifter(host);
    cmd.args(["-m", "RANDOM", "--seed", "1", "--jobs", "2"]);
    cmd
}

fn xl_calls(host: &Path) -> Vec<String> {
    fs::read_to_string(host.join("calls"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

/// The host was checked, then the parent VM created, and destroying it is the last thing done.
fn assert_parent_lifecycle(host: &Path) {
    let calls = xl_calls(host);
    assert_eq!(
        calls[..4],
        [
            "xl info -n",
            "xl cpupool-list -c",
            "xl vcpu-list Domain-0",
            &format!("xl create -p {}", host.join("workdir/parent_vm.cfg").display()),
        ],
        "{calls:?}"
    );
    let name = calls[4].strip_prefix("xl domid ").unwrap();
    assert!(name.starts_with("test-hvm32-vmsifter-") && name.len() > 30, "{name}");
    assert_eq!(*calls.last().unwrap(), format!("xl destroy {name}"), "{calls:?}");
    assert_eq!(calls.iter().filter(|c| c.starts_with("xl destroy")).count(), 1);
}

#[test]
fn xen_run_matches_the_disassembler_and_tears_the_parent_down() {
    let host = fake_host("run");
    assert!(vmsifter(&host).args(["--max-insn", "500"]).status().unwrap().success());
    assert_parent_lifecycle(&host);
    assert_eq!(
        fs::read_to_string(host.join("workdir/dmidecode")).unwrap(),
        "fake-dmi\n"
    );

    // same fuzzer, same seed, same decoder behind both injectors: same files
    let direct = host.join("direct");
    let status = Command::new(VMSIFTER)
        .args([
            "-i",
            "DISASM",
            "-m",
            "RANDOM",
            "--seed",
            "1",
            "--jobs",
            "2",
            "--max-insn",
            "500",
            "--workdir",
        ])
        .arg(&direct)
        .status()
        .unwrap();
    assert!(status.success());
    let mut rows = 0;
    for csv in [
        "results_0.csv",
        "results_1.csv",
        "invalid_instructions_0.csv",
        "invalid_instructions_1.csv",
    ] {
        let expected = fs::read_to_string(direct.join(csv)).unwrap();
        rows += expected.lines().count() - 1;
        assert_eq!(
            expected,
            fs::read_to_string(host.join("workdir").join(csv)).unwrap(),
            "{csv}"
        );
    }
    assert_eq!(rows, 1000);
    fs::remove_dir_all(host).unwrap();
}

#[test]
fn parent_is_destroyed_when_its_setup_fails() {
    let host = fake_host("setup-fails");
    assert!(!vmsifter(&host)
        .env("DUMMY_INJECTOR_FAIL_SETUP", "1")
        .status()
        .unwrap()
        .success());
    assert_parent_lifecycle(&host);
    fs::remove_dir_all(host).unwrap();
}

#[test]
fn sigint_ends_a_run_whose_injectors_do_not_answer() {
    let host = fake_host("stall");
    let mut child = vmsifter(&host).env("DUMMY_INJECTOR_STALL", "exec").spawn().unwrap();
    // each worker has sent its first instruction, and waits
    let deadline = Instant::now() + Duration::from_secs(20);
    while !host.join("workdir/worker_1.log").exists() {
        assert!(Instant::now() < deadline, "workers did not start");
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(300));
    assert!(Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap()
        .success());
    assert!(child.wait().unwrap().success());
    assert_parent_lifecycle(&host);
    let log = fs::read_to_string(host.join("workdir/worker_0.log")).unwrap();
    assert!(log.contains("[1]Stopped while waiting for the injector"), "{log}");
    fs::remove_dir_all(host).unwrap();
}

#[test]
fn sigint_ends_a_setup_that_does_not() {
    let host = fake_host("stall-setup");
    let mut child = vmsifter(&host).env("DUMMY_INJECTOR_STALL", "setup").spawn().unwrap();
    // the parent VM exists, its setup is next
    let deadline = Instant::now() + Duration::from_secs(20);
    while !fs::read_to_string(host.join("calls")).is_ok_and(|calls| calls.contains("xl domid")) {
        assert!(Instant::now() < deadline, "no parent VM");
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(300));
    assert!(Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap()
        .success());
    // not a run that went well, but one that ends, its parent VM destroyed
    assert!(!child.wait().unwrap().success());
    assert_parent_lifecycle(&host);
    fs::remove_dir_all(host).unwrap();
}

#[test]
fn a_tunnel_no_worker_can_start_creates_no_vm() {
    let host = fake_host("tunnel-starts");
    let behind_a_prefix = ["--min-prefix-count", "1", "--max-prefix-count", "1"];
    for wrong in [
        // no prefix to start an entry with
        &["--prefix", "[]"][..],
        // fixed split: the workers after the first one start from a single byte, too short
        &["--tunnel-fixed-split"],
    ] {
        let output = common::vmsifter(&host)
            .args(["-m", "TUNNEL", "--jobs", "2"])
            .args(behind_a_prefix)
            .args(wrong)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{wrong:?}");
    }
    let calls = xl_calls(&host);
    assert!(!calls.iter().any(|call| call.starts_with("xl create")), "{calls:?}");

    // entries have their prefixes: every worker can start behind one. The prefix is given:
    // stopped that early, worker 0 would not have found it, and the other worker would fail
    let output = common::vmsifter(&host)
        .args(["-m", "TUNNEL", "--jobs", "2", "--max-insn", "10"])
        .args(["--prefix", "[0x26]"])
        .args(behind_a_prefix)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

    // fixed split, more jobs than first bytes to share, on a host with room for 2 workers: 2 are run
    let output = common::vmsifter(&host)
        .args([
            "-m",
            "TUNNEL",
            "--jobs",
            "512",
            "--max-insn",
            "10",
            "--tunnel-fixed-split",
        ])
        .env("FAKE_MAX_CPU_ID", "3")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    fs::remove_dir_all(host).unwrap();
}

#[test]
fn parent_is_destroyed_on_sigint() {
    let host = fake_host("sigint");
    let mut child = vmsifter(&host).spawn().unwrap();
    // the workers are running once they have written results
    let deadline = Instant::now() + Duration::from_secs(20);
    let rows = |worker: u32| {
        fs::read_to_string(host.join(format!("workdir/results_{worker}.csv"))).map_or(0, |csv| csv.lines().count())
    };
    while rows(0) < 2 || rows(1) < 2 {
        assert!(Instant::now() < deadline, "workers did not start");
        thread::sleep(Duration::from_millis(10));
    }
    assert!(Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap()
        .success());
    assert!(child.wait().unwrap().success());
    assert_parent_lifecycle(&host);
    // the results written until then are complete rows
    let results = fs::read_to_string(host.join("workdir/results_0.csv")).unwrap();
    assert!(results.ends_with("\r\n") && results.lines().count() > 1);
    fs::remove_dir_all(host).unwrap();
}
