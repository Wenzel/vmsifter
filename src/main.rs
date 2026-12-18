// Copyright (C) 2022 Intel Corporation
// SPDX-License-Identifier: MIT

use std::io::{self, IsTerminal, Read};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::{env, fs, thread};

use clap::Parser;
use vmsifter::config::{Config, FuzzerMode, Ui};
use vmsifter::fuzzer::tunnel::Entries;
use vmsifter::{fuzzer, injector, worker};

mod tui;

/// Set by SIGINT / SIGTERM: the workers stop, then everything is torn down.
static STOP: AtomicBool = AtomicBool::new(false);

fn run(cfg: &Config) -> io::Result<()> {
    fs::create_dir_all(&cfg.workdir)?;
    let seed = match cfg.seed {
        Some(seed) => seed,
        None => {
            let mut bytes = [0; 8];
            fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
            u64::from_le_bytes(bytes)
        }
    };
    eprintln!("VMSifter started ! Seed: {seed}");
    // what produced the results goes with them
    fs::write(
        cfg.workdir.join("config.txt"),
        format!(
            "{:#?}\n",
            Config {
                seed: Some(seed),
                ..cfg.clone()
            }
        ),
    )?;
    // not fs::copy: it also copies the read-only mode, and the next run in this workdir fails
    fs::write(cfg.workdir.join("cpuinfo"), fs::read("/proc/cpuinfo")?)?;

    ctrlc::set_handler(|| STOP.store(true, Ordering::Relaxed)).map_err(io::Error::other)?;

    // a CSV file is replayed once: results depend on what ran before, splitting it would change them
    let jobs = if cfg.fuzzer_mode == FuzzerMode::Csv {
        1
    } else {
        cfg.jobs as usize
    };

    // Declared before the injectors, so dropped after them, on every path out of this function.
    let backend = injector::backend(cfg, &STOP)?;
    let slots = backend.slots(jobs)?;
    // A wrong fuzzer setting is reported before a parent VM is created for nothing. For the
    // tunnel, each worker: with a fixed split, its start depends on its share of the search space.
    let checked = if cfg.fuzzer_mode == FuzzerMode::Tunnel {
        slots.len()
    } else {
        1
    };
    for worker in 0..checked {
        // a counter of its own: no entry of the run is taken
        fuzzer::new(cfg, seed, worker, slots.len(), &Arc::default())?;
    }
    // all that the tunnels of the workers share: the number of the next entry to search
    let next_entry = &Arc::new(AtomicU64::new(0));
    // how many there are, for the live view: no list with a fixed split or another fuzzer
    let nb_entries = (cfg.fuzzer_mode == FuzzerMode::Tunnel && !cfg.tunnel_fixed_split)
        .then(|| Entries::new(cfg).map(|entries| entries.count()))
        .transpose()?;
    // one after the other: Xen forks the parent VM for each of them
    let injectors = slots
        .iter()
        .map(|&slot| backend.injector(slot))
        .collect::<io::Result<Vec<_>>>()?;

    let nb_workers = slots.len();
    let statuses: Vec<worker::Status> = slots.iter().map(|_| worker::Status::default()).collect();
    let live = match cfg.ui {
        Ui::Auto => io::stdin().is_terminal() && io::stderr().is_terminal(),
        Ui::Tui => true,
        Ui::Plain => false,
    };
    let results: Vec<thread::Result<io::Result<worker::Stats>>> = thread::scope(|s| {
        let workers: Vec<_> = injectors
            .into_iter()
            .zip(&slots)
            .zip(&statuses)
            .enumerate()
            .map(|(id, ((mut injector, slot), status))| {
                eprintln!("Assign Worker ID {id} => slot {slot}");
                s.spawn(move || {
                    // a fuzzer that cannot start is an end as well, for who watches the workers
                    let mut fuzzer = fuzzer::new(cfg, seed, id, nb_workers, next_entry)
                        .inspect_err(|e| status.lock().unwrap().end = Some(worker::End::Failed(e.to_string())))?;
                    // the injector is dropped with this thread: stopped before the backend goes
                    worker::run(id, cfg, &mut *fuzzer, &mut *injector, &STOP, status)
                })
            })
            .collect();
        if live {
            // the workers do not depend on it: without a display, they go on
            let entries = nb_entries.map(|total| (&**next_entry, total));
            if let Err(e) = tui::run(cfg, seed, &slots, &statuses, entries, &STOP, || {
                workers.iter().all(|w| w.is_finished())
            }) {
                eprintln!("No live view: {e}");
            }
        }
        workers.into_iter().map(|w| w.join()).collect()
    });

    let mut failed = 0;
    for (id, result) in results.into_iter().enumerate() {
        match result {
            Ok(Ok(stats)) => {
                eprintln!(
                    "Worker {id} fuzzing complete: {} insn, {} insn/sec\n{:#?}",
                    stats.nb_insn,
                    stats.exec_speed(),
                    stats.general
                )
            }
            Ok(Err(e)) => {
                failed += 1;
                eprintln!("Worker {id} failed: {e}");
            }
            Err(_) => {
                failed += 1;
                eprintln!("Worker {id} panicked");
            }
        }
    }
    if failed == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!("{failed} worker(s) failed")))
    }
}

fn main() -> ExitCode {
    // The Python version (Dynaconf) also reads nested settings from names with dots:
    // VMSIFTER_INJECTOR.XENVM.XTF_PATH, as its Dockerfile set it.
    for (name, value) in env::vars_os() {
        if let Some(name) = name
            .to_str()
            .filter(|name| name.starts_with("VMSIFTER_") && name.contains('.'))
        {
            let nested = name.replace('.', "__");
            if env::var_os(&nested).is_none() {
                // no other thread yet
                env::set_var(nested, value);
            }
        }
    }
    // run() has returned when we exit: the parent VM and the injectors are gone
    match run(&Config::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vmsifter: {e}");
            ExitCode::FAILURE
        }
    }
}
