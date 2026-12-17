"""Reference side of the differential tests: a Python fuzzer, Worker and CSV output,
set up the way SifterExecutor.run() does, against an injector command instead of Xen.

usage: python_fuzzer.py <injector> <fuzzer mode> <nb_parts> [fuzzer parameter]...
Settings come from the VMSIFTER_* variables.
"""

import logging
import socket
import subprocess
import sys
from pathlib import Path

from vmsifter.config import settings
from vmsifter.fuzzer import CsvFuzzer, DrizzlerFuzzer, RandomFuzzer, TunnelFuzzer
from vmsifter.worker import Worker

FUZZERS = {"TUNNEL": TunnelFuzzer, "CSV": CsvFuzzer, "DRIZZLER": DrizzlerFuzzer, "RANDOM": RandomFuzzer}

injector, mode, nb_parts, params = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4:]
workdir = Path(settings.workdir)
workdir.mkdir(parents=True, exist_ok=True)
logging.getLogger().setLevel(logging.INFO)

fuzzer = FUZZERS[mode](extra_params=params or None)
for worker_id, sub_fuzzer in enumerate(fuzzer.partition(nb_parts)):
    path = workdir / f"injector_{worker_id}.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        server.bind(str(path))
        server.listen(1)
        process = subprocess.Popen([injector, "--socket", str(path)])
        conn, addr = server.accept()
    with conn, Worker(worker_id, sub_fuzzer) as worker:
        worker.handle_client(conn, addr)
    process.wait()
