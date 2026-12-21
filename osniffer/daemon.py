from __future__ import annotations

import os
import sys
from contextlib import suppress
from typing import Optional

from .crypto import ensure_dir

def daemonize(pid_file: Optional[str] = None) -> None:
    if os.name == "nt":
        raise RuntimeError("Daemon mode not supported on Windows.")
    pid = os.fork()
    if pid > 0:
        os._exit(0)
    os.setsid()
    pid = os.fork()
    if pid > 0:
        os._exit(0)
    for f in (sys.stdin, sys.stdout, sys.stderr):
        with suppress(Exception):
            f.flush()
    with open(os.devnull, "rb", 0) as f:
        os.dup2(f.fileno(), sys.stdin.fileno())
    with open(os.devnull, "ab", 0) as f:
        os.dup2(f.fileno(), sys.stdout.fileno())
        os.dup2(f.fileno(), sys.stderr.fileno())
    if pid_file:
        ensure_dir(pid_file)
        with open(pid_file, "w", encoding="utf-8") as f:
            f.write(str(os.getpid()))
