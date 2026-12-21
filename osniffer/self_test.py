from __future__ import annotations

import time

from .anomaly import AnomalyDetector
from .banner import banner
from .colours import C, color
from .config import SniffConfig
from .constants import VERSION
from .ui import err, ok

def run_self_test() -> int:
    """Offline sandboxed self-test — no live capture."""
    banner()
    print(color("  OSniffer Self-Test  (offline / sandboxed)", C.CYAN + C.BOLD))
    print()
    passed = failed = 0
    def check(name, cond):
        nonlocal passed, failed
        if cond:
            passed += 1; ok(name)
        else:
            failed += 1; err(name)

    cfg = SniffConfig()
    check("SniffConfig defaults", cfg.scan_threshold > 0)
    det = AnomalyDetector(cfg)
    # Simulate rapid ports from one source
    ts = time.time()
    hit = None
    for port in range(1, cfg.scan_threshold + 5):
        hit = det.check_port_scan(ts, "10.0.0.9", port)
        if hit:
            break
    check("Port-scan anomaly fires", hit is not None and bool(hit.get("kind")))
    # ARP flood
    hit2 = None
    for _ in range(cfg.arp_flood_threshold + 2):
        hit2 = det.check_arp_flood(ts, "10.0.0.1")
        if hit2:
            break
    check("ARP-flood anomaly fires", hit2 is not None)
    check("VERSION set", bool(VERSION))
    print()
    if failed == 0:
        ok(f"ALL {passed} CHECKS PASSED — detection engine healthy.")
        return 0
    err(f"{failed} FAILED, {passed} passed.")
    return 1


# ─── CLI ARG PARSER ───────────────────────────────────────────────────────────
