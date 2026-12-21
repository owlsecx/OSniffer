from __future__ import annotations

from .constants import VERSION

def build_parser():
    import argparse
    p = argparse.ArgumentParser(
        prog="osniffer",
        description=f"OSniffer v{VERSION} — Defensive Network Monitor",
        add_help=False,
    )
    p.add_argument("-i", "--interface",  default="",  help="Network interface")
    p.add_argument("--dns-only",         action="store_true")
    p.add_argument("--http-only",        action="store_true")
    p.add_argument("--tls-only",         action="store_true")
    p.add_argument("--arp-only",         action="store_true")
    p.add_argument("--icmp-only",        action="store_true")
    p.add_argument("--bpf",             default="")
    p.add_argument("--host",            default="")
    p.add_argument("--net",             default="")
    p.add_argument("--port",            nargs="+", default=[])
    p.add_argument("--duration", "-t",  type=int, default=0)
    p.add_argument("--count",    "-c",  type=int, default=0)
    p.add_argument("--mask-output",     action="store_true")
    p.add_argument("--lab-mode",        action="store_true")
    p.add_argument("--quiet",    "-q",  action="store_true")
    p.add_argument("--verbose",  "-v",  action="store_true")
    p.add_argument("--encrypt",         action="store_true")
    p.add_argument("--encrypt-password",default="")
    p.add_argument("--json",            default="", metavar="FILE")
    p.add_argument("--csv",             default="", metavar="FILE")
    p.add_argument("--html",            default="", metavar="FILE")
    p.add_argument("--web",             default="", metavar="HOST:PORT")
    p.add_argument("--daemon",          action="store_true")
    p.add_argument("--pid-file",        default="")
    p.add_argument("--show-top",        type=int, default=10)
    p.add_argument("--scan-window",     type=int, default=10)
    p.add_argument("--scan-threshold",  type=int, default=40)
    p.add_argument("--no-db",           action="store_true")
    p.add_argument("--version",         action="store_true")
    p.add_argument("--help",    "-h",   action="store_true")
    p.add_argument("--self-test", dest="self_test", action="store_true",
                    help="Run offline sandboxed self-test and exit")
    return p

# ─── ENTRY POINT ──────────────────────────────────────────────────────────────
