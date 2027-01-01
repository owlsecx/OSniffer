from __future__ import annotations

import sys
from contextlib import suppress

from .banner import banner
from .cli import build_parser
from .config import SniffConfig
from .constants import BASE_DIR, CODENAME, DEVELOPER, EXPORT_DIR, VERSION, WEBSITE
from .daemon import daemonize
from .help_text import show_help
from .menu import main_menu
from .netutil import require_root
from .self_test import run_self_test
from .sniffer import OSniffer
from .colours import C, cprint
from .ui import ok

def main() -> None:
    try:
        BASE_DIR.mkdir(parents=True, exist_ok=True)
        EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass

    import argparse
    parser = build_parser()
    args, _ = parser.parse_known_args()

    if getattr(args, 'self_test', False):
        sys.exit(run_self_test())

    if args.version:
        print(f"OSniffer v{VERSION} — {CODENAME}")
        print(f"Developer : {DEVELOPER}")
        print(f"Website   : {WEBSITE}")
        sys.exit(0)

    if args.help:
        banner()
        show_help()
        sys.exit(0)

    # Check if any action flag was given
    has_action = any([
        args.interface, args.dns_only, args.http_only, args.tls_only,
        args.arp_only, args.icmp_only, args.bpf, args.host, args.net,
        args.port, args.duration, args.count,
    ])

    if not has_action:
        banner()
        try:
            main_menu()
        except EOFError:
            cprint(f"\n\n  [✔] Goodbye — {WEBSITE}  🦉\n", C.GREEN)
            sys.exit(0)
        return

    # CLI mode
    banner()
    require_root("packet capture")

    cfg = SniffConfig()
    cfg.interface        = args.interface
    cfg.dns_only         = args.dns_only
    cfg.http_only        = args.http_only
    cfg.tls_only         = args.tls_only
    cfg.arp_only         = getattr(args, "arp_only", False)
    cfg.icmp_only        = getattr(args, "icmp_only", False)
    cfg.bpf              = args.bpf
    cfg.host             = args.host
    cfg.net              = args.net
    cfg.port             = args.port
    cfg.duration         = args.duration
    cfg.count            = args.count
    cfg.mask_output      = args.mask_output
    cfg.lab_mode         = args.lab_mode
    cfg.quiet            = args.quiet
    cfg.verbose          = args.verbose
    cfg.encrypt          = args.encrypt
    cfg.encrypt_password = args.encrypt_password
    cfg.json_path        = args.json
    cfg.csv_path         = args.csv
    cfg.web              = args.web
    cfg.daemon           = args.daemon
    cfg.pid_file         = args.pid_file
    cfg.show_top         = args.show_top
    cfg.scan_window      = args.scan_window
    cfg.scan_threshold   = args.scan_threshold
    cfg.save_to_db       = not args.no_db

    if cfg.daemon:
        daemonize(cfg.pid_file or None)

    app = OSniffer(cfg)
    app.run()

    if args.html:
        with suppress(Exception):
            app.export_html(args.html)
            ok(f"HTML report: {args.html}")
