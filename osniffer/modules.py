from __future__ import annotations

import csv
import json
import time
from collections import Counter, deque
from contextlib import suppress
from datetime import datetime

from .banner import banner
from .colours import C, color, cprint, hline, proto_color
from .config import SniffConfig, _CFG
from .constants import DB_FILE, EXPORT_DIR
from .crypto import ensure_dir
from .db import SnifferDB
from .deps import HAVE_SCAPY
from .netutil import get_interface_stats, list_interfaces, require_root
from .prompts import _pick_interface, _prompt, _prompt_bool, _prompt_int
from .sniffer import OSniffer
from .timeutil import now_iso
from .ui import clear_screen, err, nfo, ok, print_header, row, section, warn

def module_start_monitor() -> None:
    clear_screen(); banner()
    print_header("Start Network Monitor")
    print()
    warn("Authorized and defensive use only.")
    print()

    if not HAVE_SCAPY:
        err("scapy is not installed.")
        nfo("Install: pip install scapy"); return

    require_root("packet capture")

    cfg = SniffConfig()

    # Interface
    cfg.interface = _pick_interface()
    if not cfg.interface:
        err("No interface selected."); return

    # Protocol filters
    section("Capture Filter  (leave blank for all)")
    cfg.dns_only  = _prompt_bool("DNS only?")
    cfg.http_only = _prompt_bool("HTTP only?")   if not cfg.dns_only  else False
    cfg.tls_only  = _prompt_bool("TLS only?")    if not cfg.http_only else False
    cfg.arp_only  = _prompt_bool("ARP only?")    if not cfg.tls_only  else False
    cfg.icmp_only = _prompt_bool("ICMP only?")   if not cfg.arp_only  else False

    # Options
    section("Options")
    cfg.mask_output = _prompt_bool("Mask output (IPs/domains)?")
    cfg.lab_mode    = _prompt_bool("Lab mode (strip URL paths)?")
    cfg.quiet       = _prompt_bool("Quiet mode (no per-packet output)?")
    cfg.verbose     = _prompt_bool("Verbose mode?") if not cfg.quiet else False
    cfg.show_top    = _prompt_int("Show top N in summary", 10)
    cfg.duration    = _prompt_int("Stop after N seconds (0=never)", 0)
    cfg.count       = _prompt_int("Stop after N packets (0=never)", 0)
    cfg.save_to_db  = _prompt_bool("Save events to SQLite DB?", True)

    # Threat detection
    section("Threat Detection")
    cfg.scan_window      = _prompt_int("Port scan window (seconds)", 10)
    cfg.scan_threshold   = _prompt_int("Port scan threshold (unique ports)", 40)
    cfg.arp_flood_threshold = _prompt_int("ARP flood threshold", 30)

    # Export
    section("Export  (leave blank to skip)")
    cfg.json_path = _prompt("JSON export path")
    cfg.csv_path  = _prompt("CSV export path")
    export_html   = _prompt("HTML report path")
    cfg.export_interval = _prompt_int("Periodic export interval seconds (0=off)", 0)

    # Web dashboard
    cfg.web = _prompt("Web dashboard HOST:PORT (e.g. 127.0.0.1:8080)")

    # Encryption
    if cfg.json_path or cfg.csv_path:
        cfg.encrypt = _prompt_bool("Encrypt exports?")
        if cfg.encrypt:
            cfg.encrypt_password = _prompt("Encryption password")

    print()
    app = OSniffer(cfg)
    app.run()

    if export_html:
        with suppress(Exception):
            app.export_html(export_html)
            ok(f"HTML report saved: {export_html}")

def module_list_interfaces() -> None:
    clear_screen(); banner()
    print_header("Network Interfaces")
    print()
    ifaces = list_interfaces()
    if not ifaces:
        nfo("No interfaces found."); return

    cprint(f"  {'#':<5}{'Name':<18}{'IP':<22}{'MAC':<20}{'State'}", C.DIM)
    hline("─", C.DIM)
    for i, iface in enumerate(ifaces, 1):
        state_clr = C.GREEN if iface.get("state","").upper() == "UP" else C.DIM
        print(
            f"  {color(str(i), C.CYAN):<9}"
            f"{color(iface['name'][:16], C.WHITE):<18}"
            f"{color(iface.get('ip','')[:20], C.GREEN if iface.get('ip') else C.DIM):<22}"
            f"{color(iface.get('mac','')[:18], C.DIM):<20}"
            f"{color(iface.get('state',''), state_clr)}"
        )
        # Interface stats
        stats = get_interface_stats(iface["name"])
        if stats:
            rx = stats.get("rx_bytes", 0)
            tx = stats.get("tx_bytes", 0)
            def fmt_bytes(b: int) -> str:
                if b >= 1024**3: return f"{b/1024**3:.1f}GB"
                if b >= 1024**2: return f"{b/1024**2:.1f}MB"
                if b >= 1024:    return f"{b/1024:.1f}KB"
                return f"{b}B"
            print(
                f"  {'':<9}"
                f"{color('RX:', C.DIM)}{color(fmt_bytes(rx), C.CYAN):<16}"
                f"{color('TX:', C.DIM)}{color(fmt_bytes(tx), C.CYAN):<16}"
                f"{color('err:', C.DIM)}{color(str(stats.get('rx_errors',0)), C.DIM)}"
            )
    print()

def module_settings() -> None:
    clear_screen(); banner()
    print_header("Settings")
    print()

    cfg = _CFG
    section("Current Settings")
    row("Interface",         cfg.interface or "—")
    row("Mask output",       cfg.mask_output)
    row("Lab mode",          cfg.lab_mode)
    row("Verbose",           cfg.verbose)
    row("Show top N",        cfg.show_top)
    row("Scan window",       f"{cfg.scan_window}s")
    row("Scan threshold",    cfg.scan_threshold)
    row("ARP flood thr.",    cfg.arp_flood_threshold)
    row("ICMP flood thr.",   cfg.icmp_flood_threshold)
    row("Max sessions",      cfg.max_sessions)
    row("Batch size",        cfg.batch_size)
    row("Queue size",        cfg.queue_size)
    row("Export interval",   f"{cfg.export_interval}s" if cfg.export_interval else "off")
    row("JSON export",       cfg.json_path or "—")
    row("CSV export",        cfg.csv_path  or "—")
    row("Encrypt",           cfg.encrypt)
    row("Save to DB",        cfg.save_to_db)

    print()
    if not _prompt_bool("Edit settings?"):
        return

    cfg.mask_output         = _prompt_bool("Mask output?",              cfg.mask_output)
    cfg.mask_salt           = _prompt("Mask salt",                      cfg.mask_salt)
    cfg.lab_mode            = _prompt_bool("Lab mode?",                 cfg.lab_mode)
    cfg.verbose             = _prompt_bool("Verbose?",                  cfg.verbose)
    cfg.show_top            = _prompt_int("Show top N",                 cfg.show_top)
    cfg.scan_window         = _prompt_int("Scan window (s)",            cfg.scan_window)
    cfg.scan_threshold      = _prompt_int("Scan threshold",             cfg.scan_threshold)
    cfg.arp_flood_threshold = _prompt_int("ARP flood threshold",        cfg.arp_flood_threshold)
    cfg.icmp_flood_threshold= _prompt_int("ICMP flood threshold",       cfg.icmp_flood_threshold)
    cfg.max_sessions        = _prompt_int("Max sessions",               cfg.max_sessions)
    cfg.batch_size          = _prompt_int("Batch size",                 cfg.batch_size)
    cfg.queue_size          = _prompt_int("Queue size",                 cfg.queue_size)
    cfg.export_interval     = _prompt_int("Export interval (s)",        cfg.export_interval)
    cfg.json_path           = _prompt("JSON export path",               cfg.json_path)
    cfg.csv_path            = _prompt("CSV export path",                cfg.csv_path)
    cfg.encrypt             = _prompt_bool("Encrypt exports?",          cfg.encrypt)
    if cfg.encrypt:
        cfg.encrypt_password = _prompt("Encrypt password",             cfg.encrypt_password)
    cfg.save_to_db          = _prompt_bool("Save to SQLite DB?",        cfg.save_to_db)
    cfg.log_path            = _prompt("Normal log file",                cfg.log_path)
    cfg.sensitive_log       = _prompt("Sensitive log file",             cfg.sensitive_log)
    print()
    ok("Settings updated.")

def module_view_history() -> None:
    clear_screen(); banner()
    print_header("Capture History (SQLite)")
    print()
    try:
        db = SnifferDB(DB_FILE)
    except Exception as e:
        err(f"DB error: {e}"); return

    # Event counts by type
    rows = db.fetchall(
        "SELECT type, COUNT(*) as cnt FROM events GROUP BY type ORDER BY cnt DESC LIMIT 20"
    )
    if rows:
        section("Event Counts by Protocol")
        cprint(f"  {'Protocol':<16}{'Count'}", C.DIM)
        hline("─", C.DIM)
        for r in rows:
            print(
                f"  {color(str(r['type']).upper()[:14], proto_color(r['type'])):<22}"
                f"{color(str(r['cnt']), C.WHITE)}"
            )

    # Recent anomalies
    anomalies = db.fetchall(
        "SELECT ts, kind, src, detail, severity FROM anomalies ORDER BY ts DESC LIMIT 15"
    )
    if anomalies:
        section("Recent Anomalies")
        cprint(f"  {'Time':<22}{'Kind':<22}{'Src':<20}{'Detail'}", C.DIM)
        hline("─", C.DIM)
        for a in anomalies:
            sev_clr = C.RED if a["severity"] == "HIGH" else C.ORANGE
            print(
                f"  {color(str(a['ts'])[:19], C.DIM):<22}"
                f"{color(str(a['kind']), sev_clr):<22}"
                f"{color(str(a['src'] or ''), C.WHITE):<20}"
                f"{color(str(a['detail'] or ''), C.DIM)}"
            )

    # TLS SNI top 10
    sni_rows = db.fetchall(
        "SELECT sni, COUNT(*) as cnt FROM tls_sessions WHERE sni IS NOT NULL "
        "GROUP BY sni ORDER BY cnt DESC LIMIT 10"
    )
    if sni_rows:
        section("Top TLS SNI (all time)")
        for r in sni_rows:
            row(str(r["sni"])[:35], r["cnt"], width=37, val_color=C.MAGENTA)

    # Total events
    total = db.fetchone("SELECT COUNT(*) AS n FROM events")
    print()
    nfo(f"Total events in DB: {total['n'] if total else 0}")
    nfo(f"DB path: {DB_FILE}")
    print()
    db.close()

def module_export_report() -> None:
    clear_screen(); banner()
    print_header("Export Report from DB")
    print()
    try:
        db = SnifferDB(DB_FILE)
    except Exception as e:
        err(f"DB error: {e}"); return

    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)

    fmt  = _prompt("Format [json/csv/html]", "json").strip().lower()
    path = _prompt("Output path", str(EXPORT_DIR / f"osniffer_report_{ts}.{fmt}"))

    events = db.fetchall("SELECT raw_json FROM events ORDER BY ts DESC LIMIT 5000")
    db.close()

    event_list = []
    for r in events:
        with suppress(Exception):
            event_list.append(json.loads(r["raw_json"]))

    ensure_dir(path)
    if fmt == "json":
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"events": event_list, "exported_at": now_iso()}, f, indent=2, default=str)
    elif fmt == "csv":
        if event_list:
            keys = sorted({k for ev in event_list for k in ev.keys()})
            with open(path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
                writer.writeheader()
                writer.writerows(event_list)
    elif fmt == "html":
        tmp_cfg = SniffConfig()
        tmp_app = OSniffer.__new__(OSniffer)
        tmp_app.cfg    = tmp_cfg
        tmp_app.events = deque(event_list)
        tmp_app.stats  = Counter()
        tmp_app.started = time.time()
        html_bytes = tmp_app._export_html_report()
        with open(path, "wb") as f:
            f.write(html_bytes)
    else:
        err(f"Unknown format: {fmt}"); return

    ok(f"Exported to: {path}")
    print()

# ─── HELP ─────────────────────────────────────────────────────────────────────
