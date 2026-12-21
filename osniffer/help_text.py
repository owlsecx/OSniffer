from __future__ import annotations

import re

from .colours import C, color
from .constants import DB_FILE, EXPORT_DIR, LOG_FILE

def show_help() -> None:
    sections = [
        ("DESCRIPTION", [
            "OSniffer is a defensive-only network traffic monitor for Debian Linux.",
            "Captures metadata from DNS, HTTP, TLS/SNI, SSH, FTP, SMTP, DHCP,",
            "ARP, ICMP, mDNS, NBNS, SSDP. Detects port scans, ARP floods, ICMP floods.",
            "Never extracts credentials, passwords, or payload data.",
        ]),
        ("MODES", [
            "[1] Start Monitor   — live capture with all detectors active",
            "[2] Interface List  — show interfaces with IP, MAC, RX/TX stats",
            "[3] Settings        — configure filters, export, thresholds",
            "[4] View History    — browse SQLite DB: events, anomalies, SNI",
            "[5] Export Report   — export JSON/CSV/HTML from stored DB data",
        ]),
        ("PROTOCOL DETECTION", [
            "DNS/mDNS  UDP 53 / 224.0.0.251 — query name + type",
            "HTTP      TCP 80  — method + host + path (lab-mode strips path)",
            "TLS/SNI   TCP 443/8443 — session + SNI extraction (manual parse fallback)",
            "SSH       TCP 22  — session metadata",
            "FTP       TCP 21  — connection events",
            "SMTP      TCP 25/465/587 — connection events",
            "DHCP      BOOTP — message type (DISCOVER/OFFER/REQUEST/ACK)",
            "ARP       all ARP — request/reply + flood detection",
            "ICMP      all — type + flood detection",
            "NBNS      UDP 137 — NetBIOS name resolution",
            "SSDP      UDP 1900 — UPnP discovery",
            "RDP/VNC   TCP 3389/5900 — connection events",
            "SCAN      heuristic — N unique ports in T seconds from same source",
        ]),
        ("THREAT DETECTION", [
            "Port scan hint  — many unique dports from one src in scan_window",
            "ARP flood hint  — > arp_flood_threshold packets in arp_flood_window",
            "ICMP flood hint — > icmp_flood_threshold packets in 5 seconds",
        ]),
        ("OPTIONS", [
            "--interface/-i  Network interface to capture on",
            "--dns-only       Capture DNS only",
            "--http-only      Capture HTTP only",
            "--tls-only       Capture TLS only",
            "--arp-only       Capture ARP only",
            "--bpf 'filter'   Custom BPF filter expression",
            "--host IP        Filter by host",
            "--net CIDR       Filter by network",
            "--mask-output    HMAC-SHA256 mask IPs/domains",
            "--lab-mode       Strip URL paths",
            "--encrypt        Encrypt JSON/CSV exports",
            "--duration N     Stop after N seconds",
            "--count N        Stop after N packets",
            "--web HOST:PORT  Live JSON+HTML dashboard",
            "--daemon         Run as background daemon",
            "--quiet          Suppress per-packet output",
            "--verbose        Verbose debug output",
            "--json FILE      Export JSON",
            "--csv  FILE      Export CSV",
            "--html FILE      Export HTML report",
        ]),
        ("REQUIREMENTS", [
            "sudo/root        Required for raw packet capture",
            "pip install scapy",
            "pip install cryptography   (optional, for --encrypt)",
        ]),
        ("FILES", [
            f"Database : {DB_FILE}",
            f"Logs     : {LOG_FILE}",
            f"Exports  : {EXPORT_DIR}",
        ]),
    ]

    W = 76
    print(color("╔" + "═" * W + "╗", C.CYAN))
    title = "                 OSniffer — Help & Usage Guide"
    print(color("║", C.CYAN) + color(title + " " * (W - len(title)), C.BOLD + C.WHITE) + color("║", C.CYAN))
    print(color("╠" + "═" * W + "╣", C.CYAN))

    for title_s, lines in sections:
        header = f"  ┌─ {title_s}"
        print(color("║", C.CYAN) + color(header + " " * max(W - len(header), 0), C.YELLOW) + color("║", C.CYAN))
        for line in lines:
            raw   = re.sub(r"\033\[[0-9;]*m", "", line)
            padded = f"  │  {raw}"
            print(color("║", C.CYAN) + "  │  " + line + " " * max(W - len(padded), 0) + color("║", C.CYAN))
        print(color("║", C.CYAN) + " " * W + color("║", C.CYAN))

    print(color("╚" + "═" * W + "╝", C.CYAN))
    print()

# ─── MAIN MENU ────────────────────────────────────────────────────────────────
