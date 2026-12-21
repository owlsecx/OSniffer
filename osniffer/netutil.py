from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import List

from .colours import C, cprint
from .ui import err

def require_root(action: str = "packet capture") -> None:
    if os.name != "nt":
        try:
            if os.geteuid() != 0:
                err(f"Root is required for {action}.")
                cprint(f"  [»] Re-run with: sudo osniffer", C.YELLOW)
                sys.exit(1)
        except AttributeError:
            pass

def interface_exists(iface: str) -> bool:
    return os.path.exists(f"/sys/class/net/{iface}")

def list_interfaces() -> List[dict]:
    ifaces = []
    base = Path("/sys/class/net")
    if not base.exists():
        return ifaces
    for name in sorted(base.iterdir()):
        info: dict = {"name": name.name, "ip": "", "mac": "", "state": ""}
        # IP
        try:
            r = subprocess.run(
                ["ip", "-4", "addr", "show", name.name],
                capture_output=True, text=True, timeout=2
            )
            m = re.search(r"inet (\S+)", r.stdout)
            if m:
                info["ip"] = m.group(1)
            ms = re.search(r"state (\S+)", r.stdout)
            if ms:
                info["state"] = ms.group(1)
        except Exception:
            pass
        # MAC
        mac_file = name / "address"
        if mac_file.exists():
            info["mac"] = mac_file.read_text().strip()
        ifaces.append(info)
    return ifaces

def get_interface_stats(iface: str) -> dict:
    stats = {}
    base = Path(f"/sys/class/net/{iface}/statistics")
    if not base.exists():
        return stats
    for f in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets",
              "rx_dropped", "tx_dropped", "rx_errors", "tx_errors"):
        p = base / f
        if p.exists():
            try:
                stats[f] = int(p.read_text().strip())
            except Exception:
                stats[f] = 0
    return stats

# ─── BPF / FILTER ────────────────────────────────────────────────────────────
def sanitize_bpf(bpf: str) -> str:
    if not bpf:
        return ""
    if len(bpf) > 512:
        raise ValueError("BPF too long (max 512 chars).")
    if any(x in bpf for x in [";", "`", "$", "\n", "\r", "\\"]):
        raise ValueError("BPF contains illegal characters.")
    if not re.fullmatch(r"[A-Za-z0-9\s\(\)\.\:\/\-\_\=\<\>\!\&\|\+\*\?\"\'\,]+", bpf):
        raise ValueError("BPF contains unsupported characters.")
    return bpf.strip()

def build_bpf_filter(cfg) -> str:
    parts = []
    if getattr(cfg, "http_only", False):    parts.append("tcp port 80")
    if getattr(cfg, "dns_only",  False):    parts.append("udp port 53")
    if getattr(cfg, "tls_only",  False):    parts.append("(tcp port 443 or tcp port 8443)")
    if getattr(cfg, "arp_only",  False):    parts.append("arp")
    if getattr(cfg, "icmp_only", False):    parts.append("icmp")
    if getattr(cfg, "port", None):
        ports = []
        for x in cfg.port:
            if not str(x).isdigit():
                raise ValueError("Port must be numeric.")
            px = int(x)
            if not (1 <= px <= 65535):
                raise ValueError(f"Port out of range: {px}")
            ports.append(px)
        parts.append("(" + " or ".join(f"port {p}" for p in ports) + ")")
    if getattr(cfg, "host", None):
        h = cfg.host
        if len(h) > 253 or not re.fullmatch(r"[A-Za-z0-9\.\-\:]+", h):
            raise ValueError("Invalid host format.")
        parts.append(f"host {h}")
    if getattr(cfg, "net", None):
        try:
            ipaddress.ip_network(cfg.net, strict=False)
        except ValueError:
            raise ValueError(f"Invalid network: {cfg.net}")
        parts.append(f"net {cfg.net}")
    if getattr(cfg, "bpf", None):
        parts.append(f"({sanitize_bpf(cfg.bpf)})")
    return " and ".join(parts) if parts else "ip or arp"
