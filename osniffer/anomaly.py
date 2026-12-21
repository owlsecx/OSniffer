from __future__ import annotations

import threading
from collections import Counter, defaultdict, deque
from typing import Optional

from .config import SniffConfig

class AnomalyDetector:
    """
    Heuristic threat detection:
    - Port scan (many ports from one source in time window)
    - ARP flood / spoofing hints
    - ICMP flood
    - DNS amplification hints (large DNS responses)
    - Rapid new session opens (SYN flood hint)
    """

    def __init__(self, cfg: SniffConfig):
        self.cfg = cfg
        self._lock = threading.Lock()
        # Port scan tracking
        self._scan_buf: deque = deque()
        self._scan_ports: defaultdict = defaultdict(set)
        # ARP tracking
        self._arp_buf: deque = deque()
        self._arp_counts: Counter = Counter()
        # ICMP tracking
        self._icmp_buf: deque = deque()
        self._icmp_counts: Counter = Counter()
        # SYN tracking
        self._syn_buf: deque = deque()
        self._syn_counts: Counter = Counter()

    def check_port_scan(self, ts: float, src: str, dport: int) -> Optional[dict]:
        with self._lock:
            win = self.cfg.scan_window
            self._scan_buf.append((ts, src, dport))
            self._scan_ports[src].add(dport)
            # Expire old entries
            while self._scan_buf and (ts - self._scan_buf[0][0]) > win:
                self._scan_buf.popleft()
            ports = self._scan_ports.get(src, set())
            if len(ports) >= self.cfg.scan_threshold:
                self._scan_ports[src] = set()  # reset
                return {
                    "kind": "port_scan_hint",
                    "src": src,
                    "detail": f"{len(ports)} unique ports in {win}s",
                    "severity": "HIGH",
                }
        return None

    def check_arp_flood(self, ts: float, src: str) -> Optional[dict]:
        if not self.cfg.alert_on_arp:
            return None
        with self._lock:
            win = self.cfg.arp_flood_window
            self._arp_buf.append((ts, src))
            self._arp_counts[src] += 1
            while self._arp_buf and (ts - self._arp_buf[0][0]) > win:
                old_ts, old_src = self._arp_buf.popleft()
                self._arp_counts[old_src] = max(0, self._arp_counts[old_src] - 1)
            cnt = self._arp_counts[src]
            if cnt >= self.cfg.arp_flood_threshold:
                self._arp_counts[src] = 0
                return {
                    "kind": "arp_flood_hint",
                    "src": src,
                    "detail": f"{cnt} ARP packets in {win}s (possible ARP spoof/flood)",
                    "severity": "HIGH",
                }
        return None

    def check_icmp_flood(self, ts: float, src: str) -> Optional[dict]:
        if not self.cfg.alert_on_flood:
            return None
        with self._lock:
            self._icmp_buf.append((ts, src))
            self._icmp_counts[src] += 1
            while self._icmp_buf and (ts - self._icmp_buf[0][0]) > 5:
                old_ts, old_src = self._icmp_buf.popleft()
                self._icmp_counts[old_src] = max(0, self._icmp_counts[old_src] - 1)
            cnt = self._icmp_counts[src]
            if cnt >= self.cfg.icmp_flood_threshold:
                self._icmp_counts[src] = 0
                return {
                    "kind": "icmp_flood_hint",
                    "src": src,
                    "detail": f"{cnt} ICMP packets in 5s — possible flood/ping sweep",
                    "severity": "MED",
                }
        return None

# ─── SESSION TRACKER ──────────────────────────────────────────────────────────
