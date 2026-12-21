from __future__ import annotations

import csv
import io
import json
import logging.handlers
import os
import queue
import signal
import struct
import sys
import threading
import time
from collections import Counter, deque
from contextlib import suppress
from datetime import datetime
from typing import List, Optional

from .anomaly import AnomalyDetector
from .colours import C, color, cprint, hline, proto_color, proto_tag
from .config import SniffConfig
from .constants import APP_NAME, DB_FILE, DEVELOPER, VERSION, WEBSITE
from .crypto import encrypt_bytes, ensure_dir, mask_value
from .dashboard import start_dashboard
from .db import SnifferDB
from .deps import HAS_HTTP, HAS_TLS, HAVE_SCAPY, TLSClientHello, scapy, scapy_http
from .netutil import build_bpf_filter, interface_exists, list_interfaces
from .sessions import SessionTracker
from .timeutil import elapsed_str, now_iso, now_str
from .ui import err, nfo, ok, print_header, row, section, warn

class OSniffer:

    def __init__(self, cfg: SniffConfig):
        self.cfg          = cfg
        self.stop         = False
        self.started      = time.time()
        self.t0           = time.monotonic()
        self.last_flush   = time.time()
        self.last_export  = time.time()

        self.events       = deque(maxlen=cfg.max_events)
        self.q            = queue.Queue(maxsize=cfg.queue_size)
        self.stats        = Counter()
        self.top_hosts    = Counter()
        self.top_dns      = Counter()
        self.tls_sni      = Counter()
        self.proto_hits   = Counter()
        self.alert_counts = Counter()

        self.session_tracker = SessionTracker(cfg.max_sessions)
        self.anomaly         = AnomalyDetector(cfg)
        self.db              = SnifferDB(DB_FILE) if cfg.save_to_db else None
        self.httpd           = None

        try:
            self.bpf_filter = build_bpf_filter(cfg)
        except ValueError as e:
            err(f"BPF filter error: {e}"); sys.exit(1)

        # Loggers
        self.logger = logging.getLogger("osniffer_core")
        self.logger.setLevel(logging.INFO)
        self.logger.handlers.clear()
        lh = (logging.FileHandler(cfg.log_path, encoding="utf-8")
              if cfg.log_path else logging.NullHandler())
        lh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        self.logger.addHandler(lh)

        self.sensitive_logger = None
        if cfg.sensitive_log:
            sl = logging.getLogger("osniffer_sensitive")
            sl.setLevel(logging.INFO)
            sl.handlers.clear()
            sh = logging.FileHandler(cfg.sensitive_log, encoding="utf-8")
            sh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            sl.addHandler(sh)
            self.sensitive_logger = sl

    def stop_request(self, *_) -> None:
        self.stop = True

    # ── Print ─────────────────────────────────────────────────────────────────
    def _print(self, msg: str) -> None:
        if not self.cfg.quiet:
            print(msg)

    def _log_sensitive(self, msg: str) -> None:
        if self.sensitive_logger:
            self.sensitive_logger.info(msg)

    # ── Event helpers ─────────────────────────────────────────────────────────
    def add_event(self, e: dict) -> None:
        if self.cfg.mask_output:
            salt = self.cfg.mask_salt or "owlos-default-salt"
            for k in ("src", "dst", "host", "query", "sni"):
                if k in e and e[k] is not None:
                    e[k] = mask_value(str(e[k]), salt)
        self.events.append(e)
        if self.db:
            with suppress(Exception):
                with self.db.tx() as conn:
                    conn.execute(
                        "INSERT INTO events(ts,type,src,dst,sport,dport,proto,detail,raw_json) "
                        "VALUES(?,?,?,?,?,?,?,?,?)",
                        (e.get("ts",""), e.get("type",""), e.get("src"), e.get("dst"),
                         e.get("sport"), e.get("dport"), e.get("proto"),
                         e.get("detail") or e.get("query") or e.get("sni",""),
                         json.dumps(e, default=str)),
                    )

    def _handle_anomaly(self, a: dict, src: str) -> None:
        self.stats["anomalies"] += 1
        self.alert_counts[a["kind"]] += 1
        event = {
            "ts": now_iso(), "type": "anomaly",
            "kind": a["kind"], "src": src,
            "detail": a["detail"], "severity": a.get("severity","HIGH"),
        }
        self.add_event(event)
        a_kind   = a["kind"].upper()
        a_detail = a["detail"]
        self._print(
            f"\n  {color('[!!!]', C.RED + C.BOLD)}  "
            f"{color(f'ANOMALY [{a_kind}]', C.RED + C.BOLD)}  "
            f"{color(src, C.WHITE)}  —  {color(a_detail, C.ORANGE)}\n"
        )
        if self.db:
            with suppress(Exception):
                with self.db.tx() as conn:
                    conn.execute(
                        "INSERT INTO anomalies(ts,kind,src,detail,severity) VALUES(?,?,?,?,?)",
                        (now_iso(), a["kind"], src, a["detail"], a.get("severity","HIGH")),
                    )

    # ── Startup display ───────────────────────────────────────────────────────
    def print_startup(self) -> None:
        print_header("Monitor Configuration")
        section("Interface & Filter")
        row("Interface",  self.cfg.interface or "auto", val_color=C.CYAN)
        row("BPF filter", self.bpf_filter,              val_color=C.WHITE)

        flags = []
        if self.cfg.lab_mode:     flags.append("lab-mode")
        if self.cfg.mask_output:  flags.append("mask-output")
        if self.cfg.encrypt:      flags.append("encrypt")
        if self.cfg.quiet:        flags.append("quiet")
        if self.cfg.verbose:      flags.append("verbose")
        if self.cfg.save_to_db:   flags.append("save-db")
        if flags:
            row("Flags", "  ".join(flags), val_color=C.YELLOW)

        if self.cfg.duration:
            row("Stop after", f"{self.cfg.duration}s")
        if self.cfg.count:
            row("Packet limit", self.cfg.count)
        if self.cfg.web:
            row("Dashboard", f"http://{self.cfg.web}/dashboard", val_color=C.CYAN)
        if self.cfg.json_path:
            row("JSON export", self.cfg.json_path)
        if self.cfg.csv_path:
            row("CSV export",  self.cfg.csv_path)
        if self.cfg.save_to_db:
            row("Database", str(DB_FILE), val_color=C.DIM)

        section("Active Detectors")
        detected_modules = []
        detected_modules += [color("DNS", C.CYAN), color("DHCP", C.WHITE)]
        if HAS_HTTP:     detected_modules.append(color("HTTP", C.GREEN))
        detected_modules += [
            color("TLS/SNI", C.MAGENTA),
            color("SSH", C.YELLOW),
            color("FTP", C.ORANGE),
            color("SMTP", C.BLUE),
            color("ARP", C.CYAN),
            color("ICMP", C.BLUE),
            color("mDNS", C.CYAN),
            color("NBNS", C.CYAN),
            color("SCAN", C.RED),
        ]
        print(f"  {color('│', C.YELLOW)}  " + "  ".join(detected_modules))

        print()
        warn("Authorized and defensive use only. Metadata only — no payload extraction.")
        print()
        hline()
        print()

    # ── Live stats ────────────────────────────────────────────────────────────
    def print_live_stats(self) -> None:
        up      = int(time.time() - self.started)
        pkts    = self.stats.get("packets", 0)
        drop    = self.stats.get("dropped_queue_full", 0)
        sess    = self.session_tracker.active_count()
        anomaly = self.stats.get("anomalies", 0)

        parts = [
            color(f"up={up}s", C.DIM),
            color(f"pkts={pkts}", C.WHITE),
            color(f"dns={self.stats.get('dns',0)}",   C.CYAN),
            color(f"http={self.stats.get('http',0)}", C.GREEN),
            color(f"tls={self.stats.get('tls',0)}",   C.MAGENTA),
            color(f"ssh={self.stats.get('ssh',0)}",   C.YELLOW),
            color(f"arp={self.stats.get('arp',0)}",   C.CYAN),
            color(f"scans={self.stats.get('scan_hints',0)}",
                  C.RED + C.BOLD if self.stats.get("scan_hints",0) else C.DIM),
            color(f"anomalies={anomaly}", C.RED + C.BOLD if anomaly else C.DIM),
            color(f"sessions={sess}", C.GREEN),
            color(f"dropped={drop}", C.ORANGE if drop else C.DIM),
        ]
        print(f"\r  {color('[*]', C.CYAN)}  " + "  ".join(parts) + "  ", end="")
        sys.stdout.flush()

    # ── Session display ───────────────────────────────────────────────────────
    def print_sessions(self, limit: int = 20) -> None:
        print_header("Active Sessions")
        sessions = sorted(
            self.session_tracker.get_all(),
            key=lambda s: s.get("last_seen", 0), reverse=True
        )[:limit]
        if not sessions:
            nfo("No active sessions."); return
        hdr = color(
            f"  {'Proto':<8}{'Src':<20}{'Sport':<8}{'Dst':<20}{'Dport':<8}"
            f"{'Pkts':<8}{'Bytes':<12}{'Flags'}", C.DIM
        )
        print(hdr)
        hline("─", C.DIM)
        for s in sessions:
            print(
                f"  {color(s.get('proto','?').upper()[:6], C.CYAN):<14}"
                f"{color(str(s.get('src','?'))[:18], C.WHITE):<20}"
                f"{color(str(s.get('sport','?')), C.DIM):<8}"
                f"{color(str(s.get('dst','?'))[:18], C.WHITE):<20}"
                f"{color(str(s.get('dport','?')), C.DIM):<8}"
                f"{color(str(s.get('packets',0)), C.GREEN):<8}"
                f"{color(str(s.get('bytes',0)), C.DIM):<12}"
                f"{color(str(s.get('flags',set())), C.DIM)}"
            )
        print()

    # ── Early filter ──────────────────────────────────────────────────────────
    def early_filter(self, pkt) -> bool:
        if self.cfg.early_drop_non_tcp_udp:
            if not (pkt.haslayer(scapy.TCP) or
                    pkt.haslayer(scapy.UDP) or
                    pkt.haslayer(scapy.DNS) or
                    pkt.haslayer(scapy.ARP)):
                return False
        return True

    # ── Packet ingestion ──────────────────────────────────────────────────────
    def ingest_packet(self, pkt) -> None:
        if self.stop:
            return
        try:
            self.q.put_nowait(pkt)
        except queue.Full:
            self.stats["dropped_queue_full"] += 1

    # ── Batch worker ──────────────────────────────────────────────────────────
    def worker_loop(self) -> None:
        batch:    List    = []
        last_flush: float = time.time()

        while not self.stop:
            try:
                pkt = self.q.get(timeout=0.25)
                batch.append(pkt)
                if len(batch) >= self.cfg.batch_size:
                    self.process_batch(batch)
                    batch.clear()
            except queue.Empty:
                pass

            now = time.time()
            if batch and (now - last_flush) >= self.cfg.batch_interval:
                self.process_batch(batch)
                batch.clear()
                last_flush = now

            if (now - self.last_flush) >= self.cfg.flush_interval:
                self.last_flush = now
                if not self.cfg.quiet:
                    self.print_live_stats()

            if (self.cfg.export_interval and
                    (now - self.last_export) >= self.cfg.export_interval):
                self.last_export = now
                self.export_snapshot()

        if batch:
            self.process_batch(batch)

    # ── Batch + packet processing ─────────────────────────────────────────────
    def process_batch(self, pkts: list) -> None:
        self.stats["batches"] += 1
        self.stats["packets"] += len(pkts)
        for pkt in pkts:
            with suppress(Exception):
                self.process_packet(pkt)

    def process_packet(self, pkt) -> None:
        now_ts = now_iso()

        ip  = pkt.getlayer(scapy.IP) if HAVE_SCAPY else None
        src = getattr(ip, "src", None)
        dst = getattr(ip, "dst", None)

        # ── ARP ───────────────────────────────────────────────────────────────
        if HAVE_SCAPY and pkt.haslayer(scapy.ARP):
            arp = pkt[scapy.ARP]
            op  = "request" if arp.op == 1 else "reply"
            self.stats["arp"]      += 1
            self.proto_hits["arp"] += 1
            event = {
                "ts": now_ts, "type": "arp", "op": op,
                "src": arp.psrc, "dst": arp.pdst,
                "hwsrc": arp.hwsrc, "hwdst": arp.hwdst,
            }
            self.add_event(event)
            self._print(
                proto_tag("arp") +
                f"  {color(op.upper(), C.CYAN + C.BOLD)}"
                f"  {color(arp.psrc, C.WHITE)} ({color(arp.hwsrc, C.DIM)})"
                f" → {color(arp.pdst, C.WHITE)}"
            )
            # ARP flood check
            anomaly = self.anomaly.check_arp_flood(time.time(), arp.psrc or "?")
            if anomaly:
                self._handle_anomaly(anomaly, arp.psrc or "?")

        if ip is None:
            return

        # ── ICMP ──────────────────────────────────────────────────────────────
        if HAVE_SCAPY and pkt.haslayer(scapy.ICMP):
            icmp = pkt[scapy.ICMP]
            self.stats["icmp"]      += 1
            self.proto_hits["icmp"] += 1
            icmp_types = {0: "echo-reply", 8: "echo-request", 3: "dest-unreachable",
                          11: "time-exceeded", 5: "redirect"}
            kind = icmp_types.get(int(getattr(icmp, "type", 8)), f"type-{icmp.type}")
            event = {"ts": now_ts, "type": "icmp", "src": src, "dst": dst, "kind": kind}
            self.add_event(event)
            self._print(
                proto_tag("icmp") +
                f"  {color(kind, C.BLUE)}"
                f"  {color(src, C.WHITE)} → {color(dst, C.WHITE)}"
            )
            anomaly = self.anomaly.check_icmp_flood(time.time(), src or "?")
            if anomaly:
                self._handle_anomaly(anomaly, src or "?")

        # ── DNS ───────────────────────────────────────────────────────────────
        if HAVE_SCAPY and pkt.haslayer(scapy.DNS):
            if pkt.haslayer(scapy.DNSQR):
                q = pkt[scapy.DNSQR].qname
                q = q.decode(errors="ignore") if isinstance(q, (bytes, bytearray)) else str(q)
                q = q.rstrip(".")
                qtype_num = getattr(pkt[scapy.DNSQR], "qtype", 1)
                qtype_map = {1:"A", 28:"AAAA", 5:"CNAME", 15:"MX", 2:"NS",
                             6:"SOA", 16:"TXT", 33:"SRV", 12:"PTR", 255:"ANY"}
                qtype = qtype_map.get(qtype_num, str(qtype_num))
                self.stats["dns"]  += 1
                self.proto_hits["dns"] += 1
                self.top_dns[q]    += 1

                # mDNS check
                is_mdns = dst in ("224.0.0.251", "ff02::fb")
                proto_t = "mdns" if is_mdns else "dns"
                if is_mdns:
                    self.stats["mdns"] += 1
                    self.proto_hits["mdns"] += 1

                event = {"ts": now_ts, "type": proto_t,
                         "src": src, "dst": dst, "query": q, "qtype": qtype}
                self.add_event(event)
                if self.db:
                    with suppress(Exception):
                        with self.db.tx() as conn:
                            conn.execute(
                                "INSERT INTO dns_queries(ts,src,query,qtype) VALUES(?,?,?,?)",
                                (now_ts, src, q, qtype),
                            )
                disp = q if not self.cfg.mask_output else "(masked)"
                self._print(
                    proto_tag(proto_t) +
                    f"  {color(disp, C.CYAN)}"
                    f"  {color(qtype, C.DIM)}"
                    + (f"  {color(src, C.DIM)}" if self.cfg.verbose else "")
                )

        # ── DHCP ──────────────────────────────────────────────────────────────
        if HAVE_SCAPY and pkt.haslayer(scapy.DHCP) and pkt.haslayer(scapy.BOOTP):
            self.stats["dhcp"]      += 1
            self.proto_hits["dhcp"] += 1
            dhcp_msg_map = {1:"DISCOVER", 2:"OFFER", 3:"REQUEST", 5:"ACK",
                            4:"DECLINE", 6:"NAK", 7:"RELEASE", 8:"INFORM"}
            msg_type = ""
            with suppress(Exception):
                for opt in pkt[scapy.DHCP].options:
                    if isinstance(opt, tuple) and opt[0] == "message-type":
                        msg_type = dhcp_msg_map.get(opt[1], str(opt[1]))
                        break
            event = {"ts": now_ts, "type": "dhcp", "src": src, "dst": dst,
                     "detail": msg_type}
            self.add_event(event)
            self._print(
                proto_tag("dhcp") +
                f"  {color(msg_type or 'Activity', C.WHITE)}"
                f"  {color(src, C.DIM)} → {color(dst, C.DIM)}"
            )

        # ── HTTP ──────────────────────────────────────────────────────────────
        if HAVE_SCAPY and HAS_HTTP and pkt.haslayer(scapy_http.HTTPRequest):
            req    = pkt[scapy_http.HTTPRequest]
            host   = (req.Host.decode(errors="ignore")   if req.Host   else "?").strip()
            method = (req.Method.decode(errors="ignore") if req.Method else "?").strip()
            path   = ("/" if self.cfg.lab_mode
                      else (req.Path.decode(errors="ignore") if req.Path else "/").strip())
            ua     = ""
            with suppress(Exception):
                ua = (req.User_Agent.decode(errors="ignore") if req.User_Agent else "").strip()

            self.stats["http"]      += 1
            self.proto_hits["http"] += 1
            self.top_hosts[host]    += 1

            event = {"ts": now_ts, "type": "http", "src": src, "dst": dst,
                     "host": host, "method": method, "path": path}
            if ua and not self.cfg.lab_mode:
                event["ua"] = ua[:120]
            self.add_event(event)

            disp_h = host if not self.cfg.mask_output else "(masked)"
            disp_p = path if not self.cfg.mask_output else "/"
            self._print(
                proto_tag("http") +
                f"  {color(method, C.GREEN + C.BOLD)}"
                f"  {color(f'http://{disp_h}{disp_p}', C.WHITE)}"
            )
            self._log_sensitive(f"HTTP {method} http://{host}{path} src={src}")

        # ── HTTP Response ─────────────────────────────────────────────────────
        if HAVE_SCAPY and HAS_HTTP and pkt.haslayer(scapy_http.HTTPResponse):
            resp = pkt[scapy_http.HTTPResponse]
            code = getattr(resp, "Status_Code", b"?")
            if isinstance(code, (bytes, bytearray)):
                code = code.decode(errors="ignore")
            self.stats["http_resp"] = self.stats.get("http_resp", 0) + 1

        # ── TCP sessions + SSH/FTP/SMTP/NBNS/SSDP ────────────────────────────
        if HAVE_SCAPY and pkt.haslayer(scapy.TCP):
            tcp = pkt[scapy.TCP]
            payload_len = 0
            if pkt.haslayer(scapy.Raw):
                with suppress(Exception):
                    payload_len = len(pkt[scapy.Raw].load or b"")

            self.session_tracker.update(
                src or "?", int(tcp.sport), dst or "?", int(tcp.dport),
                payload_len, "tcp", tcp.flags
            )

            # Port scan heuristic
            a = self.anomaly.check_port_scan(time.time(), src or "?", int(tcp.dport))
            if a:
                self.stats["scan_hints"] += 1
                self._handle_anomaly(a, src or "?")

            dport = int(tcp.dport)
            sport = int(tcp.sport)

            if dport == 22 or sport == 22:
                self.stats["ssh"]      += 1
                self.proto_hits["ssh"] += 1
                event = {"ts": now_ts, "type": "ssh", "src": src, "dst": dst,
                         "sport": sport, "dport": dport}
                self.add_event(event)
                self._print(
                    proto_tag("ssh") +
                    f"  {color(src, C.YELLOW)}:{color(str(sport), C.DIM)}"
                    f" → {color(dst, C.YELLOW)}:{color(str(dport), C.DIM)}"
                )
            elif dport == 21 or sport == 21:
                self.stats["ftp"]      += 1
                self.proto_hits["ftp"] += 1
                event = {"ts": now_ts, "type": "ftp", "src": src, "dst": dst,
                         "sport": sport, "dport": dport}
                self.add_event(event)
                self._print(
                    proto_tag("ftp") +
                    f"  {color(src, C.ORANGE)} → {color(dst, C.ORANGE)}"
                )
            elif dport in (25, 587, 465) or sport in (25, 587, 465):
                self.stats["smtp"]      += 1
                self.proto_hits["smtp"] += 1
                event = {"ts": now_ts, "type": "smtp", "src": src, "dst": dst,
                         "sport": sport, "dport": dport}
                self.add_event(event)
                self._print(
                    proto_tag("smtp") +
                    f"  {color(src, C.BLUE)} → {color(dst, C.BLUE)}"
                )
            elif dport in (3389, 5900, 5901):
                # RDP/VNC
                proto_name = "rdp" if dport == 3389 else "vnc"
                self.stats[proto_name]      += 1
                self.proto_hits[proto_name] += 1
                event = {"ts": now_ts, "type": proto_name, "src": src, "dst": dst,
                         "sport": sport, "dport": dport}
                self.add_event(event)
                self._print(
                    proto_tag(proto_name) +
                    f"  {color(src, C.YELLOW)} → {color(dst, C.YELLOW)}"
                )

        # ── UDP sessions ──────────────────────────────────────────────────────
        if HAVE_SCAPY and pkt.haslayer(scapy.UDP):
            udp = pkt[scapy.UDP]
            payload_len = 0
            if pkt.haslayer(scapy.Raw):
                with suppress(Exception):
                    payload_len = len(pkt[scapy.Raw].load or b"")
            self.session_tracker.update(
                src or "?", int(udp.sport), dst or "?", int(udp.dport),
                payload_len, "udp"
            )
            dport = int(udp.dport)
            sport = int(udp.sport)
            # NBNS (NetBIOS Name Service)
            if dport == 137 or sport == 137:
                self.stats["nbns"]      += 1
                self.proto_hits["nbns"] += 1
                event = {"ts": now_ts, "type": "nbns", "src": src, "dst": dst}
                self.add_event(event)
                self._print(proto_tag("nbns") + f"  {color(src, C.CYAN)} → {color(dst, C.CYAN)}")
            # SSDP
            elif dport == 1900 or sport == 1900:
                self.stats["ssdp"]      += 1
                self.proto_hits["ssdp"] += 1
                event = {"ts": now_ts, "type": "ssdp", "src": src, "dst": dst}
                self.add_event(event)
                self._print(proto_tag("ssdp") + f"  {color(src, C.WHITE)} → {color(dst, C.WHITE)}")

        # ── TLS + SNI ─────────────────────────────────────────────────────────
        if HAVE_SCAPY and pkt.haslayer(scapy.TCP) and pkt.haslayer(scapy.Raw):
            tcp = pkt[scapy.TCP]
            raw = b""
            with suppress(Exception):
                raw = pkt[scapy.Raw].load or b""
            dport = int(tcp.dport)
            sport = int(tcp.sport)

            if dport in (443, 8443, 8080, 9443) or sport in (443, 8443, 8080, 9443):
                if raw[:2] == b"\x16\x03":
                    self.stats["tls"]      += 1
                    self.proto_hits["tls"] += 1
                    event = {"ts": now_ts, "type": "tls", "src": src, "dst": dst,
                             "sport": sport, "dport": dport}

                    # SNI extraction
                    sni_val = self._extract_sni(pkt, raw)
                    if sni_val:
                        event["sni"] = sni_val
                        self.tls_sni[sni_val] += 1

                    # Cipher count
                    cipher_count = self._extract_cipher_count(pkt)
                    if cipher_count:
                        event["ciphers_count"] = cipher_count

                    self.add_event(event)
                    if self.db:
                        with suppress(Exception):
                            with self.db.tx() as conn:
                                conn.execute(
                                    "INSERT INTO tls_sessions(ts,src,dst,sni,ciphers) VALUES(?,?,?,?,?)",
                                    (now_ts, src, dst, sni_val, cipher_count),
                                )
                    self._print(
                        proto_tag("tls") +
                        f"  {color('TLS', C.MAGENTA + C.BOLD)}"
                        f"  {color(src, C.DIM)} → {color(dst, C.MAGENTA)}"
                        + (f"  {color('SNI:', C.DIM)}{color(sni_val, C.WHITE)}" if sni_val else "")
                    )
                    self._log_sensitive(f"TLS src={src} dst={dst} sni={sni_val or '?'}")

        # ── General logging ───────────────────────────────────────────────────
        if self.cfg.log_path:
            self.logger.debug(f"pkt ip={src}->{dst}")

    def _extract_sni(self, pkt, raw: bytes) -> Optional[str]:
        """Try TLS ClientHello SNI extraction via scapy-tls, fallback to manual parse."""
        sni_val = None
        if HAS_TLS and HAVE_SCAPY:
            try:
                if pkt.haslayer(TLSClientHello):
                    ch = pkt[TLSClientHello]
                    if hasattr(ch, "ext") and ch.ext:
                        for ext in ch.ext:
                            if hasattr(ext, "servernames") and ext.servernames:
                                sr = ext.servernames[0].servername
                                sni_val = (sr.decode(errors="ignore")
                                           if isinstance(sr, (bytes, bytearray)) else str(sr))
                                break
                            if hasattr(ext, "servername"):
                                sni_val = ext.servername
                                break
            except Exception:
                pass

        if not sni_val and len(raw) > 43:
            # Manual TLS ClientHello SNI parse
            try:
                sni_val = self._manual_sni_parse(raw)
            except Exception:
                pass
        return sni_val

    @staticmethod
    def _manual_sni_parse(raw: bytes) -> Optional[str]:
        """Manually parse SNI from raw TLS ClientHello bytes."""
        if raw[0] != 0x16 or raw[1] != 0x03:
            return None
        # Skip TLS record header (5 bytes), handshake header (4 bytes)
        offset = 9
        if len(raw) < offset + 38:
            return None
        offset += 2 + 32  # legacy_version + random
        session_id_len = raw[offset] if offset < len(raw) else 0
        offset += 1 + session_id_len
        if offset + 2 > len(raw):
            return None
        cipher_suites_len = struct.unpack(">H", raw[offset:offset+2])[0]
        offset += 2 + cipher_suites_len
        if offset + 1 > len(raw):
            return None
        compression_len = raw[offset]
        offset += 1 + compression_len
        if offset + 2 > len(raw):
            return None
        extensions_len = struct.unpack(">H", raw[offset:offset+2])[0]
        offset += 2
        end = offset + extensions_len
        while offset + 4 <= end and offset + 4 <= len(raw):
            ext_type = struct.unpack(">H", raw[offset:offset+2])[0]
            ext_len  = struct.unpack(">H", raw[offset+2:offset+4])[0]
            offset  += 4
            if ext_type == 0x0000 and offset + ext_len <= len(raw):
                # SNI extension
                sni_list_len = struct.unpack(">H", raw[offset:offset+2])[0]
                if raw[offset+2] == 0x00:
                    name_len = struct.unpack(">H", raw[offset+3:offset+5])[0]
                    return raw[offset+5:offset+5+name_len].decode(errors="ignore")
            offset += ext_len
        return None

    def _extract_cipher_count(self, pkt) -> int:
        if not HAS_TLS or not HAVE_SCAPY:
            return 0
        try:
            if pkt.haslayer(TLSClientHello):
                ch = pkt[TLSClientHello]
                if hasattr(ch, "ciphers") and ch.ciphers:
                    return len(ch.ciphers)
        except Exception:
            pass
        return 0

    # ── Summary ───────────────────────────────────────────────────────────────
    def summary(self) -> None:
        dur = elapsed_str(self.t0)
        print_header("Session Summary")

        section("Statistics")
        for k, v in sorted(self.stats.items()):
            clr = (C.RED    if k in ("anomalies", "scan_hints", "dropped_queue_full") and v
                   else C.GREEN if k == "packets"
                   else C.WHITE)
            row(k, v, val_color=clr)
        row("duration", dur, val_color=C.YELLOW)
        row("sessions",  self.session_tracker.active_count(), val_color=C.GREEN)

        section("Protocol Hits")
        for proto, cnt in sorted(self.proto_hits.items(), key=lambda x: -x[1]):
            row(proto.upper(), cnt, val_color=proto_color(proto))

        n = self.cfg.show_top
        if n > 0:
            if self.top_dns:
                section(f"Top {n} DNS Queries")
                for q, c in self.top_dns.most_common(n):
                    row(q[:35], c, width=37, val_color=C.CYAN)
            if self.top_hosts:
                section(f"Top {n} HTTP Hosts")
                for h, c in self.top_hosts.most_common(n):
                    row(h[:35], c, width=37, val_color=C.GREEN)
            if self.tls_sni:
                section(f"Top {n} TLS SNI")
                for s, c in self.tls_sni.most_common(n):
                    row(s[:35], c, width=37, val_color=C.MAGENTA)

        if self.alert_counts:
            section("Anomaly Summary")
            for kind, cnt in self.alert_counts.most_common():
                row(kind, cnt, val_color=C.RED)

    # ── Export ────────────────────────────────────────────────────────────────
    def _export_json_data(self) -> bytes:
        payload = {
            "tool":       APP_NAME,
            "version":    VERSION,
            "developer":  DEVELOPER,
            "website":    WEBSITE,
            "time":       now_iso(),
            "duration_s": int(time.time() - self.started),
            "stats":      dict(self.stats),
            "protocols":  dict(self.proto_hits),
            "top_dns":    self.top_dns.most_common(50),
            "top_hosts":  self.top_hosts.most_common(50),
            "tls_sni":    self.tls_sni.most_common(50),
            "anomalies":  dict(self.alert_counts),
            "events":     list(self.events),
        }
        return json.dumps(payload, indent=2, default=str).encode("utf-8")

    def _export_csv_data(self) -> bytes:
        rows = list(self.events)
        buf  = io.StringIO()
        keys = sorted({k for r in rows for k in r.keys()}) if rows else \
               ["ts", "type", "src", "dst", "sport", "dport"]
        writer = csv.DictWriter(buf, fieldnames=keys, extrasaction="ignore")
        writer.writeheader()
        for r in rows:
            writer.writerow(r)
        return buf.getvalue().encode("utf-8")

    def _export_html_report(self) -> bytes:
        events = list(self.events)[-200:]
        rows_html = ""
        for ev in reversed(events):
            t    = ev.get("type", "")
            det  = ev.get("query") or ev.get("host") or ev.get("sni") or ev.get("detail", "")
            src  = ev.get("src","")
            dst  = ev.get("dst","")
            ts   = ev.get("ts","")
            rows_html += (
                f"<tr><td>{ts[11:19] if len(ts)>11 else ts}</td>"
                f"<td><span class='badge {t}'>{t.upper()}</span></td>"
                f"<td>{src}</td><td>{dst}</td><td>{det}</td></tr>"
            )
        stats_html = "".join(
            f"<tr><td>{k}</td><td>{v}</td></tr>"
            for k, v in sorted(self.stats.items())
        )
        html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>OSniffer Report — {now_str()}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:'Segoe UI',system-ui,sans-serif;background:#0d0d0d;color:#e2e8f0;padding:2rem}}
  h1{{font-size:1.8rem;color:#06b6d4;margin-bottom:.5rem}}
  h2{{font-size:1rem;color:#94a3b8;margin:1.5rem 0 .5rem;text-transform:uppercase;letter-spacing:.05em}}
  .sub{{color:#64748b;margin-bottom:2rem;font-size:.85rem}}
  table{{width:100%;border-collapse:collapse;font-size:.85rem;margin-top:.5rem}}
  th{{background:#1e293b;color:#64748b;padding:.5rem .75rem;text-align:left;
      font-weight:600;text-transform:uppercase;font-size:.7rem}}
  td{{padding:.45rem .75rem;border-bottom:1px solid #1a2030}}
  tr:hover td{{background:#1e293b}}
  .badge{{padding:.2rem .55rem;border-radius:999px;font-size:.7rem;font-weight:700;white-space:nowrap}}
  .dns{{background:#0e4f5f;color:#06b6d4}} .http{{background:#0a3d1a;color:#22c55e}}
  .tls{{background:#2e1254;color:#a855f7}} .ssh{{background:#3d3000;color:#eab308}}
  .ftp{{background:#3d1f00;color:#f97316}} .smtp{{background:#0d1f4f;color:#60a5fa}}
  .arp{{background:#0a3d3d;color:#06b6d4}} .icmp{{background:#0d1f4f;color:#60a5fa}}
  .anomaly,.scan{{background:#4f0000;color:#ef4444}}
  footer{{margin-top:3rem;font-size:.75rem;color:#334155;text-align:center}}
</style></head>
<body>
<h1>🦉 OSniffer Report</h1>
<div class="sub">Generated: {now_str()} | Interface: {self.cfg.interface} | {WEBSITE}</div>
<h2>Statistics</h2>
<table><thead><tr><th>Counter</th><th>Value</th></tr></thead>
<tbody>{stats_html}</tbody></table>
<h2>Events (last 200)</h2>
<table><thead><tr><th>Time</th><th>Proto</th><th>Src</th><th>Dst</th><th>Detail</th></tr></thead>
<tbody>{rows_html}</tbody></table>
<footer>OSniffer v{VERSION} — {DEVELOPER} — {WEBSITE}</footer>
</body></html>"""
        return html.encode("utf-8")

    def _write_export(self, data: bytes, path: str) -> None:
        ensure_dir(path)
        if self.cfg.encrypt:
            if not self.cfg.encrypt_password:
                raise RuntimeError("Encrypt requires --encrypt-password.")
            data     = encrypt_bytes(data, self.cfg.encrypt_password)
            path_out = path + ".enc"
            with open(path_out, "wb") as f:
                f.write(data)
            ok(f"Encrypted export → {path_out}")
        else:
            with open(path, "wb") as f:
                f.write(data)
            ok(f"Export → {path}")

    def export_json(self, path: str) -> None:
        self._write_export(self._export_json_data(), path)

    def export_csv(self, path: str) -> None:
        self._write_export(self._export_csv_data(), path)

    def export_html(self, path: str) -> None:
        self._write_export(self._export_html_report(), path)

    def export_snapshot(self) -> None:
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        for attr, ext, fn in [
            ("json_path", ".json", self.export_json),
            ("csv_path",  ".csv",  self.export_csv),
        ]:
            path = getattr(self.cfg, attr)
            if not path:
                continue
            p = path.replace("{ts}", ts)
            if "{ts}" not in path:
                base, e = os.path.splitext(path)
                p = f"{base}_{ts}{e or ext}"
            with suppress(Exception):
                fn(p)

    def export(self) -> None:
        section("Export")
        if self.cfg.json_path: self.export_json(self.cfg.json_path)
        if self.cfg.csv_path:  self.export_csv(self.cfg.csv_path)

    # ── Dashboard API ─────────────────────────────────────────────────────────
    def get_public_stats(self) -> dict:
        return {
            "time":            now_iso(),
            "uptime_s":        int(time.time() - self.started),
            "stats":           dict(self.stats),
            "protocols":       dict(self.proto_hits),
            "active_sessions": self.session_tracker.active_count(),
            "top_dns":         self.top_dns.most_common(10),
            "top_sni":         self.tls_sni.most_common(10),
        }

    def get_public_events(self) -> dict:
        return {"time": now_iso(), "events": list(self.events)[-500:]}

    # ── Main run loop ─────────────────────────────────────────────────────────
    def run(self) -> None:
        if not HAVE_SCAPY:
            err("scapy is not installed. Install: pip install scapy")
            return

        self.print_startup()

        if self.cfg.interface and not interface_exists(self.cfg.interface):
            err(f"Interface not found: {self.cfg.interface}")
            ifaces = [i["name"] for i in list_interfaces()]
            if ifaces:
                nfo("Available: " + "  ".join(ifaces))
            return

        if self.cfg.web:
            try:
                parts = self.cfg.web.rsplit(":", 1)
                host  = parts[0].strip()
                port  = int(parts[1])
                self.httpd = start_dashboard(host, port, self)
                ok(f"Dashboard → http://{host}:{port}/dashboard")
                ok(f"Stats API → http://{host}:{port}/stats")
                print()
            except Exception as e:
                warn(f"Dashboard failed: {e}")

        signal.signal(signal.SIGINT,  self.stop_request)
        signal.signal(signal.SIGTERM, self.stop_request)

        wt = threading.Thread(target=self.worker_loop, daemon=True)
        wt.start()

        nfo(f"Listening on {self.cfg.interface or 'default'} …  Press Ctrl+C to stop.")
        hline()
        print()

        sniff_kwargs: dict = {
            "store":   False,
            "prn":     self.ingest_packet,
            "filter":  self.bpf_filter,
            "lfilter": self.early_filter if self.cfg.enable_early_filter else None,
        }
        if self.cfg.interface:
            sniff_kwargs["iface"] = self.cfg.interface
        if self.cfg.duration:
            sniff_kwargs["timeout"] = self.cfg.duration
        if self.cfg.count:
            sniff_kwargs["count"] = self.cfg.count

        try:
            scapy.sniff(**sniff_kwargs)
        except PermissionError:
            err("Permission denied — root required for packet capture.")
            cprint("  [»] Run: sudo osniffer", C.YELLOW)
            return
        except Exception as e:
            if not self.stop:
                err(f"Sniff error: {e}")

        self.stop = True
        wt.join(timeout=3.0)
        print()
        self.summary()
        self.export()
        print()
        ok(f"Session ended — {WEBSITE}  🦉")

# ─── INTERACTIVE PROMPTS ──────────────────────────────────────────────────────
