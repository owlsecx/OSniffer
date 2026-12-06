<h1 align="center">🦉 OSniffer</h1>

<p align="center"><b>Defensive Network Monitor (DNS / HTTP / TLS / SSH / ARP)</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSniffer/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use OSniffer only on systems and networks you own
> or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OSniffer is fully open source.** The complete source code is published in
> this repository under the GNU GPL-2.0. Nothing is hidden: read it, build it, audit it.

OSniffer is a defensive-only network traffic monitor. It captures metadata from DNS, HTTP, TLS/SNI, SSH, FTP, SMTP, DHCP, ARP, ICMP, mDNS, NBNS and SSDP, detects port / ARP / ICMP scan and flood patterns, and stores sessions in SQLite with HTML / JSON / CSV reports and optional encrypted exports. It never extracts credentials, passwords or payload content.

---

## 💭 Why I built this

I wanted a defensive monitor that gives me protocol telemetry and scan hints without ever pulling credentials out of the wire — something I can leave running in a lab and trust with the data.

— Khaled.s.Haddad

---
## ✨ Features

- Protocol-aware metadata decoding for DNS, HTTP, TLS, SSH, FTP, SMTP, DHCP, ARP, ICMP, mDNS, NBNS and SSDP
- Scan / flood detection with configurable window and threshold, plus top-talker stats
- BPF filtering and host / net / port selectors, with duration and count limits
- SQLite session storage, HTML / JSON / CSV reports and optional password-encrypted exports
- Lab-mode, output masking, daemon mode and an embedded web view (`--web HOST:PORT`)
- Defensive by design: never extracts credentials, passwords or payload content
- `--self-test` for an offline sandboxed check

---

## ⚙️ Requirements

- **Linux**
- From source: Python 3.8+ and [Scapy](https://scapy.net/) (`pip install scapy`)
- Optional: `cryptography` for `--encrypt`
- Live capture / raw sockets typically need **root** (`sudo`)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OSniffer` from the
[v1.0 release](https://github.com/owlsecx/OSniffer/releases/tag/v1.0):

```bash
chmod +x OSniffer
sudo ./OSniffer
```

**From source:**

```bash
git clone https://github.com/owlsecx/OSniffer.git
cd OSniffer
pip install scapy
sudo python3 OSniffer.py
```

---

## 🚀 Usage

Launch with no arguments for the interactive menu, or drive a capture from the CLI:

```bash
sudo ./OSniffer -i eth0 --duration 60 --html report.html
sudo ./OSniffer -i wlan0 --dns-only --json dns.json
sudo ./OSniffer -i eth0 --bpf "tcp port 443" --mask-output --encrypt
./OSniffer --self-test
./OSniffer --help
```

---

## 🗂️ Project layout

```
OSniffer.py     single-file source (defensive monitor + SQLite + reports)
LICENSE        GNU GPL-2.0 (verbatim)
```

---

## 🔍 Transparency

OSniffer is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
This tool links against [Scapy](https://scapy.net/) (GPL-2.0), so the tool as a
whole is distributed under GPL-2.0.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OSniffer/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OSniffer is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0](LICENSE).

This tool links against Scapy (GPL-2.0), so the tool as a whole is distributed
under GPL-2.0. Its full source code is published in this repository (`OSniffer.py`).

> Other OwlSec tools are separate, independent programs and remain under their
> own licences. This licence applies only to this repository.
