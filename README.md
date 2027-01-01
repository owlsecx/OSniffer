<h1 align="center">🦉 OSniffer</h1>

<p align="center"><b>Defensive Network Monitor</b><br/>
DNS · HTTP · HTTPS/TLS · SSH · FTP · SMTP · DHCP · ARP · ICMP · mDNS · NBNS · SSDP · scan detection · GeoIP</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ONet"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-2.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSniffer/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **EDUCATIONAL & AUTHORISED USE ONLY.** Monitor only networks you own or are
> explicitly permitted to assess. OSniffer captures **metadata and defensive
> telemetry only** — it does **not** extract credentials, passwords or payload
> content. Packet capture requires **root**.

## 📌 Overview

OSniffer is a **defensive, metadata-only network monitor** built on scapy. It
classifies live traffic across **DNS, HTTP, HTTPS/TLS, SSH, FTP, SMTP, DHCP,
ARP, ICMP, mDNS, NBNS and SSDP**, tracks **per-host sessions**, flags
**port/host scans** and anomalies, enriches with **GeoIP**, and persists to a
**SQLite** session store. It can serve a **live HTML dashboard**, write
**JSON/CSV** reports and produce **encrypted exports** (Fernet). Everything it
records is telemetry — SNIs, query names, protocol/metadata — never payload or
secrets.

## 💭 Why I built this

Most sniffers are built to capture everything, which makes them a liability the
moment they touch a real network. I wanted the opposite: a monitor that is
useful for defence and incident triage — what's talking to what, over which
protocols, is anything scanning — while being structurally incapable of lifting
credentials or message bodies. So OSniffer reads only headers and metadata,
masks values on request, and keeps a tidy session database and dashboard.

## ✨ Features

- **Protocol telemetry** — DNS, HTTP, TLS (SNI/ClientHello), SSH, FTP, SMTP, DHCP, ARP, ICMP, mDNS, NBNS, SSDP
- **Scan detection** — sliding-window port/host scan heuristics
- **Sessions** — per-host session tracking + anomaly detector
- **GeoIP** — country/ASN enrichment where available
- **Storage** — SQLite session store, JSON/CSV reports, HTML report
- **Dashboard** — live HTTP dashboard
- **Privacy** — metadata only; value masking; optional **Fernet-encrypted** exports
- Interactive menu and full CLI, BPF filters, daemon mode, offline self-test

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Python packages:** `scapy`

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSniffer.git
cd OSniffer
pip install .              # installs the `OSniffer` command (+ scapy)
pip install '.[crypto]'    # add cryptography for encrypted exports
# or: python3 -m osniffer
```

Requires **scapy**; `cryptography` is optional (encrypted exports). Packet
capture needs **root**.

## 🚀 Usage

```bash
sudo OSniffer                                 # interactive menu
sudo OSniffer -i eth0                          # capture on eth0
sudo OSniffer -i eth0 --dns-only --duration 60
sudo OSniffer -i eth0 --tls-only --web         # live HTML dashboard
sudo OSniffer -i eth0 --mask-output --json out.json --csv out.csv
OSniffer --self-test                           # offline self-test
OSniffer --version
```

## 🗂️ Project layout

A Python package (`osniffer/`): `deps`, `constants`, `colours`, `banner`,
`ui`, `timeutil`, `logging_setup`, `netutil`, `crypto`, `daemon`, `db`,
`dashboard`, `config`, `anomaly`, `sessions`, `sniffer`, `prompts`, `modules`,
`help_text`, `menu`, `self_test`, `cli` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSniffer/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0 only](LICENSE) (SPDX: `GPL-2.0-only`).
