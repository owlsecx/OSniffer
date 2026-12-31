from __future__ import annotations

import os
from pathlib import Path

VERSION   = "2.0.0"
CODENAME  = "OwlEye"
APP_NAME  = "OSniffer"
DEVELOPER = "khaled.s.haddad"
WEBSITE   = "owlsec.org"

# ── Paths ─────────────────────────────────────────────────────────────────────
BASE_DIR     = Path(os.environ.get("OSNIFFER_HOME", Path.home() / ".osniffer"))
DB_FILE      = BASE_DIR / "osniffer.db"
LOG_FILE     = BASE_DIR / "osniffer.log"
EXPORT_DIR   = BASE_DIR / "exports"
CONFIG_FILE  = BASE_DIR / "config.json"
LOCK_FILE    = BASE_DIR / "osniffer.lock"
