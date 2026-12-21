from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import List, Optional

from .constants import DB_FILE

class SnifferDB:
    SCHEMA = """
    CREATE TABLE IF NOT EXISTS events (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        ts         TEXT NOT NULL,
        type       TEXT NOT NULL,
        src        TEXT,
        dst        TEXT,
        sport      INTEGER,
        dport      INTEGER,
        proto      TEXT,
        detail     TEXT,
        raw_json   TEXT
    );
    CREATE TABLE IF NOT EXISTS sessions (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        session_key TEXT UNIQUE,
        src        TEXT,
        sport      INTEGER,
        dst        TEXT,
        dport      INTEGER,
        proto      TEXT,
        first_seen TEXT,
        last_seen  TEXT,
        packets    INTEGER DEFAULT 0,
        bytes      INTEGER DEFAULT 0,
        flags      TEXT
    );
    CREATE TABLE IF NOT EXISTS anomalies (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        ts         TEXT NOT NULL,
        kind       TEXT,
        src        TEXT,
        detail     TEXT,
        severity   TEXT DEFAULT 'HIGH'
    );
    CREATE TABLE IF NOT EXISTS dns_queries (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        ts         TEXT NOT NULL,
        src        TEXT,
        query      TEXT,
        qtype      TEXT
    );
    CREATE TABLE IF NOT EXISTS tls_sessions (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        ts         TEXT NOT NULL,
        src        TEXT,
        dst        TEXT,
        sni        TEXT,
        ciphers    INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_events_ts    ON events(ts);
    CREATE INDEX IF NOT EXISTS idx_events_type  ON events(type);
    CREATE INDEX IF NOT EXISTS idx_anomalies_ts ON anomalies(ts);
    CREATE INDEX IF NOT EXISTS idx_dns_ts       ON dns_queries(ts);
    """

    def __init__(self, path: Path = DB_FILE):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: Optional[sqlite3.Connection] = None
        self._lock = threading.Lock()
        self._connect()
        self._migrate()

    def _connect(self) -> None:
        self._conn = sqlite3.connect(
            str(self.path), check_same_thread=False, timeout=30,
            isolation_level=None
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")

    def _migrate(self) -> None:
        with self._lock:
            self._conn.executescript(self.SCHEMA)

    @contextmanager
    def tx(self):
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, params)

    def fetchall(self, sql: str, params: tuple = ()) -> List[sqlite3.Row]:
        return self.execute(sql, params).fetchall()

    def fetchone(self, sql: str, params: tuple = ()) -> Optional[sqlite3.Row]:
        return self.execute(sql, params).fetchone()

    def close(self) -> None:
        if self._conn:
            self._conn.close()

# ─── WEB DASHBOARD ───────────────────────────────────────────────────────────
