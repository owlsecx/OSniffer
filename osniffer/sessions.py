from __future__ import annotations

import threading
import time
from typing import Any, Dict, List

class SessionTracker:
    def __init__(self, max_sessions: int = 8000):
        self.max   = max_sessions
        self._data: Dict[tuple, dict] = {}
        self._lock = threading.Lock()

    def update(self, src: str, sport: int, dst: str, dport: int,
               payload_len: int, proto: str = "tcp", flags: Any = None) -> dict:
        key = (src, sport, dst, dport, proto)
        now = time.time()
        with self._lock:
            s = self._data.get(key)
            if not s:
                s = {
                    "first_seen": now, "last_seen": now,
                    "packets": 0, "bytes": 0, "flags": set(),
                    "src": src, "sport": sport, "dst": dst, "dport": dport,
                    "proto": proto,
                }
                self._data[key] = s
            s["last_seen"]  = now
            s["packets"]   += 1
            s["bytes"]     += max(0, int(payload_len or 0))
            if flags is not None:
                s["flags"].add(str(flags))
            # Evict oldest if over limit
            if len(self._data) > self.max:
                n_remove = max(1, len(self._data) - self.max)
                old_keys = sorted(
                    self._data.keys(),
                    key=lambda k: self._data[k]["last_seen"]
                )[:n_remove]
                for k in old_keys:
                    self._data.pop(k, None)
            return dict(s)

    def active_count(self) -> int:
        with self._lock:
            return len(self._data)

    def get_all(self) -> List[dict]:
        with self._lock:
            return [dict(v) for v in self._data.values()]

# ─── CORE ENGINE ──────────────────────────────────────────────────────────────
