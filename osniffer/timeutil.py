from __future__ import annotations

import time
from datetime import datetime, timezone

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def elapsed_str(since: float) -> str:
    s = time.monotonic() - since
    if s < 60:
        return f"{s:.0f}s"
    m = int(s // 60)
    return f"{m}m {int(s % 60)}s"
