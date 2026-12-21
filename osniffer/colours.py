from __future__ import annotations

import os
import sys
from typing import Any

class C:
    RED      = "\033[91m"
    GREEN    = "\033[92m"
    YELLOW   = "\033[93m"
    CYAN     = "\033[96m"
    WHITE    = "\033[97m"
    BOLD     = "\033[1m"
    RESET    = "\033[0m"
    MAGENTA  = "\033[95m"
    BLUE     = "\033[94m"
    DIM      = "\033[2m"
    ORANGE   = "\033[38;5;208m"
    GRAY     = "\033[90m"
    UNDERLINE= "\033[4m"
    BG_RED   = "\033[41m"
    BG_DARK  = "\033[40m"

_NO_COLOR = bool(os.environ.get("NO_COLOR")) or not sys.stdout.isatty()

def color(text: Any, clr: str) -> str:
    if _NO_COLOR:
        return str(text)
    return f"{clr}{text}{C.RESET}"

def cprint(text: str, clr: str = C.WHITE, end: str = "\n") -> None:
    print(color(text, clr), end=end)

def term_width() -> int:
    try:
        return os.get_terminal_size().columns
    except Exception:
        return 80

def hline(char: str = "─", clr: str = C.CYAN) -> None:
    cprint(char * min(term_width(), 80), clr)

# ─── PROTOCOL TAGS ────────────────────────────────────────────────────────────
PROTO_CLR = {
    "dns":     C.CYAN,
    "http":    C.GREEN,
    "https":   C.GREEN + C.BOLD,
    "tls":     C.MAGENTA,
    "ssh":     C.YELLOW,
    "ftp":     C.ORANGE,
    "smtp":    C.BLUE,
    "dhcp":    C.WHITE,
    "arp":     C.CYAN + C.BOLD,
    "icmp":    C.BLUE,
    "mdns":    C.CYAN,
    "nbns":    C.CYAN,
    "ssdp":    C.WHITE,
    "anomaly": C.RED + C.BOLD,
    "scan":    C.RED + C.BOLD,
    "flood":   C.RED + C.BOLD,
    "alert":   C.RED + C.BOLD,
}

def proto_color(ptype: str) -> str:
    return PROTO_CLR.get(ptype.lower(), C.WHITE)

def proto_tag(ptype: str) -> str:
    return color(f"[{ptype.upper().ljust(7)}]", proto_color(ptype))
