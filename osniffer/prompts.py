from __future__ import annotations

from .colours import C, color, cprint, hline
from .netutil import list_interfaces
from .ui import section

def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    val  = input(
        color("  [»] ", C.YELLOW) + color(f"{label}{hint}: ", C.WHITE)
    ).strip()
    return val if val else default

def _prompt_int(label: str, default: int) -> int:
    raw = _prompt(label, str(default))
    try:
        return max(0, int(raw))
    except Exception:
        return default

def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    raw = input(
        color("  [»] ", C.YELLOW) + color(f"{label} [{d}]: ", C.WHITE)
    ).strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes", "1", "true")

def _pick_interface() -> str:
    ifaces = list_interfaces()
    if not ifaces:
        return _prompt("Interface name (e.g. eth0)")
    print()
    section("Available Interfaces")
    cprint(f"  {'#':<5}{'Name':<18}{'IP':<22}{'MAC':<20}{'State'}", C.DIM)
    hline("─", C.DIM)
    for i, iface in enumerate(ifaces, 1):
        state_clr = C.GREEN if iface.get("state","").upper() == "UP" else C.DIM
        print(
            f"  {color(str(i), C.CYAN):<9}"
            f"{color(iface['name'][:16], C.WHITE):<18}"
            f"{color(iface.get('ip','')[:20], C.DIM):<22}"
            f"{color(iface.get('mac','')[:18], C.DIM):<20}"
            f"{color(iface.get('state',''), state_clr)}"
        )
    print()
    raw = _prompt("Select number or type interface name")
    try:
        idx = int(raw) - 1
        if 0 <= idx < len(ifaces):
            return ifaces[idx]["name"]
    except ValueError:
        pass
    return raw

# ─── INTERACTIVE MODULES ──────────────────────────────────────────────────────
