from __future__ import annotations

import os
from typing import Any

from .colours import C, color, cprint, hline

def clear_screen() -> None:
    os.system("clear")

def pause() -> None:
    try:
        input(color("\n  [↩] Press Enter to continue...", C.YELLOW))
    except (EOFError, KeyboardInterrupt):
        pass

def print_header(title: str) -> None:
    print()
    hline()
    cprint(f"  {title}", C.BOLD + C.CYAN)
    hline()

def section(title: str) -> None:
    print()
    cprint(f"  ┌─ {title}", C.YELLOW + C.BOLD)

def row(key: str, val: Any, width: int = 24, val_color: str = C.WHITE) -> None:
    pad = width - len(str(key))
    print(f"  {color('│', C.YELLOW)}  {color(str(key) + ':' + ' ' * max(pad, 1), C.CYAN)}{color(str(val), val_color)}")

def ok(msg: str) -> None:
    print(f"  {color('[✔]', C.GREEN)}  {color(msg, C.WHITE)}")

def err(msg: str) -> None:
    print(f"  {color('[✘]', C.RED)}  {color(msg, C.RED)}")

def warn(msg: str) -> None:
    print(f"  {color('[!]', C.ORANGE)}  {color(msg, C.YELLOW)}")

def nfo(msg: str) -> None:
    print(f"  {color('[*]', C.CYAN)}  {color(msg, C.DIM + C.WHITE)}")

def alert_line(msg: str, lvl: str = "HIGH") -> None:
    clr_map = {"HIGH": C.RED, "MED": C.ORANGE, "LOW": C.YELLOW, "INFO": C.CYAN}
    clr = clr_map.get(lvl.upper(), C.RED)
    print(f"  {color('[!!!]', clr + C.BOLD)}  {color(msg, C.WHITE)}")
