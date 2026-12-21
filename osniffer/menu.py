from __future__ import annotations

import sys

from .banner import banner
from .colours import C, color, cprint, hline
from .constants import WEBSITE
from .help_text import show_help
from .modules import module_export_report, module_list_interfaces, module_settings, module_start_monitor, module_view_history
from .timeutil import now_str
from .ui import clear_screen, err, pause

MENU_ITEMS = [
    ("1", C.GREEN,  "Start Monitor    ", "Live capture — all protocols + threat detection"),
    ("2", C.CYAN,   "Interface List   ", "Show interfaces with IP, MAC and stats"),
    ("3", C.YELLOW, "Settings         ", "Configure filters, thresholds, export"),
    ("4", C.CYAN,   "View History     ", "Browse SQLite DB: events, anomalies, SNI"),
    ("5", C.CYAN,   "Export Report    ", "Export JSON / CSV / HTML from DB"),
    ("H", C.YELLOW, "Help             ", "Protocols, flags, requirements"),
    ("0", C.RED,    "Exit             ", ""),
]

def main_menu() -> None:
    while True:
        clear_screen()
        banner()
        cprint(f"  {now_str()}", C.DIM)
        print()

        for num, clr, name, desc in MENU_ITEMS:
            desc_part = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color(f'[{num}]', clr)}  {color(name, C.WHITE)} {desc_part}")

        print()
        hline()
        try:
            choice = input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            cprint(f"\n  [✔] Goodbye — {WEBSITE}  🦉\n", C.GREEN)
            sys.exit(0)
        print()

        if choice == "0":
            cprint(f"\n  [✔] Goodbye — {WEBSITE}  🦉\n", C.GREEN)
            sys.exit(0)
        elif choice == "H":
            clear_screen(); banner(compact=True); show_help(); pause()
        elif choice == "1":
            module_start_monitor(); pause()
        elif choice == "2":
            module_list_interfaces(); pause()
        elif choice == "3":
            module_settings(); pause()
        elif choice == "4":
            module_view_history(); pause()
        elif choice == "5":
            module_export_report(); pause()
        else:
            err("Invalid option."); pause()
