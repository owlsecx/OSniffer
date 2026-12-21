from __future__ import annotations

from .colours import C, color, cprint, hline
from .constants import CODENAME, DEVELOPER, VERSION, WEBSITE
from .deps import HAVE_SCAPY
from .ui import warn

BANNER_ART = r"""
   ██████╗ ███████╗███╗   ██╗██╗███████╗███████╗███████╗██████╗
  ██╔═══██╗██╔════╝████╗  ██║██║██╔════╝██╔════╝██╔════╝██╔══██╗
  ██║   ██║███████╗██╔██╗ ██║██║█████╗  █████╗  █████╗  ██████╔╝
  ██║   ██║╚════██║██║╚██╗██║██║██╔══╝  ██╔══╝  ██╔══╝  ██╔══██╗
  ╚██████╔╝███████║██║ ╚████║██║██║     ██║     ███████╗██║  ██║
   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚═╝╚═╝     ╚═╝     ╚══════╝╚═╝  ╚═╝
"""

def banner(compact: bool = False) -> None:
    if not compact:
        cprint(BANNER_ART, C.CYAN)
    cprint(f"  Defensive Network Monitor  v{VERSION} — {CODENAME}", C.MAGENTA + C.BOLD)
    cprint("  DNS · HTTP · TLS · SSH · FTP · SMTP · DHCP · ARP · ICMP · Scan Detection", C.WHITE)
    print()
    print(
        color("  Developer : ", C.DIM + C.WHITE) + color(DEVELOPER, C.CYAN) +
        color("   |   Website : ", C.DIM + C.WHITE) + color(WEBSITE, C.CYAN)
    )
    if not HAVE_SCAPY:
        print()
        warn("scapy not installed — run: pip install scapy")
    hline()
    print()
