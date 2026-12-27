

from __future__ import annotations
from .deps import sys, time
from .constants import __website__
from .interactive import module_about, module_breach, module_builder, module_compare, module_export, module_list_audit, module_parser, module_remediation, module_settings, module_standards
from .batch_audit import module_batch
from . import ui
from .ui import C, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1", C.GREEN,   "Policy Builder",      "interactive questions → scored report"),
    ("2", C.GREEN,   "Policy Parser",       "JSON / GPO / PAM / Keycloak / free text"),
    ("3", C.CYAN,    "Standards Analyzer",  "NIST, CIS, PCI, ISO, MS, Google, AD"),
    ("4", C.CYAN,    "Password-List Audit", "stats, patterns, compliance (plaintext)"),
    ("5", C.CYAN,    "Breach Patterns",     "offline weak-pattern detector"),
    ("6", C.MAGENTA, "Compare Policies",    "diff two policies, show gaps"),
    ("9", C.MAGENTA, "Fleet Scorecard",     "audit a whole folder of policies"),
    ("7", C.MAGENTA, "Remediation",         "PAM / GPO / Keycloak / IPA / Okta / AWS"),
    ("8", C.BLUE,    "Export Report",       "TXT / CSV / JSON + clipboard"),
    ("S", C.YELLOW,  "Settings",            "standards, top-N, company words ..."),
    ("A", C.YELLOW,  "About",               "version & standards"),
    ("X", C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1": module_builder,
    "2": module_parser,
    "3": module_standards,
    "4": module_list_audit,
    "5": module_breach,
    "6": module_compare,
    "9": module_batch,
    "7": module_remediation,
    "8": module_export,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            choice = "X"
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:                     # keep the menu alive
                err(f"Unexpected error: {e}")
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
