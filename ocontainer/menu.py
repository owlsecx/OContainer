from __future__ import annotations

import os
import sys
import time
import traceback

from . import ansi_colour_system as ui
from . import __website__
from .ansi_colour_system import C, clear, color, pause, terminal_width
from .interactive_modules import module_about, module_cis, module_compose, module_containers, module_daemon, module_dockerfile, module_full, module_images, module_path, module_secrets, module_settings
from .ui_primitives import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Audit",          "daemon + images + containers + project"),
    ("2",  C.CYAN,    "Daemon Exposure",     "docker.sock, TCP 2375/2376, daemon.json"),
    ("3",  C.CYAN,    "Dockerfile Linter",   "root, :latest, ADD, curl|bash, secrets …"),
    ("4",  C.CYAN,    "Image Inspection",    "live or offline docker inspect JSON"),
    ("5",  C.CYAN,    "Running Containers",  "privileged, host ns, caps, sock mounts"),
    ("6",  C.CYAN,    "Compose Auditor",     "docker-compose.yml security review"),
    ("7",  C.MAGENTA, "Secrets Scan",        "tokens / keys in container files"),
    ("8",  C.MAGENTA, "Project Discovery",   "auto-find & audit everything in a dir"),
    ("9",  C.BLUE,    "CIS Reference",       "controls + hardened daemon.json"),
    ("S",  C.YELLOW,  "Settings",            "timeout, thresholds, save dir ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]


_DISPATCH = {
    "1": module_full,
    "2": module_daemon,
    "3": module_dockerfile,
    "4": module_images,
    "5": module_containers,
    "6": module_compose,
    "7": module_secrets,
    "8": module_path,
    "9": module_cis,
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
            except Exception as e:  # never crash the menu
                err(f"Unexpected error: {e}")
                if os.environ.get("OCONTAINER_DEBUG"):
                    traceback.print_exc()
            try:
                pause()
            except EOFError:
                pass
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
