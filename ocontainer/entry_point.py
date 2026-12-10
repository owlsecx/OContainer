from __future__ import annotations

import os
import sys
import traceback

from .ansi_colour_system import C, color
from .cli_mode import cli_main
from .menu import main_menu

def main() -> None:
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
        except BrokenPipeError:
            sys.exit(0)
        except Exception as e:  # last-resort guard — never dump a traceback on users
            print(f"[ERROR] {e}", file=sys.stderr)
            if os.environ.get("OCONTAINER_DEBUG"):
                traceback.print_exc()
            sys.exit(1)
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
