from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__, __website__
from .configuration import CONFIG
from .export import _FORMATS
from .finding_model import SEVERITIES, sev_at_least
from .generic_helpers import clean_path, read_text
from .rendering import render_report
from .scoring_aggregation import build_report
from .secret_patterns_shared_by_every_module import audit_compose, audit_containers, audit_daemon, audit_images, audit_path, discover, is_container_obj, lint_dockerfile, load_inspect_json, secrets_only

_EPILOG = """examples:
  OContainer --daemon                         host daemon exposure audit
  OContainer --dockerfile ./Dockerfile        lint a Dockerfile
  OContainer --compose docker-compose.yml     audit a compose file
  OContainer --images                         inspect local images (needs docker)
  OContainer --images --inspect-file img.json offline image audit
  OContainer --containers                     audit running containers
  OContainer --path ./project --json -o r.json
  OContainer --path . --format md -o report.md --fail-on high
  OContainer --secrets .                      secrets sweep only

exit codes: 0 ok · 1 error · 2 findings at/above --fail-on
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OContainer", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OContainer — Docker / OCI container & image security auditor (read-only, CIS-mapped)")
    parser.add_argument("--daemon", action="store_true", help="audit Docker daemon exposure on this host")
    parser.add_argument("--dockerfile", metavar="PATH", action="append",
                        help="lint a Dockerfile (repeatable; '-' = stdin)")
    parser.add_argument("--compose", metavar="PATH", action="append",
                        help="audit a docker-compose file (repeatable; '-' = stdin)")
    parser.add_argument("--images", action="store_true", help="inspect local images")
    parser.add_argument("--containers", action="store_true", help="audit running containers")
    parser.add_argument("--inspect-file", metavar="FILE",
                        help="offline `docker inspect` JSON for --images/--containers")
    parser.add_argument("--path", metavar="DIR", help="auto-discover and audit container files in DIR")
    parser.add_argument("--secrets", metavar="DIR", help="secrets scan of container files in DIR")
    parser.add_argument("--daemon-json", metavar="FILE", help="alternate daemon.json path")
    parser.add_argument("--all", action="store_true", help="daemon + images + containers (+ --path)")
    parser.add_argument("--json", action="store_true", help="output JSON (same as --format json)")
    parser.add_argument("--format", choices=list(_FORMATS), help="report format (txt|md|json|csv)")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--fail-on", choices=SEVERITIES[:4], metavar="SEV",
                        help="exit 2 if any finding is ≥ SEV (critical|high|medium|low)")
    parser.add_argument("--min-severity", choices=SEVERITIES, default=None,
                        help="hide findings below this severity")
    parser.add_argument("-q", "--quiet", action="store_true", help="hide passed checks and details")
    parser.add_argument("--no-mask", action="store_true", help="show secret values unmasked")
    parser.add_argument("--timeout", type=float, help="subprocess timeout in seconds")
    parser.add_argument("--version", action="version",
                        version=f"OContainer {__version__} ({__website__})")
    args = parser.parse_args(argv)

    if args.timeout is not None:
        if not 1 <= args.timeout <= 300:
            parser.error("--timeout must be between 1 and 300")
        CONFIG["timeout"] = args.timeout
    if args.no_mask:
        CONFIG["mask_secrets"] = False
    if args.daemon_json:
        CONFIG["daemon_json"] = args.daemon_json
    fmt = "json" if args.json else (args.format or "txt")

    ff: List[Dict[str, Any]] = []
    notes: List[str] = []
    scope: List[str] = []
    targets: List[str] = []
    offline: Optional[List[Dict[str, Any]]] = None
    if args.inspect_file:
        try:
            t = sys.stdin.read() if args.inspect_file == "-" else clean_path(args.inspect_file).read_text(
                encoding="utf-8", errors="replace")
        except OSError as e:
            print(f"[ERROR] cannot read {args.inspect_file}: {e}", file=sys.stderr); return 1
        offline = load_inspect_json(t)
        if not offline:
            print("[ERROR] no JSON objects in --inspect-file", file=sys.stderr); return 1
        if not (args.images or args.containers):
            args.images = any(not is_container_obj(o) for o in offline)
            args.containers = any(is_container_obj(o) for o in offline)

    if args.all:
        args.daemon = args.images = args.containers = True

    def _read(pth: str) -> Optional[str]:
        if pth == "-":
            return sys.stdin.read()
        p = clean_path(pth)
        if not p.is_file():
            print(f"[ERROR] not a file: {p}", file=sys.stderr)
            return None
        return read_text(p)

    if args.daemon:
        scope.append("daemon"); ff += audit_daemon()
    for d in args.dockerfile or []:
        p = clean_path(d)
        if p.is_dir():
            files = discover(p)["dockerfile"]
            if not files:
                notes.append(f"no Dockerfiles in {p}")
            for f in files:
                txt = read_text(f)
                if txt is not None:
                    ff += lint_dockerfile(txt, str(f)); targets.append(str(f))
        else:
            txt = _read(d)
            if txt is None:
                return 1
            ff += lint_dockerfile(txt, "stdin" if d == "-" else str(p)); targets.append(str(p))
        if "dockerfile" not in scope:
            scope.append("dockerfile")
    for c in args.compose or []:
        p = clean_path(c)
        if p.is_dir():
            for f in discover(p)["compose"]:
                txt = read_text(f)
                if txt is not None:
                    ff += audit_compose(txt, str(f)); targets.append(str(f))
        else:
            txt = _read(c)
            if txt is None:
                return 1
            ff += audit_compose(txt, "stdin" if c == "-" else str(p)); targets.append(str(p))
        if "compose" not in scope:
            scope.append("compose")
    if args.images:
        scope.append("images")
        r, n = audit_images([o for o in offline if not is_container_obj(o)] if offline is not None else None)
        ff += r; notes += n
    if args.containers:
        scope.append("containers")
        r, n = audit_containers([o for o in offline if is_container_obj(o)] if offline is not None else None)
        ff += r; notes += n
    if args.path:
        p = clean_path(args.path)
        if not p.exists():
            print(f"[ERROR] path not found: {p}", file=sys.stderr); return 1
        scope.append("path"); r, _ = audit_path(p); ff += r; targets.append(str(p))
    if args.secrets:
        p = clean_path(args.secrets)
        if not p.exists():
            print(f"[ERROR] path not found: {p}", file=sys.stderr); return 1
        scope.append("secrets"); ff += secrets_only(p); targets.append(str(p))

    if not scope:
        parser.print_help()
        return 0

    rep = build_report(ff, scope, sorted(set(notes)), targets)
    if args.min_severity:
        rep["findings"] = [f for f in rep["findings"] if sev_at_least(f["severity"], args.min_severity)]
    if args.quiet:
        rep["findings"] = [f for f in rep["findings"] if f["severity"] != "pass"]

    if fmt != "txt" or args.output:
        rc = _emit(_FORMATS[fmt][0](rep), args.output)
    else:
        render_report(rep, verbose=not args.quiet, show_pass=not args.quiet)
        rc = 0
    if rc:
        return rc
    if args.fail_on:
        bad = [f for f in rep["findings"] if sev_at_least(f["severity"], args.fail_on)]
        if bad:
            print(f"[FAIL] {len(bad)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            return 2
    return 0
