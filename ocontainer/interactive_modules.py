from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __author__, __version__, __website__
from .ansi_colour_system import C, color
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .export import offer_export
from .finding_model import CIS, _SEV_PENALTY, sev_label
from .generic_helpers import _DOCKER_STATE, clean_path, docker_available, read_text
from .rendering import render_report
from .scoring_aggregation import build_report
from .secret_patterns_shared_by_every_module import HARDENED_DAEMON_JSON, audit_compose, audit_containers, audit_daemon, audit_images, audit_path, discover, lint_dockerfile, load_inspect_json, secrets_only
from .ui_primitives import ask, err, hint, info, ok, print_header, progress_bar, section, table, warn

def _ask_path(prompt: str, default: str = "") -> Optional[Path]:
    v = ask(prompt, default)
    if not v:
        err("No path entered."); return None
    p = clean_path(v)
    if not p.exists():
        err(f"Not found: {p}"); return None
    return p


def _finish(rep: Dict[str, Any], label: str) -> None:
    render_report(rep)
    offer_export(rep, label)


def module_daemon() -> None:
    print_header("Docker Daemon Exposure")
    info("Checking docker.sock, TCP API listeners, daemon.json, docker info, auditd …")
    if os.geteuid() != 0 if hasattr(os, "geteuid") else False:
        hint("Not running as root — some files (daemon.json, audit rules) may be unreadable.")
    ff = audit_daemon()
    _finish(build_report(ff, ["daemon"]), "daemon")


def module_dockerfile() -> None:
    print_header("Dockerfile Linter")
    hint("Enter a Dockerfile path, or a directory to lint every Dockerfile in it.")
    p = _ask_path("Dockerfile / directory", "Dockerfile" if Path("Dockerfile").exists() else "")
    if not p:
        return
    files = [p] if p.is_file() else discover(p)["dockerfile"]
    if not files:
        warn("No Dockerfiles found."); return
    ff: List[Dict[str, Any]] = []
    for i, f in enumerate(files, 1):
        print(progress_bar(i, len(files), label=f.name), end="\r")
        txt = read_text(f)
        if txt is None:
            err(f"Cannot read {f}"); continue
        ff.extend(lint_dockerfile(txt, str(f)))
    print()
    _finish(build_report(ff, ["dockerfile"], targets=[str(x) for x in files]), "dockerfile")


def module_compose() -> None:
    print_header("Docker Compose Auditor")
    default = next((g for g in ("docker-compose.yml", "compose.yaml", "compose.yml", "docker-compose.yaml")
                    if Path(g).exists()), "")
    p = _ask_path("Compose file / directory", default)
    if not p:
        return
    files = [p] if p.is_file() else discover(p)["compose"]
    if not files:
        warn("No compose files found."); return
    ff: List[Dict[str, Any]] = []
    for f in files:
        txt = read_text(f)
        if txt is None:
            err(f"Cannot read {f}"); continue
        ff.extend(audit_compose(txt, str(f)))
    _finish(build_report(ff, ["compose"], targets=[str(x) for x in files]), "compose")


def _load_inspect_interactive(kind: str) -> Optional[List[Dict[str, Any]]]:
    usable, why = docker_available()
    print(f"  {color('[1]', C.GREEN)}  Live — query local Docker " + color(f"({why})", C.DIM))
    print(f"  {color('[2]', C.GREEN)}  Offline — `docker inspect` JSON file")
    print(f"  {color('[3]', C.GREEN)}  Offline — paste JSON (end with an empty line + Ctrl-D / 'END')")
    ch = ask("Source", "1" if usable else "2")
    if ch == "1":
        if not usable:
            err(why); return None
        return None  # signals live
    if ch == "2":
        p = _ask_path(f"{kind} inspect JSON file")
        if not p:
            return []
        objs = load_inspect_json(read_text(p, 20480) or "")
    else:
        info("Paste JSON now:")
        buf = []
        try:
            while True:
                ln = input()
                if ln.strip() == "END":
                    break
                buf.append(ln)
        except EOFError:
            pass
        objs = load_inspect_json("\n".join(buf))
    if not objs:
        err("No JSON objects recognised.")
    return objs


def module_images() -> None:
    print_header("Image Inspection")
    objs = _load_inspect_interactive("image")
    if objs == []:
        return
    ff, notes = audit_images(objs)
    _finish(build_report(ff, ["images"], notes), "images")


def module_containers() -> None:
    print_header("Running Containers")
    objs = _load_inspect_interactive("container")
    if objs == []:
        return
    ff, notes = audit_containers(objs)
    _finish(build_report(ff, ["containers"], notes), "containers")


def module_secrets() -> None:
    print_header("Secrets Scan")
    p = _ask_path("Directory / file to scan", str(Path.cwd()))
    if not p:
        return
    ff = secrets_only(p)
    _finish(build_report(ff, ["secrets"], targets=[str(p)]), "secrets")


def module_path() -> None:
    print_header("Project Auto-Discovery Audit")
    p = _ask_path("Project directory", str(Path.cwd()))
    if not p:
        return
    ff, found = audit_path(p)
    section("Discovered")
    for k, v in found.items():
        if v:
            print(f"  │ {k:<10} {color(str(len(v)), C.CYAN)}  " + color(", ".join(x.name for x in v[:6]), C.DIM))
    _finish(build_report(ff, ["path"], targets=[str(p)]), Path(p).name or "path")


def module_full() -> None:
    print_header("Full Audit (host + project)")
    p = ask("Project directory to include (blank = skip)", "")
    ff: List[Dict[str, Any]] = []
    notes: List[str] = []
    steps = ["daemon", "images", "containers"] + (["path"] if p else [])
    for i, s in enumerate(steps, 1):
        print(progress_bar(i - 1, len(steps), label=s))
        if s == "daemon":
            ff += audit_daemon()
        elif s == "images":
            r, n = audit_images(); ff += r; notes += n
        elif s == "containers":
            r, n = audit_containers(); ff += r; notes += n
        else:
            pp = clean_path(p)
            if pp.exists():
                ff += audit_path(pp)[0]
            else:
                notes.append(f"path not found: {pp}")
    _finish(build_report(ff, steps, sorted(set(notes))), "full")


def module_cis() -> None:
    print_header("CIS Docker Benchmark — controls checked")
    rows = [[color(k, C.MAGENTA), v] for k, v in sorted(CIS.items(), key=lambda kv: [int(x) for x in kv[0].split(".")])]
    table(["Control", "Title"], rows, max_col=90)
    print()
    section("Hardened daemon.json template")
    for ln in json.dumps(HARDENED_DAEMON_JSON, indent=2).splitlines():
        print("  │ " + color(ln, C.GREEN))
    hint("Review userns-remap impact on existing volumes before applying.")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<14} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 1 <= nv <= 300:
                        raise ValueError("timeout must be 1–300s")
                elif isinstance(cur, int):
                    nv = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
            if k == "docker_bin":
                _DOCKER_STATE.clear()
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_about() -> None:
    print_header("About OContainer")
    print()
    info(f"Version : {__version__} ")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Docker  : {docker_available()[1]}")
    print()
    section("Scoring model")
    for s in ("critical", "high", "medium", "low"):
        print(f"  │ {sev_label(s)} −{_SEV_PENALTY[s]} each (diminishing)")
    print()
    hint("Any critical finding caps the score at 49 (grade E or worse).")
    hint("OContainer is read-only: it never starts, stops or modifies containers.")
    hint("Static audits (Dockerfile / compose / .env) work without Docker installed.")
