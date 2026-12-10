from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import sys
import textwrap
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from . import __author__, __website__
from .ansi_colour_system import C, color
from .configuration import CONFIG, _APP_DIR
from .finding_model import CATEGORIES, CIS
from .ui_primitives import err, info, ok, warn

def report_to_txt(rep: Dict[str, Any]) -> str:
    s = rep["summary"]
    L = [f"OContainer {rep['version']} — Container Security Report", "=" * 64,
         f"Generated : {rep['generated']}", f"Host      : {rep['host']}",
         f"Scope     : {', '.join(rep['scope'])}", f"Docker    : {rep.get('docker')}",
         f"Score     : {s['score']}/100  Grade {s['grade']}",
         "Counts    : " + "  ".join(f"{k}={v}" for k, v in s["counts"].items()), ""]
    for n in rep.get("notes", []):
        L.append(f"NOTE: {n}")
    cur = None
    for f in rep["findings"]:
        if f["target"] != cur:
            cur = f["target"]
            L += ["", f"## {CATEGORIES.get(f['category'], f['category'])} — {cur or 'host'}", "-" * 64]
        loc = f" (line {f['line']})" if f["line"] else ""
        cis = f" [CIS {f['cis']}]" if f["cis"] else ""
        L.append(f"[{f['severity'].upper():<8}] {f['title']}{loc}{cis}")
        if f["severity"] == "pass":
            continue
        if f["detail"]:
            L += ["    " + x for x in textwrap.wrap(f["detail"], 90)]
        if f["evidence"]:
            L.append(f"    evidence: {f['evidence']}")
        if f["fix"]:
            L += ["    fix: " + x for x in str(f["fix"]).splitlines()]
    L += ["", f"— OContainer by {__author__} · {__website__}"]
    return "\n".join(L) + "\n"


def report_to_md(rep: Dict[str, Any]) -> str:
    s = rep["summary"]
    esc = lambda x: str(x).replace("|", "\\|").replace("\n", " ")  # noqa: E731
    L = [f"# OContainer Report", "", f"*{rep['generated']} · host `{rep['host']}` · OContainer {rep['version']}*", "",
         f"**Score:** {s['score']}/100 — **Grade {s['grade']}**", "", "| Severity | Count |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in s["counts"].items()]
    L += ["", f"**Scope:** {', '.join(rep['scope'])}  ", f"**Docker:** {rep.get('docker')}", ""]
    for n in rep.get("notes", []):
        L.append(f"> ⚠ {n}")
    L += ["", "## Findings", "", "| Sev | CIS | Target | Line | Finding | Remediation |", "|---|---|---|---|---|---|"]
    for f in rep["findings"]:
        if f["severity"] == "pass":
            continue
        L.append(f"| {f['severity']} | {f['cis']} | `{esc(Path(f['target']).name or f['target'])}` | "
                 f"{f['line'] or ''} | {esc(f['title'])} | {esc(f['fix'])} |")
    passed = [f for f in rep["findings"] if f["severity"] == "pass"]
    if passed:
        L += ["", "## Passed checks", ""] + [f"- ✅ {esc(f['title'])}" for f in passed]
    cis_used = sorted({f["cis"] for f in rep["findings"] if f["cis"]}, key=lambda x: [int(p) for p in x.split(".")])
    if cis_used:
        L += ["", "## CIS Docker Benchmark references", ""] + [f"- **{c}** — {CIS.get(c, '')}" for c in cis_used]
    L += ["", "---", f"OContainer by {__author__} · {__website__}"]
    return "\n".join(L) + "\n"


def report_to_json(rep: Dict[str, Any]) -> str:
    return json.dumps(rep, indent=2, default=str)


def report_to_csv(rep: Dict[str, Any]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["severity", "category", "check", "cis", "cis_title", "target", "line", "title",
                 "detail", "evidence", "fix"])
    for f in rep["findings"]:
        wr.writerow([f["severity"], f["category"], f["check"], f["cis"], f["cis_title"], f["target"],
                     f["line"], f["title"], f["detail"], f["evidence"], f["fix"]])
    return buf.getvalue()


_FORMATS = {"txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
            "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv")}


def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)


def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False


def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")


def offer_export(rep: Dict[str, Any], label: str = "audit") -> None:
    """Format picker → save chooser → clipboard."""
    if not rep or not rep.get("findings"):
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() == "y":
        print()
        print(f"  {color('[1]', C.GREEN)}  TXT")
        print(f"  {color('[2]', C.GREEN)}  Markdown")
        print(f"  {color('[3]', C.GREEN)}  JSON")
        print(f"  {color('[4]', C.GREEN)}  CSV")
        fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
        key = {"1": "txt", "2": "md", "3": "json", "4": "csv"}.get(fmt, "txt")
        fn, ext = _FORMATS[key]
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", label)[:40] or "audit"
        offer_save(fn(rep), f"ocontainer-{safe}-{ts}{ext}", ask_first=False)
    offer_clipboard(report_to_txt(rep))
