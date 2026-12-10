from __future__ import annotations

from typing import Any, Dict, Optional

from .ansi_colour_system import C, color
from .configuration import CONFIG
from .finding_model import CATEGORIES, SEVERITIES, _SEV_COLOR, sev_label
from .generic_helpers import short
from .scoring_aggregation import grade_color
from .ui_primitives import info, ok, print_header, section, table, warn, wrap_print

def render_summary(rep: Dict[str, Any]) -> None:
    s = rep["summary"]
    section("Score")
    g = s["grade"]
    bar_w = 30
    filled = int(bar_w * s["score"] / 100)
    print(f"  │ {color('█' * filled, grade_color(g))}{color('░' * (bar_w - filled), C.DIM)}  "
          f"{color(str(s['score']) + '/100', C.BOLD)}   Grade {color(g, grade_color(g) + C.BOLD)}")
    c = s["counts"]
    print("  │ " + "  ".join(color(f"{k}:{c[k]}", _SEV_COLOR[k]) for k in SEVERITIES))
    if s["by_category"]:
        section("By category")
        rows = []
        for cat, d in s["by_category"].items():
            rows.append([CATEGORIES.get(cat, cat)] + [color(str(d[x]), _SEV_COLOR[x]) if d[x] else color("0", C.DIM)
                                                      for x in ("critical", "high", "medium", "low", "pass")])
        table(["Category", "Crit", "High", "Med", "Low", "Pass"], rows)


def render_findings(rep: Dict[str, Any], show_pass: Optional[bool] = None, verbose: bool = True) -> None:
    sp = CONFIG.get("show_pass", True) if show_pass is None else show_pass
    ff = [f for f in rep["findings"] if sp or f["severity"] != "pass"]
    if not ff:
        ok("No findings.")
        return
    cur_target = None
    for f in ff:
        if f["target"] != cur_target:
            cur_target = f["target"]
            section(f"{CATEGORIES.get(f['category'], f['category'])} — {cur_target or 'host'}")
        loc = color(f" L{f['line']}", C.DIM) if f["line"] else ""
        cis = color(f" [CIS {f['cis']}]", C.MAGENTA) if f["cis"] else ""
        print(f"  │ {sev_label(f['severity'])} {color(f['title'], C.WHITE)}{loc}{cis}")
        if not verbose or f["severity"] == "pass":
            continue
        if f["detail"]:
            wrap_print(f["detail"], indent=6)
        if f["evidence"]:
            print("      " + color("evidence: ", C.DIM) + color(short(f["evidence"], 100), C.CYAN))
        if f["fix"]:
            for i, ln in enumerate(str(f["fix"]).splitlines()):
                print("      " + color("fix → " if i == 0 else "      ", C.GREEN) + color(ln, C.GREEN))


def render_report(rep: Dict[str, Any], verbose: bool = True, show_pass: Optional[bool] = None) -> None:
    print_header(f"OContainer report — {', '.join(rep['scope'])}")
    info(f"Generated {rep['generated']} on {rep['host']}")
    if rep.get("docker") and rep["docker"] != "not checked":
        info(f"Docker: {rep['docker']}")
    for n in rep.get("notes", []):
        warn(n)
    render_findings(rep, show_pass, verbose)
    render_summary(rep)
    top = [f for f in rep["findings"] if f["severity"] in ("critical", "high")][:7]
    if top:
        section("Top priority fixes")
        for i, f in enumerate(top, 1):
            print(f"  │ {i}. {sev_label(f['severity'])} {short(f['title'], 70)}")
