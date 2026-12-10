from __future__ import annotations

import socket
from typing import Any, Dict, List, Optional

from . import __version__
from .ansi_colour_system import C
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK
from .generic_helpers import _DOCKER_STATE, docker_available
from .ui_primitives import stamp

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    res = []
    for f in findings:
        k = (f["category"], f["check"], f["target"], f["line"], f["title"], f["evidence"])
        if k in seen:
            continue
        seen.add(k)
        res.append(f)
    return res


def score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    penalty = 0
    for s in ("critical", "high", "medium", "low"):
        # diminishing returns per severity so one noisy file doesn't flatten the scale
        n = counts[s]
        p = _SEV_PENALTY[s]
        penalty += sum(p / (1 + 0.15 * i) for i in range(n))
    sc = max(0, int(round(100 - penalty)))
    if counts["critical"]:
        sc = min(sc, 49)
    grade = "A" if sc >= 90 else "B" if sc >= 80 else "C" if sc >= 65 else "D" if sc >= 50 else "E" if sc >= 30 else "F"
    by_cat: Dict[str, Dict[str, int]] = {}
    for f in findings:
        d = by_cat.setdefault(f["category"], {s: 0 for s in SEVERITIES})
        d[f["severity"]] += 1
    return {"score": sc, "grade": grade, "counts": counts, "by_category": by_cat}


def build_report(findings: List[Dict[str, Any]], scope: List[str], notes: Optional[List[str]] = None,
                 targets: Optional[List[str]] = None) -> Dict[str, Any]:
    ff = dedupe(findings)
    ff.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["category"], f["target"], f["line"]))
    return {
        "tool": "OContainer", "version": __version__, "generated": stamp(),
        "host": socket.gethostname(), "scope": scope, "targets": targets or [],
        "docker": docker_available()[1] if _DOCKER_STATE else "not checked",
        "notes": notes or [], "summary": score(ff), "findings": ff,
    }


def grade_color(g: str) -> str:
    return {"A": C.GREEN, "B": C.GREEN, "C": C.YELLOW, "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)
