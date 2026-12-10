from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .configuration import CONFIG

def run_cmd(cmd: List[str], timeout: Optional[float] = None,
            stdin_text: Optional[str] = None) -> Tuple[int, str, str]:
    """Run a command safely. Never raises; returns (rc, stdout, stderr).
    rc = 127 when the binary is missing, 124 on timeout."""
    t = float(timeout if timeout is not None else CONFIG.get("timeout", 15.0))
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=t,
                           input=stdin_text, errors="replace")
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", f"{cmd[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{cmd[0]}: timed out after {t:.0f}s"
    except PermissionError as e:
        return 126, "", f"{cmd[0]}: permission denied ({e})"
    except (OSError, ValueError) as e:
        return 1, "", f"{cmd[0]}: {e}"


def docker_bin() -> Optional[str]:
    b = str(CONFIG.get("docker_bin") or "docker")
    if os.path.isabs(b):
        return b if os.access(b, os.X_OK) else None
    return shutil.which(b)


_DOCKER_STATE: Dict[str, Any] = {}


def docker_available(refresh: bool = False) -> Tuple[bool, str]:
    """Return (usable, reason). Cached. Checks binary and daemon reachability."""
    if _DOCKER_STATE and not refresh:
        return _DOCKER_STATE["ok"], _DOCKER_STATE["why"]
    b = docker_bin()
    if not b:
        res = (False, "docker CLI not installed (static file audits still work)")
    else:
        rc, out, er = run_cmd([b, "version", "--format", "{{.Server.Version}}"],
                              timeout=min(10.0, float(CONFIG.get("timeout", 15.0))))
        if rc == 0 and out.strip():
            res = (True, f"docker server {out.strip()}")
        elif rc == 124:
            res = (False, "docker daemon did not answer (timeout)")
        else:
            msg = (er or out).strip().splitlines()
            reason = msg[-1] if msg else "daemon unreachable"
            if "permission denied" in reason.lower():
                reason = "permission denied on docker.sock (try sudo or docker group)"
            res = (False, reason[:160])
    _DOCKER_STATE.update(ok=res[0], why=res[1])
    return res


def read_text(path: Path, limit_kb: Optional[int] = None) -> Optional[str]:
    """Read a text file defensively; None if unreadable or too large/binary."""
    lim = int(limit_kb if limit_kb is not None else CONFIG.get("max_file_kb", 2048)) * 1024
    try:
        if not path.is_file():
            return None
        if path.stat().st_size > lim:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def mask(value: str) -> str:
    """Mask a secret value for display (keeps a short prefix)."""
    v = str(value)
    if not CONFIG.get("mask_secrets", True):
        return v
    if len(v) <= 6:
        return "*" * len(v)
    return v[:4] + "*" * min(12, len(v) - 4) + f"({len(v)} chars)"


def short(s: Any, n: int = 90) -> str:
    s = str(s).replace("\n", " ").strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"


def clean_path(s: str) -> Path:
    return Path(str(s).strip().strip("'\"")).expanduser()
