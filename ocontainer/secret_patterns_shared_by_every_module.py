from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .configuration import CONFIG
from .finding_model import finding
from .generic_helpers import docker_available, docker_bin, human_size, mask, read_text, run_cmd, short

SECRET_PATTERNS: List[Tuple[str, str, str]] = [
    ("aws_access_key",   r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b",               "critical"),
    ("aws_secret_key",   r"(?i)aws.{0,20}?secret.{0,20}?['\"=: ]\s*['\"]?([A-Za-z0-9/+=]{40})\b", "critical"),
    ("github_token",     r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b",                           "critical"),
    ("github_fine",      r"\bgithub_pat_[A-Za-z0-9_]{60,100}\b",                          "critical"),
    ("gitlab_token",     r"\bglpat-[A-Za-z0-9_\-]{20}\b",                                 "critical"),
    ("slack_token",      r"\bxox[abposr]-[A-Za-z0-9\-]{10,72}\b",                         "high"),
    ("slack_webhook",    r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+", "high"),
    ("stripe_key",       r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,99}\b",                        "critical"),
    ("google_api_key",   r"\bAIza[0-9A-Za-z_\-]{35}\b",                                   "high"),
    ("gcp_sa_key",       r"\"type\"\s*:\s*\"service_account\"",                           "critical"),
    ("azure_storage",    r"DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}", "critical"),
    ("private_key",      r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----", "critical"),
    ("jwt",              r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b", "high"),
    ("npm_token",        r"\bnpm_[A-Za-z0-9]{36}\b",                                      "high"),
    ("pypi_token",       r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}\b",                  "high"),
    ("docker_hub_pat",   r"\bdckr_pat_[A-Za-z0-9_\-]{20,}\b",                             "high"),
    ("sendgrid_key",     r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b",               "high"),
    ("twilio_key",       r"\bSK[0-9a-fA-F]{32}\b",                                        "medium"),
    ("openai_key",       r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b",                         "high"),
    ("db_url_password",  r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:([^\s@/]{3,})@", "high"),
    ("basic_auth_url",   r"https?://[^\s:/@]+:([^\s@/]{3,})@[A-Za-z0-9.\-]+",             "medium"),
]


_SECRET_RE = [(n, re.compile(p), s) for n, p, s in SECRET_PATTERNS]


SECRET_NAME_RE = re.compile(
    r"(?i)(?:^|_|-)(pass(?:wd|word)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|auth|credential|creds?|signing[_-]?key|"
    r"encryption[_-]?key|session[_-]?key|jwt|bearer|dsn|connection[_-]?string)(?:$|_|-)")


_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*(?::?-[^}]*)?\}?|<[^>]*>|x{3,}|\*{3,}|changeme|change_me|"
    r"replace_?me|your[_-].*|example|dummy|test|none|null|false|true|todo|tbd|"
    r"/run/secrets/.*|/var/run/secrets/.*|file:.*)$")


def looks_like_placeholder(value: str) -> bool:
    v = str(value).strip().strip("'\"")
    return (not v) or bool(_PLACEHOLDER_RE.match(v))


def secret_name(name: str) -> bool:
    n = str(name).strip()
    if not n:
        return False
    # *_FILE variables point at a secret file — that's the recommended pattern.
    if re.search(r"(?i)_FILE$", n) or re.search(r"(?i)(?:^|_)(PATH|DIR|URL_?PATH|HOST|PORT|USER(?:NAME)?)$", n):
        return False
    return bool(SECRET_NAME_RE.search(n))


def scan_text_secrets(text: str, target: str, category: str = "secrets",
                      cis: str = "4.10") -> List[Dict[str, Any]]:
    """Regex sweep of arbitrary text for well-known credential formats."""
    out: List[Dict[str, Any]] = []
    seen: set = set()
    for ln_no, ln in enumerate(str(text).splitlines(), 1):
        if len(ln) > 4000:
            ln = ln[:4000]
        for name, rx, sev in _SECRET_RE:
            for m in rx.finditer(ln):
                val = m.group(1) if m.groups() and m.group(1) else m.group(0)
                if looks_like_placeholder(val):
                    continue
                key = (name, val)
                if key in seen:
                    continue
                seen.add(key)
                out.append(finding(
                    category, f"secret.{name}", sev, f"Possible {name.replace('_', ' ')} detected",
                    f"A value matching the {name} pattern was found in {Path(target).name or target}.",
                    "Remove the credential, rotate it immediately, and inject it at runtime "
                    "via Docker/Compose secrets or a secret manager.",
                    evidence=mask(val), cis=cis, target=target, line=ln_no))
    return out


def check_kv_secret(key: str, value: str, category: str, target: str, line: int,
                    context: str, cis: str = "4.10") -> List[Dict[str, Any]]:
    """Flag KEY=VALUE pairs where the key name suggests a secret and a literal is set."""
    out: List[Dict[str, Any]] = []
    v = str(value).strip().strip("'\"")
    if secret_name(key) and not looks_like_placeholder(v) and len(v) >= 3:
        out.append(finding(
            category, f"{category}.secret_var", "high",
            f"Secret-like {context} '{key}' has a hard-coded value",
            f"{context} values are stored in image metadata / config and are visible "
            "to anyone who can run `docker inspect` or `docker history`.",
            "Use BuildKit secrets (RUN --mount=type=secret), Docker/Compose secrets, "
            "or a *_FILE variable that points to /run/secrets/…",
            evidence=f"{key}={mask(v)}", cis=cis, target=target, line=line))
    for f in scan_text_secrets(v, target, category, cis):
        f["line"] = line
        out.append(f)
    return out


_DOCKER_TCP_PORTS = {2375: "plain-text Docker API", 2376: "TLS Docker API", 2377: "Swarm management"}


def _owner_names(st: os.stat_result) -> Tuple[str, str]:
    try:
        import pwd, grp  # noqa: E401 — POSIX only
        try:
            u = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            u = str(st.st_uid)
        try:
            g = grp.getgrgid(st.st_gid).gr_name
        except KeyError:
            g = str(st.st_gid)
        return u, g
    except ImportError:
        return str(st.st_uid), str(st.st_gid)


def _docker_group_members() -> List[str]:
    try:
        import grp
        return list(grp.getgrnam("docker").gr_mem)
    except (ImportError, KeyError):
        return []


def check_socket(path: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    p = Path(path)
    tgt = str(p)
    try:
        st = p.stat()
    except FileNotFoundError:
        out.append(finding("daemon", "socket.absent", "info", "Docker socket not present",
                           f"{tgt} does not exist — Docker may not be installed, may be rootless, "
                           "or uses a different socket path.", target=tgt))
        return out
    except OSError as e:
        out.append(finding("daemon", "socket.unreadable", "info",
                           "Cannot stat Docker socket", str(e), target=tgt))
        return out
    if not stat.S_ISSOCK(st.st_mode):
        out.append(finding("daemon", "socket.not_socket", "medium", "docker.sock path is not a socket",
                           f"{tgt} exists but is not a UNIX socket (mode {oct(st.st_mode)}).",
                           "Investigate — something may be shadowing the real socket.", target=tgt))
        return out
    mode = stat.S_IMODE(st.st_mode)
    user, group = _owner_names(st)
    ev = f"{oct(mode)} {user}:{group}"
    if mode & stat.S_IWOTH or mode & stat.S_IROTH:
        out.append(finding("daemon", "socket.world", "critical", "Docker socket is accessible by all users",
                           "Any local user can talk to the Docker API — that is equivalent to root "
                           "on the host (e.g. `docker run -v /:/host --privileged`).",
                           f"chmod 660 {tgt}  (and fix the systemd socket unit SocketMode=0660)",
                           evidence=ev, cis="3.16", target=tgt))
    elif mode & ~0o660:
        out.append(finding("daemon", "socket.perms", "medium", "Docker socket permissions looser than 660",
                           "Unexpected permission bits are set on the Docker socket.",
                           f"chmod 660 {tgt}", evidence=ev, cis="3.16", target=tgt))
    else:
        out.append(finding("daemon", "socket.perms", "pass",
                           "Docker socket permissions are 660 or stricter", evidence=ev,
                           cis="3.16", target=tgt))
    if user != "root" or group not in ("docker", "root"):
        out.append(finding("daemon", "socket.owner", "medium", "Docker socket ownership is not root:docker",
                           f"Owner is {user}:{group}.", f"chown root:docker {tgt}",
                           evidence=ev, cis="3.15", target=tgt))
    else:
        out.append(finding("daemon", "socket.owner", "pass",
                           f"Docker socket owned by {user}:{group}", cis="3.15", target=tgt))
    members = _docker_group_members()
    if members:
        out.append(finding("daemon", "socket.group_members", "info",
                           f"{len(members)} user(s) in the 'docker' group",
                           "Membership of the docker group grants root-equivalent access. "
                           "Review: " + ", ".join(members[:15]),
                           "Remove users who do not need it; prefer rootless Docker.",
                           evidence=", ".join(members[:15]), cis="3.15", target="group:docker"))
    return out


def _proc_listeners() -> List[Tuple[str, int]]:
    """Parse /proc/net/tcp{,6} for LISTEN sockets → [(addr, port)]."""
    res: List[Tuple[str, int]] = []
    for fn, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            with open(fn, "r", encoding="ascii", errors="replace") as fh:
                next(fh, None)
                for ln in fh:
                    parts = ln.split()
                    if len(parts) < 4 or parts[3] != "0A":
                        continue
                    addr_hex, port_hex = parts[1].split(":")
                    port = int(port_hex, 16)
                    if v6:
                        addr = "::" if set(addr_hex) == {"0"} else (
                            "::1" if addr_hex.endswith("01000000") and addr_hex.startswith("0000") else "ipv6")
                    else:
                        b = bytes.fromhex(addr_hex)[::-1]
                        addr = ".".join(str(x) for x in b)
                    res.append((addr, port))
        except (OSError, ValueError):
            continue
    return res


def _ss_listeners() -> List[Tuple[str, int]]:
    if not shutil.which("ss"):
        return []
    rc, out, _ = run_cmd(["ss", "-Hltn"], timeout=8)
    if rc != 0:
        return []
    res: List[Tuple[str, int]] = []
    for ln in out.splitlines():
        cols = ln.split()
        if len(cols) < 4:
            continue
        local = cols[3]
        m = re.match(r"^\[?(.*?)\]?(?:%\S+)?:(\d+|\*)$", local)
        if m and m.group(2).isdigit():
            res.append((m.group(1) or "*", int(m.group(2))))
    return res


def check_tcp_api() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    listeners = _ss_listeners() or _proc_listeners()
    if not listeners:
        out.append(finding("daemon", "tcp.unknown", "info", "Could not enumerate listening TCP sockets",
                           "Neither `ss` nor /proc/net/tcp was readable."))
        return out
    hits = [(a, p) for a, p in listeners if p in _DOCKER_TCP_PORTS]
    if not hits:
        out.append(finding("daemon", "tcp.none", "pass",
                           "Docker API is not listening on TCP 2375/2376/2377", cis="2.7"))
        return out
    for addr, port in sorted(set(hits)):
        local = addr in ("127.0.0.1", "::1", "localhost") or addr.startswith("127.")
        if port == 2375:
            sev = "high" if local else "critical"
            out.append(finding("daemon", "tcp.2375", sev,
                               f"Unencrypted Docker API listening on {addr}:{port}",
                               "Port 2375 serves the Docker API without TLS or authentication. "
                               + ("Bound to loopback, but any local process can still own the host."
                                  if local else "Anyone who can reach it gets root on this host."),
                               "Remove tcp://…:2375 from dockerd -H / daemon.json 'hosts'; use the "
                               "UNIX socket or SSH (DOCKER_HOST=ssh://), or 2376 with tlsverify.",
                               evidence=f"{addr}:{port}", cis="2.7", target=f"{addr}:{port}"))
        elif port == 2376:
            out.append(finding("daemon", "tcp.2376", "medium" if not local else "low",
                               f"TLS Docker API listening on {addr}:{port}",
                               "Ensure --tlsverify with client-certificate authentication is "
                               "enforced (see daemon.json check) and firewall the port.",
                               "Set tls, tlsverify, tlscacert, tlscert, tlskey in daemon.json.",
                               evidence=f"{addr}:{port}", cis="2.7", target=f"{addr}:{port}"))
        else:
            out.append(finding("daemon", "tcp.2377", "low", f"Swarm manager port open on {addr}:{port}",
                               "Swarm management traffic is mutual-TLS, but should be firewalled "
                               "to cluster nodes only.", "Restrict 2377/tcp to manager/worker IPs.",
                               evidence=f"{addr}:{port}", target=f"{addr}:{port}"))
    return out


def _dockerd_cmdline() -> str:
    """Best-effort read of the running dockerd command line from /proc."""
    try:
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as fh:
                    raw = fh.read(8192)
            except OSError:
                continue
            parts = [x.decode("utf-8", "replace") for x in raw.split(b"\x00") if x]
            if parts and os.path.basename(parts[0]) == "dockerd":
                return " ".join(parts)
    except OSError:
        pass
    return ""


def analyze_daemon_json(data: Dict[str, Any], target: str, cmdline: str = "") -> List[Dict[str, Any]]:
    """Review daemon.json settings (dict) — usable offline too."""
    out: List[Dict[str, Any]] = []

    def opt(key: str, flag: str) -> Any:
        if key in data:
            return data[key]
        if flag and flag in cmdline:
            m = re.search(re.escape(flag) + r"(?:=|\s+)(\S+)", cmdline)
            return m.group(1) if m else True
        return None

    def truthy(v: Any) -> bool:
        return v is True or str(v).lower() in ("true", "1", "yes")

    icc = opt("icc", "--icc")
    if icc is None or truthy(icc):
        out.append(finding("daemon", "daemon.icc", "medium",
                           "Inter-container communication (icc) is enabled",
                           "All containers on the default bridge can talk to each other freely.",
                           '"icc": false  in daemon.json (use user-defined networks for links).',
                           evidence=f"icc={icc if icc is not None else 'default(true)'}", cis="2.2", target=target))
    else:
        out.append(finding("daemon", "daemon.icc", "pass", "icc disabled on default bridge",
                           cis="2.2", target=target))

    uns = opt("userns-remap", "--userns-remap")
    if not uns:
        out.append(finding("daemon", "daemon.userns", "medium", "User namespace remapping is not enabled",
                           "Root inside a container maps to root on the host.",
                           '"userns-remap": "default"  (or run Docker rootless).',
                           cis="2.9", target=target))
    else:
        out.append(finding("daemon", "daemon.userns", "pass", f"userns-remap = {uns}",
                           cis="2.9", target=target))

    lr = opt("live-restore", "--live-restore")
    if not truthy(lr):
        out.append(finding("daemon", "daemon.live_restore", "low", "live-restore is not enabled",
                           "Containers stop when the daemon restarts/upgrades.",
                           '"live-restore": true', cis="2.13", target=target))
    else:
        out.append(finding("daemon", "daemon.live_restore", "pass", "live-restore enabled",
                           cis="2.13", target=target))

    nnp = opt("no-new-privileges", "--no-new-privileges")
    if not truthy(nnp):
        out.append(finding("daemon", "daemon.nnp", "medium",
                           "no-new-privileges is not enforced daemon-wide",
                           "Processes in containers can gain privileges via setuid binaries.",
                           '"no-new-privileges": true', cis="2.17", target=target))
    else:
        out.append(finding("daemon", "daemon.nnp", "pass", "no-new-privileges enforced",
                           cis="2.17", target=target))

    ld = opt("log-driver", "--log-driver")
    if not ld or str(ld) in ("json-file", "local", "none"):
        sev = "medium" if str(ld) == "none" else "low"
        out.append(finding("daemon", "daemon.logging", sev,
                           f"No centralized logging (log-driver = {ld or 'json-file (default)'})",
                           "Logs stay on the host only; with 'none' they are discarded.",
                           '"log-driver": "syslog" | "journald" | "fluentd" | "gelf" (+ log-opts '
                           "max-size/max-file when using json-file).",
                           cis="2.12", target=target))
    else:
        out.append(finding("daemon", "daemon.logging", "pass", f"log-driver = {ld}",
                           cis="2.12", target=target))
    lopts = data.get("log-opts") if isinstance(data.get("log-opts"), dict) else {}
    if (not ld or str(ld) == "json-file") and not lopts.get("max-size"):
        out.append(finding("daemon", "daemon.log_rotation", "low", "json-file logs are not size-limited",
                           "Unbounded container logs can fill the disk (DoS).",
                           '"log-opts": {"max-size": "10m", "max-file": "3"}', target=target))

    lvl = opt("log-level", "--log-level")
    if lvl and str(lvl).lower() not in ("info",):
        out.append(finding("daemon", "daemon.log_level", "low" if str(lvl).lower() == "debug" else "info",
                           f"Daemon log-level is '{lvl}'",
                           "CIS recommends 'info' — debug is noisy and may leak data; "
                           "warn/error lose audit detail.",
                           '"log-level": "info"', cis="2.3", target=target))

    ins = data.get("insecure-registries")
    if not ins and "--insecure-registry" in cmdline:
        ins = re.findall(r"--insecure-registry(?:=|\s+)(\S+)", cmdline)
    if ins:
        lst = ins if isinstance(ins, list) else [ins]
        out.append(finding("daemon", "daemon.insecure_registries", "high",
                           f"{len(lst)} insecure registr{'y' if len(lst) == 1 else 'ies'} configured",
                           "Image pulls from these registries are not TLS-verified — images "
                           "can be tampered in transit.",
                           "Remove 'insecure-registries' and give each registry a valid TLS cert.",
                           evidence=short(", ".join(str(x) for x in lst)), cis="2.5", target=target))
    else:
        out.append(finding("daemon", "daemon.insecure_registries", "pass",
                           "No insecure registries configured", cis="2.5", target=target))

    sd = opt("storage-driver", "--storage-driver")
    if sd and str(sd) in ("aufs", "devicemapper"):
        out.append(finding("daemon", "daemon.storage", "medium", f"Deprecated storage driver '{sd}'",
                           "aufs/devicemapper are deprecated and have known issues.",
                           '"storage-driver": "overlay2"', cis="2.6", target=target))

    up = opt("userland-proxy", "--userland-proxy")
    if up is None or truthy(up):
        out.append(finding("daemon", "daemon.userland_proxy", "low", "Userland proxy is enabled",
                           "docker-proxy adds attack surface; hairpin NAT via iptables is preferred.",
                           '"userland-proxy": false', cis="2.14", target=target))

    if truthy(opt("experimental", "--experimental")):
        out.append(finding("daemon", "daemon.experimental", "low", "Experimental features are enabled",
                           "Experimental code paths are not intended for production.",
                           '"experimental": false', cis="2.16", target=target))

    hosts = data.get("hosts") or []
    if isinstance(hosts, str):
        hosts = [hosts]
    hosts = list(hosts) + re.findall(r"(?:-H|--host)(?:=|\s+)(tcp://\S+)", cmdline)
    tcp_hosts = [h for h in hosts if str(h).startswith("tcp://")]
    tlsv = truthy(opt("tlsverify", "--tlsverify"))
    for h in tcp_hosts:
        if not tlsv:
            out.append(finding("daemon", "daemon.tcp_no_tls", "critical",
                               f"Daemon exposes {h} without tlsverify",
                               "The remote Docker API accepts unauthenticated clients.",
                               "Set tlsverify/tlscacert/tlscert/tlskey or remove the tcp host.",
                               evidence=str(h), cis="2.7", target=target))
        else:
            out.append(finding("daemon", "daemon.tcp_tls", "pass",
                               f"{h} protected by tlsverify", cis="2.7", target=target))

    if data.get("default-ulimits") is None:
        out.append(finding("daemon", "daemon.ulimits", "info", "No default-ulimits set",
                           "Per-container ulimits are left at host defaults.",
                           '"default-ulimits": {"nofile": {"Name": "nofile", "Hard": 64000, "Soft": 64000}}',
                           target=target))
    if data.get("seccomp-profile") in ("unconfined",):
        out.append(finding("daemon", "daemon.seccomp", "high",
                           "Default seccomp profile disabled daemon-wide",
                           "All containers run without syscall filtering.",
                           "Remove 'seccomp-profile: unconfined'.", cis="5.21", target=target))
    if truthy(data.get("selinux-enabled")):
        out.append(finding("daemon", "daemon.selinux", "pass", "SELinux support enabled",
                           cis="5.2", target=target))
    return out


def check_daemon_json(path: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    p = Path(path)
    cmdline = _dockerd_cmdline()
    data: Dict[str, Any] = {}
    if p.exists():
        try:
            st = p.stat()
            mode = stat.S_IMODE(st.st_mode)
            user, group = _owner_names(st)
            if mode & 0o022:
                out.append(finding("daemon", "daemon_json.perms", "high",
                                   "daemon.json is writable by group/others",
                                   "Whoever can write it controls daemon configuration.",
                                   f"chmod 644 {p}", evidence=oct(mode), cis="3.18", target=str(p)))
            else:
                out.append(finding("daemon", "daemon_json.perms", "pass",
                                   f"daemon.json permissions {oct(mode)}", cis="3.18", target=str(p)))
            if user != "root":
                out.append(finding("daemon", "daemon_json.owner", "medium",
                                   "daemon.json is not owned by root",
                                   f"Owner is {user}:{group}.", f"chown root:root {p}",
                                   cis="3.17", target=str(p)))
        except OSError:
            pass
        txt = read_text(p, 512)
        if txt is None:
            out.append(finding("daemon", "daemon_json.unreadable", "info",
                               "daemon.json exists but is not readable",
                               "Re-run with sudo for a full daemon configuration review.",
                               target=str(p)))
            if not cmdline:
                return out
        else:
            try:
                parsed = json.loads(txt) if txt.strip() else {}
                data = parsed if isinstance(parsed, dict) else {}
            except ValueError as e:
                out.append(finding("daemon", "daemon_json.invalid", "high", "daemon.json is not valid JSON",
                                   f"dockerd will refuse to start: {e}",
                                   "Fix the JSON syntax (python3 -m json.tool daemon.json).",
                                   target=str(p)))
                return out
    else:
        out.append(finding("daemon", "daemon_json.absent", "info",
                           "No daemon.json found — Docker defaults in effect",
                           f"{p} does not exist; defaults are insecure for several CIS controls.",
                           f"Create {p} with hardened settings (see remediation below).",
                           target=str(p)))
        if not cmdline and not docker_bin():
            return out
    out.extend(analyze_daemon_json(data, str(p), cmdline))
    return out


def check_docker_info() -> List[Dict[str, Any]]:
    """Live `docker info` checks when the daemon is reachable."""
    out: List[Dict[str, Any]] = []
    usable, why = docker_available()
    if not usable:
        out.append(finding("daemon", "docker.unavailable", "info", "Live Docker checks skipped", why))
        return out
    rc, txt, er = run_cmd([docker_bin() or "docker", "info", "--format", "{{json .}}"])
    if rc != 0:
        out.append(finding("daemon", "docker.info_failed", "info",
                           "`docker info` failed", short(er or txt, 160)))
        return out
    try:
        d = json.loads(txt)
    except ValueError:
        return out
    sec = [str(x) for x in (d.get("SecurityOptions") or [])]
    secs = " ".join(sec)
    if "rootless" in secs:
        out.append(finding("daemon", "docker.rootless", "pass", "Docker runs in rootless mode",
                           cis="2.1"))
    else:
        out.append(finding("daemon", "docker.rootful", "info", "Docker daemon runs as root",
                           "Rootless mode greatly limits the impact of a container escape.",
                           "See https://docs.docker.com/engine/security/rootless/", cis="2.1"))
    if "name=userns" in secs:
        out.append(finding("daemon", "docker.userns_active", "pass", "User namespaces active",
                           cis="2.9"))
    if "seccomp" not in secs:
        out.append(finding("daemon", "docker.no_seccomp", "high", "Daemon reports no seccomp support",
                           "Containers run without syscall filtering.",
                           "Use a kernel/build with seccomp enabled.", cis="5.21"))
    if not any(x in secs for x in ("apparmor", "selinux")):
        out.append(finding("daemon", "docker.no_lsm", "medium",
                           "Neither AppArmor nor SELinux is active for Docker",
                           "Mandatory access control adds an important layer against escapes.",
                           "Enable AppArmor (Debian/Ubuntu) or SELinux (RHEL/Fedora).", cis="5.1"))
    if d.get("ExperimentalBuild"):
        out.append(finding("daemon", "docker.experimental", "low",
                           "Experimental build enabled", cis="2.16"))
    sv = str(d.get("ServerVersion") or "")
    m = re.match(r"(\d+)\.", sv)
    if m and int(m.group(1)) < 24:
        out.append(finding("daemon", "docker.old_version", "medium", f"Docker Engine {sv} is outdated",
                           "Older engines miss security fixes (runc / BuildKit CVEs).",
                           "Upgrade Docker Engine to a supported release.", evidence=sv))
    elif sv:
        out.append(finding("daemon", "docker.version", "info", f"Docker Engine {sv}",
                           evidence=f"{d.get('OperatingSystem', '')} / {d.get('KernelVersion', '')}"))
    if d.get("DockerRootDir"):
        root = str(d["DockerRootDir"])
        mp = _mount_point(root)
        if mp == "/":
            out.append(finding("daemon", "docker.partition", "low", f"{root} is on the root filesystem",
                               "A runaway container can fill / and take down the host.",
                               f"Mount {root} on a dedicated partition / LV.", cis="1.1.1"))
    return out


def _mount_point(path: str) -> str:
    try:
        p = os.path.realpath(path)
        while not os.path.ismount(p):
            p = os.path.dirname(p)
        return p
    except OSError:
        return ""


def check_audit_rules() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    texts: List[str] = []
    for d in ("/etc/audit/rules.d",):
        try:
            for f in Path(d).glob("*.rules"):
                t = read_text(f, 256)
                if t:
                    texts.append(t)
        except OSError:
            pass
    t = read_text(Path("/etc/audit/audit.rules"), 256)
    if t:
        texts.append(t)
    if not texts:
        out.append(finding("daemon", "audit.unknown", "info", "auditd rules not readable / not installed",
                           "Cannot verify CIS 1.1.x auditing controls.", cis="1.1.3"))
        return out
    blob = "\n".join(texts)
    for path, cid in (("/usr/bin/dockerd", "1.1.3"), ("/var/run/docker.sock", "1.1.18"),
                      ("/etc/docker", "1.1.3"), ("/var/lib/docker", "1.1.3")):
        if path in blob:
            out.append(finding("daemon", "audit.rule", "pass", f"audit rule present for {path}", cis=cid))
        else:
            out.append(finding("daemon", "audit.rule_missing", "low", f"No audit rule for {path}",
                               "Docker activity on this path is not recorded by auditd.",
                               f"echo '-w {path} -k docker' >> /etc/audit/rules.d/docker.rules",
                               cis=cid, target=path))
    return out


def audit_daemon() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    out += check_socket(str(CONFIG.get("docker_socket") or "/var/run/docker.sock"))
    out += check_tcp_api()
    out += check_daemon_json(str(CONFIG.get("daemon_json") or "/etc/docker/daemon.json"))
    out += check_docker_info()
    out += check_audit_rules()
    env_host = os.environ.get("DOCKER_HOST", "")
    if env_host.startswith("tcp://") and os.environ.get("DOCKER_TLS_VERIFY", "") in ("", "0"):
        out.append(finding("daemon", "env.docker_host", "medium",
                           "DOCKER_HOST points at a TCP endpoint without TLS verification",
                           "The CLI talks to a remote daemon in clear text.",
                           "export DOCKER_TLS_VERIFY=1 and use client certificates, or ssh://",
                           evidence=env_host, cis="2.7"))
    return out


HARDENED_DAEMON_JSON = {
    "icc": False,
    "userns-remap": "default",
    "live-restore": True,
    "no-new-privileges": True,
    "userland-proxy": False,
    "log-level": "info",
    "log-driver": "journald",
    "storage-driver": "overlay2",
    "default-ulimits": {"nofile": {"Name": "nofile", "Hard": 64000, "Soft": 64000}},
}


DOCKERFILE_INSTRUCTIONS = {
    "FROM", "RUN", "CMD", "LABEL", "MAINTAINER", "EXPOSE", "ENV", "ADD", "COPY",
    "ENTRYPOINT", "VOLUME", "USER", "WORKDIR", "ARG", "ONBUILD", "STOPSIGNAL",
    "HEALTHCHECK", "SHELL",
}


class Instr:
    """One logical Dockerfile instruction (continuations joined)."""
    __slots__ = ("cmd", "args", "line", "raw", "stage")

    def __init__(self, cmd: str, args: str, line: int, raw: str, stage: int) -> None:
        self.cmd, self.args, self.line, self.raw, self.stage = cmd, args, line, raw, stage


def parse_dockerfile(text: str) -> List[Instr]:
    """Tolerant Dockerfile parser: handles escape directive, comments,
    line continuations, heredoc bodies (skipped) and JSON-form args."""
    escape = "\\"
    lines = str(text).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    # parser directives (only at very top)
    for ln in lines[:5]:
        m = re.match(r"^\s*#\s*escape\s*=\s*([\\`])\s*$", ln, re.I)
        if m:
            escape = m.group(1)
    out: List[Instr] = []
    buf: List[str] = []
    start = 0
    stage = -1
    heredoc: Optional[str] = None
    for i, ln in enumerate(lines, 1):
        if heredoc is not None:
            if ln.strip() == heredoc:
                heredoc = None
            elif out:
                out[-1].args += "\n" + ln
            continue
        stripped = ln.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start = i
        elif stripped.startswith("#"):
            continue  # comment lines inside a continuation are ignored
        if stripped.endswith(escape) and not stripped.endswith(escape * 2):
            buf.append(stripped[:-1].rstrip())
            continue
        buf.append(stripped)
        full = " ".join(x for x in buf if x)
        buf = []
        m = re.match(r"^([A-Za-z]+)\s*(.*)$", full, re.S)
        if not m:
            continue
        cmd, args = m.group(1).upper(), m.group(2).strip()
        if cmd == "FROM":
            stage += 1
        hd = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", args) if cmd in ("RUN", "COPY") else None
        if hd:
            heredoc = hd.group(1)
        out.append(Instr(cmd, args, start, full, max(stage, 0)))
    if buf:
        full = " ".join(buf)
        m = re.match(r"^([A-Za-z]+)\s*(.*)$", full, re.S)
        if m:
            out.append(Instr(m.group(1).upper(), m.group(2).strip(), start, full, max(stage, 0)))
    return out


def _json_or_shell(args: str) -> Tuple[bool, List[str]]:
    a = args.strip()
    if a.startswith("["):
        try:
            v = json.loads(a)
            if isinstance(v, list):
                return True, [str(x) for x in v]
        except ValueError:
            pass
    try:
        return False, shlex.split(a, posix=True)
    except ValueError:
        return False, a.split()


def _strip_flags(args: str) -> Tuple[Dict[str, str], str]:
    """Split leading --flag=value options off an instruction argument string."""
    flags: Dict[str, str] = {}
    rest = args
    while True:
        m = re.match(r"^--([A-Za-z\-]+)(?:=(\S*))?\s+", rest)
        if not m:
            break
        flags[m.group(1).lower()] = m.group(2) or ""
        rest = rest[m.end():]
    return flags, rest


def parse_kv_pairs(args: str) -> List[Tuple[str, str]]:
    """ENV/ARG/LABEL argument parsing: `K=V K2="v 2"` or legacy `K V`."""
    a = args.strip()
    if not a:
        return []
    if "=" not in a.split()[0]:
        parts = a.split(None, 1)
        return [(parts[0], parts[1] if len(parts) > 1 else "")]
    try:
        toks = shlex.split(a, posix=True)
    except ValueError:
        toks = a.split()
    res = []
    for t in toks:
        if "=" in t:
            k, v = t.split("=", 1)
            res.append((k, v))
        else:
            res.append((t, ""))
    return res


def parse_image_ref(ref: str) -> Dict[str, str]:
    """Split image ref → registry / repo / tag / digest."""
    r = ref.strip()
    digest = ""
    if "@" in r:
        r, digest = r.split("@", 1)
    tag = ""
    last = r.rsplit("/", 1)[-1]
    if ":" in last:
        r, tag = r.rsplit(":", 1)
    registry = ""
    first = r.split("/", 1)[0]
    if "/" in r and ("." in first or ":" in first or first == "localhost"):
        registry, r = r.split("/", 1)
    return {"registry": registry, "repo": r, "tag": tag, "digest": digest}


_TRUSTED_BASES = re.compile(
    r"^(?:docker\.io/)?(?:library/)?(?:alpine|debian|ubuntu|busybox|python|node|golang|rust|"
    r"openjdk|eclipse-temurin|amazoncorretto|nginx|httpd|redis|postgres|mysql|mariadb|"
    r"mongo|php|ruby|perl|centos|fedora|rockylinux|almalinux|oraclelinux|amazonlinux|"
    r"registry\.access\.redhat\.com/.*|mcr\.microsoft\.com/.*|gcr\.io/distroless/.*|"
    r"cgr\.dev/chainguard/.*|scratch)$")


_PKG_INSTALL = [
    ("apt", re.compile(r"\bapt(?:-get)?\s+(?:-\S+\s+)*install\b")),
    ("apk", re.compile(r"\bapk\s+(?:-\S+\s+)*add\b")),
    ("yum", re.compile(r"\b(?:yum|dnf|microdnf)\s+(?:-\S+\s+)*install\b")),
    ("pip", re.compile(r"\bpip3?\s+(?:-\S+\s+)*install\b")),
    ("npm", re.compile(r"\bnpm\s+(?:i|install)\b")),
    ("gem", re.compile(r"\bgem\s+install\b")),
]


_DANGEROUS_PORTS = {22: "SSH", 23: "Telnet", 2375: "Docker API", 2376: "Docker API",
                    3389: "RDP", 5900: "VNC", 6379: "Redis", 27017: "MongoDB",
                    9200: "Elasticsearch", 11211: "Memcached"}


def _split_shell_cmds(s: str) -> List[str]:
    return [c.strip() for c in re.split(r"&&|\|\||;|\n", s) if c.strip()]


def _pkg_args(cmd: str, mgr: str) -> List[str]:
    try:
        toks = shlex.split(cmd)
    except ValueError:
        toks = cmd.split()
    kw = {"apt": "install", "apk": "add", "yum": "install", "pip": "install",
          "npm": "install", "gem": "install"}[mgr]
    alt = {"npm": ("i", "install")}.get(mgr, (kw,))
    try:
        idx = next(i for i, t in enumerate(toks) if t in alt)
    except StopIteration:
        return []
    return [t for t in toks[idx + 1:] if not t.startswith("-") and t not in ("\\",)]


def _pinned(pkg: str, mgr: str) -> bool:
    if mgr == "apt":
        return "=" in pkg
    if mgr in ("apk",):
        return "=" in pkg or "~" in pkg
    if mgr == "yum":
        return bool(re.search(r"-\d", pkg))
    if mgr == "pip":
        return bool(re.search(r"(==|~=|<=|>=|<|>|@|\.whl$|^-r$|^\.|/)", pkg)) or pkg.startswith(("-", "."))
    if mgr == "npm":
        return "@" in pkg.lstrip("@") or pkg.startswith((".", "/"))
    if mgr == "gem":
        return ":" in pkg
    return True


def lint_dockerfile(text: str, target: str = "Dockerfile") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    ins = parse_dockerfile(text)
    F = lambda *a, **k: out.append(finding("dockerfile", *a, target=target, **k))  # noqa: E731

    if not ins:
        F("df.empty", "info", "No Dockerfile instructions found", "File is empty or not a Dockerfile.")
        return out

    unknown = [i for i in ins if i.cmd not in DOCKERFILE_INSTRUCTIONS]
    for u in unknown[:10]:
        F("df.unknown_instruction", "low", f"Unknown instruction '{u.cmd}'",
          "Docker will reject this file.", "Fix the typo / remove the line.",
          evidence=short(u.raw), line=u.line)

    froms = [i for i in ins if i.cmd == "FROM"]
    if not froms:
        F("df.no_from", "high", "No FROM instruction", "A Dockerfile must start from a base image.", line=1)
    if ins[0].cmd not in ("FROM", "ARG"):
        F("df.from_first", "low", "First instruction is not FROM/ARG",
          f"Found {ins[0].cmd} before FROM.", line=ins[0].line)

    # ── stage bookkeeping ──
    stage_names: set = set()
    args_defaults: Dict[str, str] = {}
    for i in ins:
        if i.cmd == "ARG" and i.stage == 0 and not any(f.line < i.line for f in froms[:1]):
            for k, v in parse_kv_pairs(i.args):
                args_defaults[k] = v
    last_stage = len(froms) - 1

    # ── FROM checks ──
    for idx, f in enumerate(froms):
        flags, rest = _strip_flags(f.args)
        toks = rest.split()
        if not toks:
            continue
        img = toks[0]
        if len(toks) >= 3 and toks[1].upper() == "AS":
            stage_names.add(toks[2].lower())
        if img.lower() in stage_names and img.lower() != (toks[2].lower() if len(toks) >= 3 else ""):
            continue  # FROM <previous stage>
        img_res = re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", lambda m: args_defaults.get(m.group(1), m.group(0)), img)
        if img_res.lower() == "scratch":
            continue
        ref = parse_image_ref(img_res)
        final = idx == last_stage
        if "$" in img_res:
            F("df.from_variable", "low", f"Base image is a build-arg variable: {img}",
              "The effective base image is decided at build time and cannot be verified here.",
              "Give the ARG a pinned default value.", evidence=img, line=f.line, cis="4.2")
        elif ref["digest"]:
            F("df.from_digest", "pass", f"Base image pinned by digest ({ref['repo']})",
              line=f.line, cis="4.2")
        elif not ref["tag"] or ref["tag"] == "latest":
            F("df.from_latest", "high" if final else "medium",
              f"Base image '{img}' uses {'implicit ' if not ref['tag'] else ''}:latest",
              "Builds are not reproducible and can silently pull a compromised or "
              "breaking image.",
              f"Pin a version and ideally a digest, e.g. FROM {ref['repo']}:<version>@sha256:<digest>",
              evidence=img, line=f.line, cis="4.2")
        else:
            F("df.from_tag", "low", f"Base image '{img}' pinned by tag only",
              "Tags are mutable; a digest guarantees the exact image.",
              f"FROM {img}@sha256:<digest>", evidence=img, line=f.line, cis="4.2")
        full = (ref["registry"] + "/" if ref["registry"] else "") + ref["repo"]
        if "$" not in full and not _TRUSTED_BASES.match(full):
            F("df.from_untrusted", "info", f"Base image '{full}' is not an official/known-trusted image",
              "Verify the publisher and enable Docker Content Trust / signature verification.",
              "export DOCKER_CONTENT_TRUST=1 or verify with cosign.", evidence=full,
              line=f.line, cis="4.2")

    # ── USER checks (final stage) ──
    final_stage_ins = [i for i in ins if i.stage == last_stage] if froms else ins
    users = [i for i in final_stage_ins if i.cmd == "USER"]
    last_user = users[-1].args.strip() if users else ""
    base_final = froms[-1].args.split()[0] if froms and froms[-1].args.split() else ""
    if base_final.lower() != "scratch":
        if not users:
            F("df.no_user", "high", "No USER instruction — container runs as root",
              "Processes run as UID 0; a breakout or RCE lands as root.",
              "RUN addgroup -S app && adduser -S app -G app   then   USER app  "
              "(or USER 10001:10001)", line=final_stage_ins[0].line if final_stage_ins else 0, cis="4.1")
        elif re.match(r"^(root|0)(:|$)", last_user):
            F("df.user_root", "high", f"Final USER is root ({last_user})",
              "The image explicitly runs as root.", "Switch to a non-root USER before CMD/ENTRYPOINT.",
              evidence=last_user, line=users[-1].line, cis="4.1")
        else:
            F("df.user", "pass", f"Runs as non-root USER {last_user}", line=users[-1].line, cis="4.1")

    # ── HEALTHCHECK ──
    hcs = [i for i in final_stage_ins if i.cmd == "HEALTHCHECK"]
    if not hcs:
        F("df.no_healthcheck", "low", "No HEALTHCHECK instruction",
          "Orchestrators cannot detect a hung or compromised service.",
          'HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://localhost:8080/health || exit 1',
          cis="4.6")
    elif hcs[-1].args.strip().upper() == "NONE":
        F("df.healthcheck_none", "low", "HEALTHCHECK NONE disables health checks",
          line=hcs[-1].line, cis="4.6")
    else:
        F("df.healthcheck", "pass", "HEALTHCHECK defined", line=hcs[-1].line, cis="4.6")

    # ── layers ──
    layer_cmds = [i for i in final_stage_ins if i.cmd in ("RUN", "COPY", "ADD")]
    max_layers = int(CONFIG.get("max_layers", 20))
    if len(layer_cmds) > max_layers:
        F("df.layers", "low", f"{len(layer_cmds)} layer-creating instructions in final stage",
          f"More than {max_layers} RUN/COPY/ADD layers bloats the image and slows pulls.",
          "Combine related RUN steps with && and use multi-stage builds.")
    runs = [i for i in final_stage_ins if i.cmd == "RUN"]
    consec = 0
    for a, b in zip(runs, runs[1:]):
        if ins.index(b) == ins.index(a) + 1:
            consec += 1
    if consec >= 3:
        F("df.consecutive_run", "info", f"{consec + 1} consecutive RUN instructions",
          "Consecutive RUNs can usually be merged into one layer.",
          "Merge with && \\ continuation lines.")
    if len(froms) == 1 and any(p[1].search(i.args) for i in runs for p in _PKG_INSTALL[:3]) \
            and re.search(r"\b(gcc|g\+\+|make|build-essential|build-base|golang|maven|gradle)\b",
                          " ".join(i.args for i in runs)):
        F("df.no_multistage", "low", "Build toolchain installed in a single-stage image",
          "Compilers and build tools stay in the runtime image (bigger attack surface).",
          "Use a multi-stage build and copy only the artefacts into a slim/distroless stage.", cis="4.3")

    # ── per-instruction checks ──
    expose_ports: List[Tuple[int, int]] = []
    has_cmd_or_ep = False
    for i in ins:
        a = i.args
        if i.cmd == "MAINTAINER":
            F("df.maintainer", "info", "MAINTAINER is deprecated",
              "", 'LABEL org.opencontainers.image.authors="you@example.com"', line=i.line)
        elif i.cmd == "ADD":
            flags, rest = _strip_flags(a)
            _, parts = _json_or_shell(rest)
            srcs = parts[:-1] if len(parts) > 1 else parts
            remote = [s for s in srcs if re.match(r"^(https?|git)://|^git@", s)]
            archive = [s for s in srcs if re.search(r"\.(tar|tgz|tar\.gz|tar\.xz|tar\.bz2|txz)$", s)]
            if remote:
                F("df.add_remote", "high" if "checksum" not in flags else "low",
                  "ADD fetches a remote URL" + (" without --checksum" if "checksum" not in flags else ""),
                  "Remote content is downloaded at build time without integrity verification.",
                  "Use RUN curl -fsSLo f URL && echo '<sha256>  f' | sha256sum -c -  or ADD --checksum=sha256:…",
                  evidence=short(remote[0]), line=i.line, cis="4.9")
            elif archive:
                F("df.add_archive", "info", "ADD auto-extracts a local archive",
                  "Acceptable if intended; otherwise use COPY.", evidence=short(archive[0]),
                  line=i.line, cis="4.9")
            else:
                F("df.add_vs_copy", "medium", "ADD used where COPY suffices",
                  "ADD has implicit URL-fetch and auto-extract behaviour that can surprise.",
                  "Replace ADD with COPY.", evidence=short(i.raw), line=i.line, cis="4.9")
        elif i.cmd == "COPY":
            flags, rest = _strip_flags(a)
            _, parts = _json_or_shell(rest)
            srcs = parts[:-1] if len(parts) > 1 else parts
            if any(s in (".", "./", "/") for s in srcs) and "from" not in flags:
                F("df.copy_all", "low", "COPY . copies the whole build context",
                  "Secrets (.env, .git, keys) end up in the image unless .dockerignore excludes them.",
                  "Copy only needed paths, and maintain a strict .dockerignore.",
                  evidence=short(i.raw), line=i.line)
            for s in srcs:
                if re.search(r"(?i)(^|/)(\.env(\..*)?|id_rsa|id_ed25519|.*\.pem|.*\.key|\.npmrc|\.pypirc|"
                             r"\.aws|\.ssh|\.git-credentials|\.docker/config\.json|credentials(\.json)?)$", s):
                    F("df.copy_secret", "high", f"Sensitive file copied into image: {s}",
                      "Files copied into a layer remain in image history even if deleted later.",
                      "Use RUN --mount=type=secret or runtime secrets instead.",
                      evidence=s, line=i.line, cis="4.10")
        elif i.cmd in ("ENV", "ARG"):
            for k, v in parse_kv_pairs(a):
                out.extend(check_kv_secret(k, v, "dockerfile", target, i.line, i.cmd, "4.10"))
                if i.cmd == "ARG" and secret_name(k) and looks_like_placeholder(v):
                    F("df.arg_secret_name", "medium", f"Secret passed via build ARG '{k}'",
                      "Build args are recorded in image history (`docker history --no-trunc`).",
                      "Use BuildKit: RUN --mount=type=secret,id=" + k.lower() + " …",
                      evidence=k, line=i.line, cis="4.10")
                if k.upper() in ("NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY", "GIT_SSL_NO_VERIFY") \
                        and v.strip("'\"") in ("0", "false", "1" if k.upper() == "GIT_SSL_NO_VERIFY" else "x"):
                    F("df.tls_disabled", "high", f"TLS verification disabled via {k}",
                      "Disables certificate checks for all outbound connections.",
                      f"Remove {k} and fix the CA trust store instead.", evidence=f"{k}={v}", line=i.line)
        elif i.cmd == "LABEL":
            for k, v in parse_kv_pairs(a):
                out.extend(check_kv_secret(k, v, "dockerfile", target, i.line, "LABEL", "4.10"))
        elif i.cmd == "EXPOSE":
            for p in a.split():
                m = re.match(r"^(\d+)(?:-(\d+))?(?:/(tcp|udp|sctp))?$", p)
                if m:
                    lo = int(m.group(1)); hi = int(m.group(2) or lo)
                    expose_ports.append((lo, hi))
                    for port in range(lo, min(hi, lo + 1000) + 1):
                        if port in _DANGEROUS_PORTS:
                            F("df.expose_sensitive", "medium" if port != 22 else "high",
                              f"EXPOSE {port} ({_DANGEROUS_PORTS[port]})",
                              "Exposes an administrative / data service port.",
                              "Do not ship admin services in app images; bind data stores to "
                              "internal networks only.", evidence=p, line=i.line,
                              cis="5.6" if port == 22 else "5.7")
                    if lo < 1024 and lo not in _DANGEROUS_PORTS and lo not in (80, 443):
                        F("df.expose_privileged", "low", f"EXPOSE privileged port {lo}",
                          "Ports < 1024 require root or CAP_NET_BIND_SERVICE in the container.",
                          "Listen on a high port (e.g. 8080) and map it at runtime.",
                          evidence=p, line=i.line, cis="5.7")
        elif i.cmd in ("CMD", "ENTRYPOINT"):
            has_cmd_or_ep = True
            is_json, parts = _json_or_shell(a)
            if not is_json and i.stage == last_stage:
                F("df.shell_form", "info", f"{i.cmd} uses shell form",
                  "Shell form wraps the process in /bin/sh -c so it does not receive SIGTERM.",
                  f'{i.cmd} ["executable", "arg"]', evidence=short(a), line=i.line)
            if re.search(r"\b(sshd|/usr/sbin/sshd)\b", a):
                F("df.sshd", "high", "Container runs sshd",
                  "SSH inside containers adds credentials management and attack surface.",
                  "Use `docker exec` for debugging; remove openssh-server.", line=i.line, cis="5.6")
        elif i.cmd == "VOLUME":
            if re.search(r"(/var/run/docker\.sock|^/$|\"/\")", a):
                F("df.volume_sensitive", "high", "VOLUME declares a sensitive path",
                  evidence=a, line=i.line, cis="5.5")
        elif i.cmd == "ONBUILD":
            F("df.onbuild", "info", "ONBUILD trigger present",
              "ONBUILD runs instructions in downstream builds — review carefully.",
              evidence=short(a), line=i.line)
        elif i.cmd == "RUN":
            out.extend(_lint_run(i, target))

    if froms and not has_cmd_or_ep and base_final.lower() != "scratch":
        F("df.no_cmd", "info", "No CMD or ENTRYPOINT",
          "The image inherits the base image's default command.")

    # sudo installed + no user
    joined_runs = "\n".join(i.args for i in ins if i.cmd == "RUN")
    if re.search(r"\bnopasswd\b", joined_runs, re.I):
        F("df.nopasswd", "high", "Passwordless sudo configured",
          "Grants the container user an easy path back to root.",
          "Remove the sudoers NOPASSWD rule.", cis="4.1")

    # whole-file regex secret sweep (catches RUN echo "token" etc.)
    for s in scan_text_secrets(text, target, "dockerfile", "4.10"):
        if not any(s["line"] == o["line"] and o["check"].endswith("secret_var") for o in out):
            out.append(s)

    # .dockerignore
    try:
        d = Path(target).parent
        if Path(target).is_file():
            ign = d / ".dockerignore"
            if not ign.is_file():
                F("df.no_dockerignore", "low", "No .dockerignore next to Dockerfile",
                  "The entire directory (incl. .git, .env, keys) is sent as build context.",
                  "Create .dockerignore with .git, .env*, *.pem, *.key, node_modules, …")
            else:
                content = read_text(ign, 64) or ""
                miss = [x for x in (".git", ".env") if not re.search(r"(?m)^\s*(\*\*/)?" + re.escape(x), content)]
                if miss:
                    F("df.dockerignore_gaps", "low", ".dockerignore does not exclude " + ", ".join(miss),
                      "Those files may leak into the image.", "Add: " + "  ".join(miss))
    except OSError:
        pass
    return out


def _lint_run(i: Instr, target: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    flags, body = _strip_flags(i.args)
    is_json, parts = _json_or_shell(body)
    s = " ".join(parts) if is_json else body
    F = lambda *a, **k: out.append(finding("dockerfile", *a, target=target, line=i.line, **k))  # noqa: E731
    low = s.lower()

    if re.search(r"(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", low) or \
       re.search(r"(ba)?sh\s+-c\s+[\"']?\$\((curl|wget)", low) or \
       re.search(r"(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(python3?|perl|ruby|node)\b", low):
        F("df.curl_pipe_sh", "high", "Remote script piped straight into a shell",
          "curl|bash executes unverified remote code at build time (supply-chain risk).",
          "Download to a file, verify a pinned SHA-256 / GPG signature, then execute.",
          evidence=short(s), cis="4.11")
    if re.search(r"\b(curl|wget)\b.*(-k\b|--insecure|--no-check-certificate)", low):
        F("df.insecure_download", "high", "Download with TLS verification disabled",
          "-k / --insecure / --no-check-certificate allows MITM tampering.",
          "Remove the flag and fix CA certificates.", evidence=short(s), cis="4.11")
    if re.search(r"\b(curl|wget)\s+[^|;&]*http://", low):
        F("df.http_download", "medium", "Download over plain HTTP",
          "Content fetched over HTTP can be modified in transit.", "Use https:// and verify checksums.",
          evidence=short(s), cis="4.11")
    if re.search(r"(?:^|[;&|\s])sudo\s", " " + low):
        F("df.sudo", "medium", "sudo used in RUN",
          "Build steps already run as the current USER; sudo implies it is installed in the image "
          "and has unpredictable TTY/signal behaviour.",
          "Run privileged steps before switching USER, drop sudo (use gosu/su-exec if needed).",
          evidence=short(s), cis="4.1")
    if re.search(r"chmod\s+(-[A-Za-z]+\s+)*(0?777|a\+rwx|ugo\+rwx|o\+w)\b", low):
        F("df.chmod_777", "high", "World-writable permissions (chmod 777 / o+w)",
          "Any process in the container can tamper with these files.",
          "Grant the minimum (e.g. chown app:app and chmod 750/640).", evidence=short(s))
    if re.search(r"chmod\s+(-[A-Za-z]+\s+)*([ugoa]*\+s|[2467][0-7]{3})\b", low):
        F("df.setuid", "medium", "setuid/setgid bit set",
          "SUID binaries are privilege-escalation vectors.", "Avoid setting +s; remove existing SUID bits:\n"
          "RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} + || true",
          evidence=short(s), cis="4.8")
    if re.search(r"\bpasswd\b|chpasswd|echo\s+['\"]?root:", low):
        F("df.set_password", "high", "Password set inside the image",
          "Passwords baked into layers are recoverable from the image.",
          "Remove; use key-based or runtime secrets.", evidence=short(s), cis="4.10")
    if re.search(r"(openssh-server|\bdropbear\b)", low):
        F("df.install_sshd", "high", "SSH server installed in image",
          "Containers should not run sshd.", "Remove openssh-server; use docker exec.",
          evidence=short(s), cis="5.6")
    if re.search(r"\bgit\s+clone\b.*https?://[^/\s:@]+:[^@\s]+@", low):
        F("df.git_creds", "critical", "git clone URL contains credentials",
          "Tokens in clone URLs persist in layers and history.",
          "Use RUN --mount=type=ssh or --mount=type=secret.", evidence=mask(s), cis="4.10")

    cmds = _split_shell_cmds(s)
    apt_update_alone = any(re.search(r"\bapt(-get)?\s+update\b", c) for c in cmds) and \
        not any(re.search(r"\bapt(-get)?\s+(-\S+\s+)*install\b", c) for c in cmds)
    if apt_update_alone:
        F("df.update_alone", "medium", "apt-get update in its own RUN",
          "Cached update layers lead to stale package indexes and outdated (vulnerable) packages.",
          "RUN apt-get update && apt-get install -y --no-install-recommends … && rm -rf /var/lib/apt/lists/*",
          evidence=short(s), cis="4.7")
    if re.search(r"\b(apk|yum|dnf)\s+(update|upgrade)\b", low) and not re.search(r"\b(apk add|install)\b", low):
        F("df.update_alone", "low", "Package index update without install in same RUN",
          "Same caching issue as apt-get update alone.", "Combine update + install in one RUN.",
          evidence=short(s), cis="4.7")
    if re.search(r"\bapt(-get)?\s+(-\S+\s+)*(dist-)?upgrade\b", low):
        F("df.apt_upgrade", "info", "apt-get upgrade in Dockerfile",
          "Prefer a newer patched base image so builds stay reproducible.",
          "Rebuild on an updated base tag instead.", evidence=short(s))

    for c in cmds:
        for mgr, rx in _PKG_INSTALL:
            if not rx.search(c):
                continue
            pkgs = _pkg_args(c, mgr)
            if mgr == "apt":
                if "--no-install-recommends" not in c and "no-install-recommends" not in c:
                    F("df.apt_recommends", "low", "apt install without --no-install-recommends",
                      "Pulls in extra packages → bigger image and attack surface.",
                      "apt-get install -y --no-install-recommends <pkgs>", evidence=short(c), cis="4.3")
                if not re.search(r"(-y\b|--yes|--assume-yes|-qq)", c):
                    F("df.apt_noninteractive", "low", "apt install without -y",
                      "Build will hang/fail waiting for confirmation.", "Add -y.", evidence=short(c))
                if "rm -rf /var/lib/apt/lists" not in s and "--mount=type=cache" not in i.args:
                    F("df.apt_lists", "info", "apt lists not cleaned in same RUN",
                      "Leaves ~30-50MB of index data in the layer.",
                      "&& rm -rf /var/lib/apt/lists/*", evidence=short(c))
            if mgr == "apk" and "--no-cache" not in c:
                F("df.apk_cache", "info", "apk add without --no-cache",
                  "Package cache stays in the layer.", "apk add --no-cache <pkgs>", evidence=short(c))
            if mgr == "pip" and "--no-cache-dir" not in c and "PIP_NO_CACHE_DIR" not in s:
                F("df.pip_cache", "info", "pip install without --no-cache-dir",
                  "Wheel cache stays in the layer.", "pip install --no-cache-dir …", evidence=short(c))
            if mgr == "pip" and re.search(r"--trusted-host|--index-url\s+http://|-i\s+http://", c):
                F("df.pip_untrusted", "high", "pip installs from an untrusted / HTTP index",
                  "Package integrity is not guaranteed.", "Use HTTPS indexes and --require-hashes.",
                  evidence=short(c), cis="4.11")
            if mgr == "npm" and re.search(r"--unsafe-perm|strict-ssl\s*(=|\s)\s*false", c):
                F("df.npm_unsafe", "medium", "npm unsafe-perm / strict-ssl=false",
                  "Weakens npm's security defaults.", "Remove the flag.", evidence=short(c))
            if mgr in ("apt", "apk", "yum") and re.search(r"--allow-unauthenticated|--allow-untrusted|--nogpgcheck", c):
                F("df.unsigned_pkgs", "high", "Package signature verification disabled",
                  "Unsigned packages may be tampered.", "Remove the flag.", evidence=short(c), cis="4.11")
            real = [p for p in pkgs if not p.startswith("$") and p not in ("&&",) and not p.startswith("-r")]
            if mgr == "pip" and ("-r" in c or "--requirement" in c):
                continue
            if mgr == "npm" and not real:
                if "npm install" in c and "ci" not in c:
                    F("df.npm_install", "info", "npm install instead of npm ci",
                      "npm ci uses the lockfile exactly.", "RUN npm ci --omit=dev", evidence=short(c))
                continue
            unpinned = [p for p in real if not _pinned(p, mgr)]
            if unpinned:
                F("df.unpinned_pkgs", "low", f"{len(unpinned)} unpinned {mgr} package(s)",
                  "Unpinned packages make builds non-reproducible.",
                  {"apt": "pkg=1.2.3-1", "apk": "pkg=1.2.3-r0", "yum": "pkg-1.2.3",
                   "pip": "pkg==1.2.3 (or use a hashed requirements file)",
                   "npm": "pkg@1.2.3 (or npm ci with a lockfile)",
                   "gem": "pkg:1.2.3"}.get(mgr, ""),
                  evidence=short(" ".join(unpinned[:8]), 80))
            else:
                if real:
                    F("df.pinned_pkgs", "pass", f"All {mgr} packages pinned ({len(real)})")
    return out


class YamlError(Exception):
    pass


def _yaml_strip_comment(line: str) -> str:
    """Remove a trailing # comment that is not inside quotes."""
    out, q = [], ""
    prev = " "
    for ch in line:
        if q:
            out.append(ch)
            if ch == q:
                q = ""
        else:
            if ch in ("'", '"') and (prev in " \t:[{,-" or not out):
                q = ch
            elif ch == "#" and prev in " \t":
                break
            out.append(ch)
        prev = ch
    return "".join(out).rstrip()


def _yaml_scalar(tok: str) -> Any:
    t = tok.strip()
    if t == "":
        return None
    if (t[0] == t[-1]) and t[0] in ("'", '"') and len(t) >= 2:
        inner = t[1:-1]
        if t[0] == '"':
            inner = inner.replace('\\"', '"').replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
        else:
            inner = inner.replace("''", "'")
        return inner
    if t.startswith("[") and t.endswith("]"):
        return [_yaml_scalar(x) for x in _split_flow(t[1:-1])]
    if t.startswith("{") and t.endswith("}"):
        d: Dict[str, Any] = {}
        for item in _split_flow(t[1:-1]):
            if ":" in item:
                k, v = item.split(":", 1)
                d[str(_yaml_scalar(k))] = _yaml_scalar(v)
            elif item.strip():
                d[str(_yaml_scalar(item))] = None
        return d
    low = t.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    if re.match(r"^[-+]?\d+$", t) and not (len(t) > 1 and t.lstrip("+-").startswith("0")):
        try:
            return int(t)
        except ValueError:
            pass
    if re.match(r"^[-+]?\d*\.\d+$", t):
        try:
            return float(t)
        except ValueError:
            pass
    if t.startswith("&") or t.startswith("*"):
        # anchors/aliases: keep the text after the anchor name
        parts = t.split(None, 1)
        return _yaml_scalar(parts[1]) if len(parts) > 1 and t.startswith("&") else t
    if t.startswith("!"):
        parts = t.split(None, 1)
        return _yaml_scalar(parts[1]) if len(parts) > 1 else None
    return t


def _split_flow(s: str) -> List[str]:
    items, buf, depth, q = [], [], 0, ""
    for ch in s:
        if q:
            buf.append(ch)
            if ch == q:
                q = ""
            continue
        if ch in ("'", '"'):
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            items.append("".join(buf).strip()); buf = []
            continue
        buf.append(ch)
    if "".join(buf).strip():
        items.append("".join(buf).strip())
    return items


def _split_key(text: str) -> Optional[Tuple[str, str]]:
    """Split `key: value` honouring quoted keys. None if not a mapping line."""
    t = text
    if t[:1] in ("'", '"'):
        q = t[0]
        end = t.find(q, 1)
        if end > 0 and t[end + 1:end + 2] == ":" and (len(t) == end + 2 or t[end + 2] in " \t"):
            return t[1:end], t[end + 2:].strip()
        return None
    m = re.match(r"^([^\s:\[\]{},#&*!|>'\"%@`][^:]*?|<<)\s*:(?:\s+(.*))?$", t)
    if not m:
        return None
    return m.group(1).strip(), (m.group(2) or "").strip()


def yaml_load(text: str) -> Tuple[Any, List[str]]:
    """Parse a block-style YAML subset (maps, lists, scalars, flow
    collections, block scalars | >, anchors kept as plain values,
    multi-docs → first doc). Returns (data, warnings). Never raises."""
    warnings: List[str] = []
    raw_lines = str(text).replace("\r\n", "\n").replace("\t", "  ").split("\n")
    lines: List[Tuple[int, int, str]] = []  # (lineno, indent, content)
    i = 0
    seen_doc = False
    while i < len(raw_lines):
        ln = raw_lines[i]
        s = ln.strip()
        if s in ("---",) or s.startswith("--- "):
            if seen_doc and lines:
                warnings.append(f"line {i+1}: additional YAML documents ignored")
                break
            seen_doc = True
            i += 1
            continue
        if s == "...":
            break
        if not s or s.startswith("#") or s.startswith("%"):
            i += 1
            continue
        content = _yaml_strip_comment(ln)
        if not content.strip():
            i += 1
            continue
        indent = len(content) - len(content.lstrip(" "))
        body = content.strip()
        # block scalars
        if re.search(r"(?:^|:\s|-\s)[|>][-+0-9]*$", body) or body in ("|", ">", "|-", ">-"):
            style = ">" if re.search(r">[-+0-9]*$", body) else "|"
            block: List[str] = []
            j = i + 1
            bind = None
            while j < len(raw_lines):
                nl = raw_lines[j].replace("\t", "  ")
                if nl.strip() == "":
                    block.append(""); j += 1; continue
                ni = len(nl) - len(nl.lstrip(" "))
                if ni <= indent:
                    break
                bind = ni if bind is None else bind
                block.append(nl[min(bind, ni):])
                j += 1
            joined = ("\n" if style == "|" else " ").join(block).strip("\n")
            body = re.sub(r"[|>][-+0-9]*$", "", body).rstrip() + " " + json.dumps(joined)
            lines.append((i + 1, indent, body.strip()))
            i = j
            continue
        # multi-line flow collections / quoted strings
        if body.count("[") > body.count("]") or body.count("{") > body.count("}"):
            j = i + 1
            acc = body
            while j < len(raw_lines) and (acc.count("[") > acc.count("]") or acc.count("{") > acc.count("}")):
                acc += " " + _yaml_strip_comment(raw_lines[j]).strip()
                j += 1
            lines.append((i + 1, indent, acc))
            i = j
            continue
        lines.append((i + 1, indent, body))
        i += 1

    pos = [0]

    def parse_block(min_indent: int) -> Any:
        if pos[0] >= len(lines):
            return None
        _, ind, body = lines[pos[0]]
        if ind < min_indent:
            return None
        if body.startswith("- ") or body == "-":
            return parse_list(ind)
        return parse_map(ind)

    def parse_list(ind: int) -> List[Any]:
        res: List[Any] = []
        while pos[0] < len(lines):
            lno, cind, body = lines[pos[0]]
            if cind != ind or not (body.startswith("- ") or body == "-"):
                if cind > ind:
                    warnings.append(f"line {lno}: unexpected indentation (ignored)")
                    pos[0] += 1
                    continue
                break
            item = body[1:].strip()
            pos[0] += 1
            if not item:
                res.append(parse_block(ind + 1))
                continue
            kv = _split_key(item)
            if kv and item[:1] not in "[{":
                # inline mapping start within list item: "- key: value"
                sub_indent = ind + (len(body) - len(body[1:].lstrip()))
                lines.insert(pos[0], (lno, sub_indent, item))
                res.append(parse_map(sub_indent))
            else:
                res.append(_yaml_scalar(item))
        return res

    def parse_map(ind: int) -> Dict[str, Any]:
        res: Dict[str, Any] = {}
        while pos[0] < len(lines):
            lno, cind, body = lines[pos[0]]
            if cind < ind:
                break
            if cind > ind:
                warnings.append(f"line {lno}: unexpected indentation (ignored)")
                pos[0] += 1
                continue
            if body.startswith("- "):
                break
            kv = _split_key(body)
            pos[0] += 1
            if not kv:
                warnings.append(f"line {lno}: not a key/value pair: {short(body, 40)}")
                continue
            k, v = kv
            if v and not v.startswith(("&",)) or (v.startswith("&") and len(v.split(None, 1)) > 1):
                val = _yaml_scalar(v)
            else:
                nxt = lines[pos[0]] if pos[0] < len(lines) else None
                if nxt and (nxt[1] > ind or (nxt[1] == ind and (nxt[2].startswith("- ") or nxt[2] == "-"))):
                    val = parse_block(nxt[1])
                else:
                    val = None
            if k == "<<":
                if isinstance(val, dict):
                    for mk, mv in val.items():
                        res.setdefault(mk, mv)
                continue
            if k in res:
                warnings.append(f"line {lno}: duplicate key '{k}' (last wins)")
            res[k] = val
        return res

    try:
        data = parse_block(0)
    except RecursionError:
        warnings.append("document nested too deeply")
        data = None
    except Exception as e:  # defensive: parser must never crash the tool
        warnings.append(f"parser error: {e}")
        data = None
    if pos[0] < len(lines):
        warnings.append(f"line {lines[pos[0]][0]}: trailing content not parsed")
    return data, warnings


DANGEROUS_CAPS = {
    "SYS_ADMIN":       ("critical", "near-root: mount, namespaces, BPF … (classic escape vector)"),
    "ALL":             ("critical", "grants every capability"),
    "SYS_PTRACE":      ("high",     "ptrace host/other processes, read memory"),
    "SYS_MODULE":      ("critical", "load kernel modules → full host compromise"),
    "SYS_RAWIO":       ("critical", "raw I/O ports and /dev/mem"),
    "DAC_READ_SEARCH": ("high",     "bypass file read permission checks (shocker exploit)"),
    "NET_ADMIN":       ("high",     "reconfigure networking, sniff/spoof traffic"),
    "NET_RAW":         ("medium",   "raw sockets → ARP/DNS spoofing inside the network"),
    "SYS_BOOT":        ("high",     "reboot the host"),
    "SYS_TIME":        ("medium",   "change the host clock"),
    "MAC_ADMIN":       ("high",     "override MAC (AppArmor/SELinux) policy"),
    "MAC_OVERRIDE":    ("high",     "bypass MAC policy"),
    "BPF":             ("high",     "load BPF programs"),
    "PERFMON":         ("medium",   "performance monitoring of the host"),
    "SYSLOG":          ("medium",   "read kernel log, kernel address leaks"),
    "DAC_OVERRIDE":    ("medium",   "bypass file write permission checks"),
    "SETFCAP":         ("medium",   "set file capabilities"),
    "LINUX_IMMUTABLE": ("medium",   "modify immutable files"),
}


SENSITIVE_HOST_PATHS = [
    ("/var/run/docker.sock", "critical", "Docker socket — full control of the host daemon", "5.31"),
    ("/run/docker.sock",     "critical", "Docker socket — full control of the host daemon", "5.31"),
    ("/run/containerd",      "critical", "containerd socket", "5.31"),
    ("/var/run/crio",        "critical", "CRI-O socket", "5.31"),
    ("/",                    "critical", "entire host filesystem", "5.5"),
    ("/etc",                 "high",     "host configuration (passwd, shadow, sudoers)", "5.5"),
    ("/root",                "high",     "root's home directory", "5.5"),
    ("/proc",                "critical", "host procfs", "5.5"),
    ("/sys",                 "high",     "host sysfs", "5.5"),
    ("/dev",                 "high",     "host devices", "5.17"),
    ("/boot",                "high",     "kernel and bootloader", "5.5"),
    ("/lib/modules",         "high",     "kernel modules", "5.5"),
    ("/usr",                 "high",     "host binaries", "5.5"),
    ("/bin",                 "high",     "host binaries", "5.5"),
    ("/sbin",                "high",     "host binaries", "5.5"),
    ("/lib",                 "high",     "host libraries", "5.5"),
    ("/var/lib/docker",      "critical", "Docker data root", "5.5"),
    ("/var/lib/kubelet",     "critical", "kubelet data", "5.5"),
    ("/home",                "medium",   "user home directories", "5.5"),
    ("/var/log",             "medium",   "host logs", "5.5"),
    ("~/.ssh",               "high",     "SSH keys", "5.5"),
    ("/.ssh",                "high",     "SSH keys", "5.5"),
    ("~/.aws",               "high",     "cloud credentials", "5.5"),
    ("~/.kube",              "high",     "Kubernetes credentials", "5.5"),
    ("~/.docker",            "high",     "registry credentials", "5.5"),
]


def classify_host_path(src: str) -> Optional[Tuple[str, str, str, str]]:
    """Return (matched, severity, why, cis) if `src` is sensitive."""
    s = str(src).strip()
    if not s:
        return None
    norm = s.rstrip("/") or "/"
    for path, sev, why, cid in SENSITIVE_HOST_PATHS:
        p = path.rstrip("/") or "/"
        if p.startswith("~"):
            if norm.startswith(p) or norm.endswith(p[1:]) or (p[1:] + "/") in norm:
                return path, sev, why, cid
            continue
        if p == "/":
            if norm == "/":
                return path, sev, why, cid
            continue
        if norm == p or norm.startswith(p + "/"):
            if p in ("/usr", "/lib", "/home", "/var/log") and norm != p and p != "/home":
                sev = "medium"
            return path, sev, why, cid
    return None


def _as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    return [v]


def _env_items(env: Any) -> List[Tuple[str, str]]:
    res: List[Tuple[str, str]] = []
    if isinstance(env, dict):
        for k, v in env.items():
            res.append((str(k), "" if v is None else str(v)))
    else:
        for e in _as_list(env):
            if isinstance(e, str) and "=" in e:
                k, v = e.split("=", 1)
                res.append((k.strip(), v))
            elif isinstance(e, str):
                res.append((e.strip(), ""))
    return res


def parse_dotenv(text: str) -> List[Tuple[int, str, str]]:
    res = []
    for n, ln in enumerate(str(text).splitlines(), 1):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("export "):
            s = s[7:].strip()
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        v = v.strip()
        if v[:1] in ("'", '"') and v.endswith(v[:1]) and len(v) >= 2:
            v = v[1:-1]
        else:
            v = v.split(" #", 1)[0].strip()
        res.append((n, k.strip(), v))
    return res


def _parse_port(spec: Any) -> Dict[str, Any]:
    """Compose short/long port syntax → {host_ip, published, target, proto}."""
    if isinstance(spec, dict):
        return {"host_ip": str(spec.get("host_ip") or ""), "published": str(spec.get("published") or ""),
                "target": str(spec.get("target") or ""), "proto": str(spec.get("protocol") or "tcp"),
                "mode": str(spec.get("mode") or "")}
    s = str(spec).strip().strip("'\"")
    proto = "tcp"
    if "/" in s:
        s, proto = s.rsplit("/", 1)
    host_ip = ""
    m = re.match(r"^\[([0-9a-fA-F:]+)\]:(.*)$", s)
    if m:
        host_ip, s = m.group(1), m.group(2)
    parts = s.split(":")
    if len(parts) == 3:
        host_ip, pub, tgt = parts
    elif len(parts) == 2:
        pub, tgt = parts
    else:
        pub, tgt = "", parts[0]
    return {"host_ip": host_ip, "published": pub, "target": tgt, "proto": proto, "mode": ""}


def _port_num(s: str) -> int:
    m = re.match(r"^(\d+)", str(s))
    return int(m.group(1)) if m else -1


def audit_service_runtime(cfg: Dict[str, Any], category: str, target: str, name: str,
                          line: int = 0) -> List[Dict[str, Any]]:
    """Shared runtime-config checks for compose services. `cfg` uses compose keys."""
    out: List[Dict[str, Any]] = []
    tag = f"[{name}] "
    F = lambda *a, **k: out.append(finding(category, *a, target=target, line=line, **k))  # noqa: E731

    if cfg.get("privileged") is True or str(cfg.get("privileged")).lower() == "true":
        F("svc.privileged", "critical", tag + "privileged: true",
          "Privileged containers have all capabilities and device access — trivially escapable.",
          "Remove privileged; grant only the specific cap_add / devices needed.", cis="5.4")
    for ns, cid, sev in (("network_mode", "5.9", "high"), ("pid", "5.15", "high"),
                         ("ipc", "5.16", "medium"), ("uts", "5.20", "medium"), ("userns_mode", "", "medium")):
        v = str(cfg.get(ns) or "")
        if v == "host":
            F(f"svc.host_{ns.split('_')[0]}", sev, tag + f"{ns}: host",
              f"Shares the host's {ns.split('_')[0]} namespace with the container.",
              f"Remove `{ns}: host`" + ("; use bridge networks / published ports." if ns == "network_mode" else "."),
              cis=cid)
        elif v.startswith("container:") or v.startswith("service:"):
            F(f"svc.shared_{ns}", "low", tag + f"{ns}: {v}", "Namespace shared with another container.",
              evidence=v, cis=cid)
    caps_add = [str(c).upper().replace("CAP_", "") for c in _as_list(cfg.get("cap_add"))]
    for c in caps_add:
        sev, why = DANGEROUS_CAPS.get(c, ("low", "additional capability"))
        F("svc.cap_add", sev, tag + f"cap_add {c}", f"CAP_{c}: {why}.",
          "Drop it, or use cap_drop: [ALL] and add back only what is required.", evidence=c, cis="5.3")
    caps_drop = [str(c).upper() for c in _as_list(cfg.get("cap_drop"))]
    if "ALL" not in caps_drop:
        F("svc.cap_drop", "low", tag + "Capabilities not dropped (no cap_drop: [ALL])",
          "Default Docker capabilities include NET_RAW, MKNOD, CHOWN, SETUID …",
          "cap_drop: [ALL]  then cap_add only what is needed.", cis="5.3")
    sec = [str(x) for x in _as_list(cfg.get("security_opt"))]
    secj = " ".join(sec).replace("=", ":")
    if "seccomp:unconfined" in secj:
        F("svc.seccomp_off", "high", tag + "seccomp disabled (unconfined)",
          "Removes syscall filtering.", "Remove seccomp:unconfined.", cis="5.21")
    if "apparmor:unconfined" in secj:
        F("svc.apparmor_off", "high", tag + "AppArmor disabled (unconfined)",
          "Removes mandatory access control.", "Remove apparmor:unconfined.", cis="5.1")
    if "label:disable" in secj:
        F("svc.selinux_off", "high", tag + "SELinux labeling disabled", "", "Remove label:disable.", cis="5.2")
    if "no-new-privileges" not in secj:
        F("svc.nnp", "medium", tag + "no-new-privileges not set",
          "Processes can escalate via setuid binaries.",
          "security_opt: [\"no-new-privileges:true\"]", cis="5.25")
    if cfg.get("read_only") is not True:
        F("svc.read_only", "low", tag + "Root filesystem is writable",
          "A writable rootfs lets an attacker persist tooling.",
          "read_only: true  (+ tmpfs: [/tmp] for scratch space)", cis="5.12")
    user = str(cfg.get("user") or "")
    if re.match(r"^(root|0)(:|$)", user):
        F("svc.user_root", "high", tag + f"user: {user}", "Explicitly runs as root.",
          "user: \"10001:10001\"", cis="4.1")
    deploy = cfg.get("deploy") if isinstance(cfg.get("deploy"), dict) else {}
    res = deploy.get("resources") if isinstance(deploy.get("resources"), dict) else {}
    lim = res.get("limits") if isinstance(res.get("limits"), dict) else {}
    if not (cfg.get("mem_limit") or lim.get("memory")):
        F("svc.no_mem_limit", "medium", tag + "No memory limit",
          "A single container can exhaust host memory (DoS).",
          "mem_limit: 512m  or deploy.resources.limits.memory", cis="5.10")
    if not (cfg.get("cpus") or cfg.get("cpu_shares") or cfg.get("cpu_quota") or lim.get("cpus")):
        F("svc.no_cpu_limit", "low", tag + "No CPU limit", "",
          "cpus: \"1.0\"  or deploy.resources.limits.cpus", cis="5.11")
    if not (cfg.get("pids_limit") or lim.get("pids")):
        F("svc.no_pids_limit", "low", tag + "No PIDs limit", "Fork bombs can exhaust the host.",
          "pids_limit: 200", cis="5.28")
    for d in _as_list(cfg.get("devices")):
        F("svc.device", "medium", tag + f"Host device mapped: {d}",
          "Direct device access weakens isolation.", "Remove unless strictly required.",
          evidence=str(d), cis="5.17")
    sysctls = cfg.get("sysctls")
    for k, _ in (_env_items(sysctls) if sysctls else []):
        if k.startswith("kernel.") or k.startswith("net.ipv4.ip_forward"):
            F("svc.sysctl", "medium", tag + f"sysctl {k} set", "Kernel tunables changed for the container.",
              evidence=k)
    hc = cfg.get("healthcheck")
    if isinstance(hc, dict) and (hc.get("disable") is True):
        F("svc.healthcheck_off", "low", tag + "healthcheck disabled", cis="5.26")
    restart = str(cfg.get("restart") or "")
    if restart in ("always", "unless-stopped"):
        F("svc.restart", "info", tag + f"restart: {restart}",
          "CIS recommends on-failure with a retry cap so a crashing (or exploited) container "
          "does not loop forever.", "restart: on-failure:5", cis="5.14")
    return out


def _volume_source(v: Any) -> Tuple[str, str, bool, str]:
    """→ (source, target, read_only, type)."""
    if isinstance(v, dict):
        return (str(v.get("source") or ""), str(v.get("target") or ""),
                bool(v.get("read_only")), str(v.get("type") or "volume"))
    s = str(v)
    parts = s.split(":")
    if len(parts) >= 2 and re.match(r"^[A-Za-z]$", parts[0]) and parts[1].startswith(("\\", "/")):
        parts = [parts[0] + ":" + parts[1]] + parts[2:]  # windows drive letter
    src = parts[0] if len(parts) >= 2 else ""
    tgt = parts[1] if len(parts) >= 2 else parts[0]
    opts = parts[2] if len(parts) >= 3 else ""
    typ = "bind" if src.startswith(("/", ".", "~", "$")) or re.match(r"^[A-Za-z]:", src) else (
        "volume" if src else "anonymous")
    return src, tgt, "ro" in opts.split(","), typ


def audit_compose(text: str, target: str = "docker-compose.yml") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    data, warns = yaml_load(text)
    F = lambda *a, **k: out.append(finding("compose", *a, target=target, **k))  # noqa: E731
    for w in warns[:8]:
        F("compose.yaml_warning", "info", "YAML parser note", w)
    if not isinstance(data, dict):
        F("compose.invalid", "medium", "Compose file could not be parsed as a mapping",
          "Static checks limited to the secret scan.")
        out.extend(scan_text_secrets(text, target, "compose", "4.10"))
        return out
    services = data.get("services")
    if services is None and all(isinstance(v, dict) and ("image" in v or "build" in v) for v in data.values() if v):
        services = data  # compose v1 (no services key)
        F("compose.v1", "info", "Legacy compose v1 format (no 'services:' key)")
    if not isinstance(services, dict) or not services:
        F("compose.no_services", "info", "No services defined")
        out.extend(scan_text_secrets(text, target, "compose", "4.10"))
        return out

    line_of: Dict[str, int] = {}
    for n, ln in enumerate(text.splitlines(), 1):
        m = re.match(r"^\s{1,8}([A-Za-z0-9_.\-]+)\s*:\s*$", ln)
        if m and m.group(1) in services and m.group(1) not in line_of:
            line_of[m.group(1)] = n

    base_dir = Path(target).parent if target else Path(".")
    for name, svc in services.items():
        if not isinstance(svc, dict):
            F("compose.bad_service", "info", f"[{name}] service definition is not a mapping")
            continue
        ln = line_of.get(str(name), 0)
        tag = f"[{name}] "
        img = str(svc.get("image") or "")
        if img and "build" not in svc:
            ref = parse_image_ref(img)
            if "$" in img:
                ref = {"digest": "var", "tag": "", "repo": img}
            if ref["digest"]:
                if ref["digest"] != "var":
                    F("compose.image_digest", "pass", tag + "image pinned by digest", line=ln, cis="4.2")
            elif not ref["tag"] or ref["tag"] == "latest":
                F("compose.image_latest", "medium", tag + f"image '{img}' uses :latest",
                  "Deployments are not reproducible.", f"image: {ref['repo']}:<version>@sha256:<digest>",
                  evidence=img, line=ln, cis="4.2")
        out.extend(audit_service_runtime(svc, "compose", target, str(name), ln))

        # ports
        for p in _as_list(svc.get("ports")):
            pp = _parse_port(p)
            pub = pp["published"]
            if not pub:
                continue
            hip = pp["host_ip"]
            if hip in ("", "0.0.0.0", "::"):
                sev = "medium"
                tp = _port_num(pp["target"])
                if tp in _DANGEROUS_PORTS:
                    sev = "high"
                F("compose.port_all_ifaces", sev,
                  tag + f"port {pub}->{pp['target']} published on all interfaces",
                  "Binding to 0.0.0.0 exposes the service on every host interface, and Docker's "
                  "iptables rules bypass ufw/firewalld." +
                  (f" Target is {_DANGEROUS_PORTS[tp]}." if tp in _DANGEROUS_PORTS else ""),
                  f"\"127.0.0.1:{pub}:{pp['target']}\"  (or put a reverse proxy in front)",
                  evidence=str(p), line=ln, cis="5.13")
            if 0 <= _port_num(pub) < 1024 and _port_num(pub) not in (80, 443):
                F("compose.privileged_port", "low", tag + f"privileged host port {pub}",
                  evidence=str(p), line=ln, cis="5.7")

        # volumes
        for v in _as_list(svc.get("volumes")):
            src, tgt, ro, typ = _volume_source(v)
            if typ != "bind":
                continue
            c = classify_host_path(src)
            if c:
                matched, sev, why, cid = c
                if ro and sev != "critical":
                    sev = {"high": "medium", "medium": "low"}.get(sev, sev)
                if ro and matched.endswith("docker.sock"):
                    why += " (read-only does NOT protect the API)"
                F("compose.sensitive_mount", sev, tag + f"bind-mounts {src} → {tgt}" + (" (ro)" if ro else ""),
                  f"Host {why} is exposed inside the container.",
                  "Remove the bind mount or use a narrowly-scoped named volume.",
                  evidence=str(v), line=ln, cis=cid)
            elif not ro and src.startswith("/"):
                F("compose.bind_rw", "info", tag + f"read-write bind mount {src}",
                  "Consider :ro if the container only reads it.", evidence=str(v), line=ln, cis="5.5")

        # env
        for k, v in _env_items(svc.get("environment")):
            for f in check_kv_secret(k, v, "compose", target, ln, "environment", "4.10"):
                f["title"] = tag + f["title"]
                out.append(f)
        for ef in _as_list(svc.get("env_file")):
            path = ef.get("path") if isinstance(ef, dict) else ef
            if not path:
                continue
            ep = (base_dir / str(path)).expanduser() if not str(path).startswith("/") else Path(str(path))
            F("compose.env_file", "info", tag + f"env_file: {path}",
              "env_file values become plain container environment (visible via docker inspect).",
              "Prefer `secrets:` for credentials.", evidence=str(path), line=ln)
            out.extend(audit_env_file(ep, category="compose"))
        if svc.get("secrets"):
            F("compose.uses_secrets", "pass", tag + "uses compose secrets", line=ln)
        if "build" in svc:
            b = svc["build"]
            bctx = b.get("context", ".") if isinstance(b, dict) else str(b)
            bdf = b.get("dockerfile", "Dockerfile") if isinstance(b, dict) else "Dockerfile"
            bargs = b.get("args") if isinstance(b, dict) else None
            for k, v in _env_items(bargs):
                for f in check_kv_secret(k, v, "compose", target, ln, "build arg", "4.10"):
                    f["title"] = tag + f["title"]
                    out.append(f)
            dfp = (base_dir / str(bctx) / str(bdf))
            F("compose.build", "info", tag + f"built from {bctx}/{bdf}",
              "Audit that Dockerfile too (use --path to scan the directory).", evidence=str(dfp), line=ln)
        if str(svc.get("logging", {}).get("driver") if isinstance(svc.get("logging"), dict) else "") == "none":
            F("compose.logging_none", "low", tag + "logging driver 'none'", "Logs are discarded.",
              line=ln, cis="2.12")

    # top-level secrets defined from environment / files
    sec = data.get("secrets")
    if isinstance(sec, dict):
        for sname, sdef in sec.items():
            if isinstance(sdef, dict) and sdef.get("file"):
                sp = (base_dir / str(sdef["file"]))
                try:
                    if sp.is_file() and stat.S_IMODE(sp.stat().st_mode) & 0o044:
                        F("compose.secret_file_perms", "medium",
                          f"Secret file {sdef['file']} is group/world readable",
                          "", f"chmod 600 {sp}", evidence=oct(stat.S_IMODE(sp.stat().st_mode)))
                except OSError:
                    pass
    nets = data.get("networks")
    if isinstance(nets, dict):
        for nname, ndef in nets.items():
            if isinstance(ndef, dict) and ndef.get("driver") == "host":
                F("compose.net_host", "high", f"network '{nname}' uses the host driver", cis="5.9")

    # regex sweep (catches secrets in commands, labels etc.)
    for s in scan_text_secrets(text, target, "compose", "4.10"):
        if not any(o["evidence"] == s["evidence"] for o in out):
            out.append(s)
    return out


def audit_env_file(path: Path, category: str = "secrets") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    txt = read_text(path, 512)
    tgt = str(path)
    if txt is None:
        if not path.exists():
            out.append(finding(category, "env.missing", "info", f"env file not found: {path.name}",
                               target=tgt))
        return out
    for n, k, v in parse_dotenv(txt):
        out.extend(check_kv_secret(k, v, category, tgt, n, "env-file variable", "4.10"))
    for s in scan_text_secrets(txt, tgt, category, "4.10"):
        if not any(o["line"] == s["line"] for o in out):
            out.append(s)
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o004 and any(f["severity"] in ("high", "critical") for f in out):
            out.append(finding(category, "env.world_readable", "medium",
                               f"{path.name} with secrets is world-readable",
                               "", f"chmod 600 {path}", evidence=oct(mode), target=tgt))
    except OSError:
        pass
    return out


def load_inspect_json(text: str) -> List[Dict[str, Any]]:
    """Accept `docker inspect` output (array), a single object, or JSON lines."""
    t = str(text).strip()
    if not t:
        return []
    try:
        v = json.loads(t)
        if isinstance(v, list):
            return [x for x in v if isinstance(x, dict)]
        if isinstance(v, dict):
            return [v]
    except ValueError:
        pass
    res = []
    for ln in t.splitlines():
        ln = ln.strip()
        if ln.startswith("{"):
            try:
                o = json.loads(ln)
                if isinstance(o, dict):
                    res.append(o)
            except ValueError:
                continue
    return res


def is_container_obj(o: Dict[str, Any]) -> bool:
    return "HostConfig" in o or "State" in o


def docker_json(args: List[str]) -> Tuple[Optional[Any], str]:
    usable, why = docker_available()
    if not usable:
        return None, why
    rc, out, er = run_cmd([docker_bin() or "docker"] + args)
    if rc != 0:
        return None, short(er or out or f"exit {rc}", 160)
    try:
        return json.loads(out), ""
    except ValueError:
        objs = load_inspect_json(out)
        return (objs, "") if objs else (None, "unparseable docker output")


def list_image_ids() -> Tuple[List[str], str]:
    usable, why = docker_available()
    if not usable:
        return [], why
    rc, out, er = run_cmd([docker_bin() or "docker", "images", "-q", "--no-trunc"])
    if rc != 0:
        return [], short(er, 160)
    ids = []
    for x in out.split():
        if x not in ids:
            ids.append(x)
    return ids, ""


def _chunks(seq: List[str], n: int) -> List[List[str]]:
    return [seq[i:i + n] for i in range(0, len(seq), n)]


def inspect_all_images() -> Tuple[List[Dict[str, Any]], str]:
    ids, why = list_image_ids()
    if not ids:
        return [], why or "no local images"
    res: List[Dict[str, Any]] = []
    for ch in _chunks(ids, 40):
        data, e = docker_json(["image", "inspect"] + ch)
        if isinstance(data, list):
            res.extend(x for x in data if isinstance(x, dict))
        elif e:
            return res, e
    return res, ""


def image_label(o: Dict[str, Any]) -> str:
    tags = o.get("RepoTags") or []
    if tags and tags[0] != "<none>:<none>":
        return str(tags[0])
    dg = o.get("RepoDigests") or []
    if dg:
        return str(dg[0])[:60]
    return str(o.get("Id", "?"))[7:19] or "?"


def audit_image(o: Dict[str, Any], source: str = "docker") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    name = image_label(o)
    cfg = o.get("Config") or o.get("ContainerConfig") or {}
    if not isinstance(cfg, dict):
        cfg = {}
    F = lambda *a, **k: out.append(finding("image", *a, target=name, **k))  # noqa: E731

    tags = [t for t in (o.get("RepoTags") or []) if t != "<none>:<none>"]
    if not tags:
        F("img.dangling", "info", "Dangling / untagged image",
          "Unused images waste space and may hide old vulnerable software.",
          "docker image prune", evidence=str(o.get("Id", ""))[:19])
    for t in tags:
        if t.endswith(":latest"):
            F("img.latest", "low", f"Tagged :latest ({t})",
              "Hard to know which version is deployed.", "Tag with an immutable version.",
              evidence=t, cis="4.2")
    user = str(cfg.get("User") or "")
    if not user or re.match(r"^(root|0)(:|$)", user):
        F("img.root", "high", "Image runs as root by default",
          f"Config.User is '{user or '(empty)'}'.", "Add USER <non-root> to the Dockerfile.",
          evidence=user or "(empty)", cis="4.1")
    else:
        F("img.user", "pass", f"Default user {user}", cis="4.1")
    ports = list((cfg.get("ExposedPorts") or {}).keys())
    for p in ports:
        n = _port_num(p)
        if n in _DANGEROUS_PORTS:
            F("img.sensitive_port", "medium", f"Exposes {p} ({_DANGEROUS_PORTS[n]})",
              evidence=p, cis="5.6" if n == 22 else "5.7")
        elif 0 < n < 1024 and n not in (80, 443):
            F("img.privileged_port", "low", f"Exposes privileged port {p}",
              "Requires root/CAP_NET_BIND_SERVICE to bind.", "Use a port ≥ 1024.", evidence=p, cis="5.7")
    size = o.get("Size") or o.get("VirtualSize") or 0
    try:
        size = int(size)
    except (TypeError, ValueError):
        size = 0
    lim = int(CONFIG.get("max_image_mb", 1000)) * 1024 * 1024
    if size > lim:
        F("img.large", "low", f"Large image ({human_size(size)})",
          f"Above the {CONFIG.get('max_image_mb')} MB threshold — likely unnecessary packages.",
          "Use slim/distroless bases and multi-stage builds.", evidence=human_size(size), cis="4.3")
    for e in cfg.get("Env") or []:
        if isinstance(e, str) and "=" in e:
            k, v = e.split("=", 1)
            for f in check_kv_secret(k, v, "image", name, 0, "ENV", "4.10"):
                out.append(f)
    vols = list((cfg.get("Volumes") or {}).keys())
    for v in vols:
        c = classify_host_path(v)
        if c and c[1] in ("critical", "high"):
            F("img.volume_sensitive", "medium", f"Declares VOLUME {v}", c[2], evidence=v, cis="5.5")
    if vols:
        F("img.volumes", "info", f"{len(vols)} volume(s) declared", ", ".join(vols[:6]))
    hc = cfg.get("Healthcheck")
    if not hc or (isinstance(hc, dict) and (hc.get("Test") or [""])[0] == "NONE"):
        F("img.no_healthcheck", "low", "No HEALTHCHECK in image", cis="4.6")
    labels = cfg.get("Labels") or {}
    if isinstance(labels, dict):
        for k, v in labels.items():
            for f in check_kv_secret(str(k), str(v), "image", name, 0, "LABEL", "4.10"):
                out.append(f)
    created = str(o.get("Created") or "")
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", created)
    if m:
        try:
            age = (datetime.now(timezone.utc) - datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                                                         tzinfo=timezone.utc)).days
            if age > 365:
                F("img.old", "medium", f"Image built {age} days ago",
                  "Old images accumulate unpatched CVEs.", "Rebuild on a current base image.",
                  evidence=created[:10])
            elif age > 180:
                F("img.aging", "low", f"Image built {age} days ago", "Consider rebuilding.",
                  evidence=created[:10])
        except ValueError:
            pass
    ep = " ".join(str(x) for x in (cfg.get("Entrypoint") or []) + (cfg.get("Cmd") or []))
    if re.search(r"\bsshd\b", ep):
        F("img.sshd", "high", "Image starts sshd", evidence=short(ep), cis="5.6")
    if source == "docker" and docker_available()[0]:
        out.extend(_image_history_secrets(o, name))
    return out


def _image_history_secrets(o: Dict[str, Any], name: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    iid = str(o.get("Id") or "")
    if not iid:
        return out
    rc, txt, _ = run_cmd([docker_bin() or "docker", "history", "--no-trunc", "--format",
                          "{{.CreatedBy}}", iid], timeout=min(20.0, float(CONFIG.get("timeout", 15))))
    if rc != 0:
        return out
    for f in scan_text_secrets(txt, name, "image", "4.10"):
        f["title"] += " in image history"
        out.append(f)
    return out


def audit_images(objs: Optional[List[Dict[str, Any]]] = None) -> Tuple[List[Dict[str, Any]], List[str]]:
    notes: List[str] = []
    src = "file"
    if objs is None:
        objs, why = inspect_all_images()
        src = "docker"
        if why:
            notes.append(why)
    out: List[Dict[str, Any]] = []
    imgs = [o for o in objs if not is_container_obj(o)]
    for o in imgs:
        out.extend(audit_image(o, src))
    if not imgs:
        out.append(finding("image", "img.none", "info", "No images inspected",
                           "; ".join(notes) or "Input contained no image objects."))
    return out, notes


def list_containers(all_: bool = False) -> Tuple[List[Dict[str, str]], str]:
    usable, why = docker_available()
    if not usable:
        return [], why
    cmd = [docker_bin() or "docker", "ps", "--no-trunc", "--format", "{{json .}}"]
    if all_:
        cmd.insert(2, "-a")
    rc, out, er = run_cmd(cmd)
    if rc != 0:
        return [], short(er, 160)
    rows = []
    for ln in out.splitlines():
        try:
            o = json.loads(ln)
            if isinstance(o, dict):
                rows.append(o)
        except ValueError:
            continue
    return rows, ""


def inspect_containers(all_: bool = False) -> Tuple[List[Dict[str, Any]], str]:
    rows, why = list_containers(all_)
    if not rows:
        return [], why or "no running containers"
    ids = [str(r.get("ID")) for r in rows if r.get("ID")]
    res: List[Dict[str, Any]] = []
    for ch in _chunks(ids, 40):
        data, e = docker_json(["container", "inspect"] + ch)
        if isinstance(data, list):
            res.extend(x for x in data if isinstance(x, dict))
        elif e:
            return res, e
    return res, ""


def container_to_compose(o: Dict[str, Any]) -> Dict[str, Any]:
    """Map `docker inspect` container JSON to compose-style keys so the
    shared runtime checks can be reused."""
    hc = o.get("HostConfig") or {}
    cfg = o.get("Config") or {}
    if not isinstance(hc, dict):
        hc = {}
    if not isinstance(cfg, dict):
        cfg = {}
    nm = str(hc.get("NetworkMode") or "")
    sec = list(hc.get("SecurityOpt") or [])
    rp = hc.get("RestartPolicy") or {}
    out: Dict[str, Any] = {
        "privileged": bool(hc.get("Privileged")),
        "network_mode": "host" if nm == "host" else nm,
        "pid": "host" if str(hc.get("PidMode") or "") == "host" else str(hc.get("PidMode") or ""),
        "ipc": "host" if str(hc.get("IpcMode") or "") == "host" else "",
        "uts": "host" if str(hc.get("UTSMode") or "") == "host" else "",
        "userns_mode": "host" if str(hc.get("UsernsMode") or "") == "host" else "",
        "cap_add": list(hc.get("CapAdd") or []),
        "cap_drop": list(hc.get("CapDrop") or []),
        "security_opt": [s.replace("=", ":", 1) for s in sec],
        "read_only": bool(hc.get("ReadonlyRootfs")),
        "user": str(cfg.get("User") or ""),
        "mem_limit": hc.get("Memory") or 0,
        "cpus": hc.get("NanoCpus") or 0,
        "cpu_shares": hc.get("CpuShares") or 0,
        "cpu_quota": hc.get("CpuQuota") or 0,
        "pids_limit": hc.get("PidsLimit") if (hc.get("PidsLimit") or 0) > 0 else 0,
        "devices": [f"{d.get('PathOnHost')}:{d.get('PathInContainer')}" for d in (hc.get("Devices") or [])
                    if isinstance(d, dict)],
        "restart": str(rp.get("Name") or "") if isinstance(rp, dict) else "",
    }
    if o.get("AppArmorProfile") == "unconfined" and "apparmor:unconfined" not in out["security_opt"]:
        out["security_opt"].append("apparmor:unconfined")
    if not cfg.get("Healthcheck"):
        out["healthcheck"] = None
    return out


def audit_container(o: Dict[str, Any]) -> List[Dict[str, Any]]:
    name = str(o.get("Name") or o.get("Id", "?")[:12]).lstrip("/")
    cfgc = container_to_compose(o)
    out = audit_service_runtime(cfgc, "container", name, name)
    # the generic "user: root" check only fires on explicit root; for running
    # containers an empty User also means root.
    if not cfgc["user"]:
        out.append(finding("container", "ctr.root", "medium", f"[{name}] runs as root (no user set)",
                           "Neither the image nor `docker run --user` sets a non-root user.",
                           "docker run --user 10001:10001 …", cis="4.1", target=name))
    hc = o.get("HostConfig") or {}
    for m in o.get("Mounts") or []:
        if not isinstance(m, dict):
            continue
        src = str(m.get("Source") or "")
        ro = not m.get("RW", True)
        if m.get("Type") != "bind":
            continue
        c = classify_host_path(src)
        if c:
            matched, sev, why, cid = c
            if ro and sev != "critical":
                sev = {"high": "medium", "medium": "low"}.get(sev, sev)
            out.append(finding("container", "ctr.sensitive_mount", sev,
                               f"[{name}] host {src} mounted at {m.get('Destination')}" + (" (ro)" if ro else ""),
                               f"Exposes {why}.", "Remove the bind mount.", evidence=src, cis=cid, target=name))
    for hip_port, binds in ((hc.get("PortBindings") or {}) if isinstance(hc.get("PortBindings"), dict) else {}).items():
        for b in binds or []:
            if not isinstance(b, dict):
                continue
            hip = str(b.get("HostIp") or "")
            hp = str(b.get("HostPort") or "")
            if hip in ("", "0.0.0.0", "::"):
                tp = _port_num(hip_port)
                out.append(finding("container", "ctr.port_all_ifaces",
                                   "high" if tp in _DANGEROUS_PORTS else "medium",
                                   f"[{name}] {hp}->{hip_port} published on all interfaces",
                                   "Reachable from every network the host is on (bypasses ufw).",
                                   f"-p 127.0.0.1:{hp}:{hip_port}", evidence=f"{hip or '0.0.0.0'}:{hp}",
                                   cis="5.13", target=name))
            if 0 < _port_num(hp) < 1024 and _port_num(hp) not in (80, 443):
                out.append(finding("container", "ctr.privileged_port", "low",
                                   f"[{name}] privileged host port {hp}", cis="5.7", target=name))
    cfg = o.get("Config") or {}
    env = [e for e in (cfg.get("Env") or []) if isinstance(e, str) and "=" in e]
    secret_envs = []
    for e in env:
        k, v = e.split("=", 1)
        fs = check_kv_secret(k, v, "container", name, 0, "environment", "4.10")
        for f in fs:
            f["title"] = f"[{name}] " + f["title"]
        out.extend(fs)
        if fs:
            secret_envs.append(k)
    rp = str(((hc.get("RestartPolicy") or {}) if isinstance(hc.get("RestartPolicy"), dict) else {}).get("Name") or "")
    if rp in ("always", "unless-stopped") and secret_envs:
        out.append(finding("container", "ctr.restart_secrets", "medium",
                           f"[{name}] restart={rp} with secrets in environment",
                           "Long-lived, auto-restarting container keeps plaintext credentials in its "
                           "config (" + ", ".join(secret_envs[:5]) + ").",
                           "Move credentials to Docker secrets / files and use on-failure:5.",
                           cis="5.14", target=name))
    if hc.get("OomKillDisable"):
        out.append(finding("container", "ctr.oom_disabled", "medium", f"[{name}] OOM killer disabled",
                           "With no memory limit this can hang the host.", target=name))
    st = o.get("State") or {}
    if isinstance(st, dict) and (st.get("Health") or {}).get("Status") == "unhealthy":
        out.append(finding("container", "ctr.unhealthy", "low", f"[{name}] is unhealthy",
                           target=name, cis="5.26"))
    return out


def audit_containers(objs: Optional[List[Dict[str, Any]]] = None) -> Tuple[List[Dict[str, Any]], List[str]]:
    notes: List[str] = []
    if objs is None:
        objs, why = inspect_containers()
        if why:
            notes.append(why)
    out: List[Dict[str, Any]] = []
    ctrs = [o for o in objs if is_container_obj(o)]
    for o in ctrs:
        out.extend(audit_container(o))
    if not ctrs:
        out.append(finding("container", "ctr.none", "info", "No containers inspected",
                           "; ".join(notes) or "Input contained no container objects."))
    return out, notes


_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache",
              "dist", "build", ".terraform", ".idea", ".vscode", "vendor", "target", ".cache"}


DOCKERFILE_GLOBS = ["Dockerfile", "Dockerfile.*", "*.Dockerfile", "*.dockerfile", "Containerfile",
                    "Containerfile.*", "dockerfile"]


COMPOSE_GLOBS = ["docker-compose.yml", "docker-compose.yaml", "docker-compose.*.yml",
                 "docker-compose.*.yaml", "compose.yml", "compose.yaml", "compose.*.yml",
                 "compose.*.yaml", "podman-compose.yml"]


ENV_GLOBS = [".env", ".env.*", "*.env"]


def _match_any(name: str, globs: List[str]) -> bool:
    return any(fnmatch.fnmatch(name, g) for g in globs)


def discover(root: Path, max_depth: Optional[int] = None) -> Dict[str, List[Path]]:
    """Walk `root` and classify container-related files."""
    depth = int(max_depth if max_depth is not None else CONFIG.get("max_depth", 6))
    found: Dict[str, List[Path]] = {"dockerfile": [], "compose": [], "env": [], "daemon": [], "inspect": []}
    root = root.expanduser()
    if root.is_file():
        found[classify_file(root) or "dockerfile"].append(root)
        return found
    base_depth = len(root.resolve().parts) if root.exists() else 0
    count = 0
    try:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            cur = len(Path(dirpath).resolve().parts) - base_depth
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".") or d == ".docker")
            if cur >= depth:
                dirnames[:] = []
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                kind = classify_file(p)
                if kind:
                    found[kind].append(p)
                    count += 1
                    if count > 2000:
                        return found
    except OSError:
        pass
    return found


def classify_file(p: Path) -> Optional[str]:
    n = p.name
    if _match_any(n, COMPOSE_GLOBS):
        return "compose"
    if _match_any(n, DOCKERFILE_GLOBS) and not n.endswith((".md", ".txt", ".bak", ".orig", ".swp")):
        return "dockerfile"
    if _match_any(n, ENV_GLOBS) and not n.endswith((".example", ".sample", ".template", ".dist")):
        return "env"
    if n == "daemon.json":
        return "daemon"
    if n.endswith((".yml", ".yaml")):
        head = read_text(p, 256) or ""
        if re.search(r"(?m)^services\s*:", head) and re.search(r"(?m)^\s+(image|build)\s*:", head):
            return "compose"
    if n.endswith(".json") and ("inspect" in n.lower()):
        return "inspect"
    return None


def audit_path(root: Path) -> Tuple[List[Dict[str, Any]], Dict[str, List[Path]]]:
    found = discover(root)
    out: List[Dict[str, Any]] = []
    for p in found["dockerfile"]:
        txt = read_text(p)
        if txt is None:
            out.append(finding("dockerfile", "df.unreadable", "info", f"Cannot read {p}", target=str(p)))
            continue
        out.extend(lint_dockerfile(txt, str(p)))
    for p in found["compose"]:
        txt = read_text(p)
        if txt is None:
            out.append(finding("compose", "compose.unreadable", "info", f"Cannot read {p}", target=str(p)))
            continue
        out.extend(audit_compose(txt, str(p)))
    seen_env = {f["target"] for f in out if f["category"] == "compose" and f["check"].startswith("env")}
    for p in found["env"]:
        if str(p) in seen_env:
            continue
        out.extend(audit_env_file(p))
    for p in found["daemon"]:
        txt = read_text(p, 512)
        try:
            d = json.loads(txt or "{}")
            if isinstance(d, dict):
                out.extend(analyze_daemon_json(d, str(p)))
        except ValueError:
            out.append(finding("daemon", "daemon_json.invalid", "medium", f"{p.name} is not valid JSON",
                               target=str(p)))
    for p in found["inspect"]:
        objs = load_inspect_json(read_text(p, 20480) or "")
        out.extend(audit_images([o for o in objs if not is_container_obj(o)])[0] if any(
            not is_container_obj(o) for o in objs) else [])
        out.extend(audit_containers([o for o in objs if is_container_obj(o)])[0] if any(
            is_container_obj(o) for o in objs) else [])
    if not any(found.values()):
        out.append(finding("secrets", "path.nothing", "info", f"No container files found under {root}",
                           "Looked for Dockerfile*, Containerfile, *compose*.yml, .env, daemon.json."))
    return out, found


def secrets_only(root: Path) -> List[Dict[str, Any]]:
    """Dedicated secret sweep over container-related files."""
    found = discover(root)
    out: List[Dict[str, Any]] = []
    for kind in ("dockerfile", "compose", "env", "daemon"):
        for p in found[kind]:
            txt = read_text(p)
            if txt is None:
                continue
            if kind == "env":
                out.extend(audit_env_file(p, "secrets"))
                continue
            out.extend(scan_text_secrets(txt, str(p), "secrets", "4.10"))
            if kind == "dockerfile":
                for i in parse_dockerfile(txt):
                    if i.cmd in ("ENV", "ARG"):
                        for k, v in parse_kv_pairs(i.args):
                            out.extend(check_kv_secret(k, v, "secrets", str(p), i.line, i.cmd))
            elif kind == "compose":
                data, _ = yaml_load(txt)
                svcs = data.get("services") if isinstance(data, dict) else None
                if isinstance(svcs, dict):
                    for sn, sv in svcs.items():
                        if isinstance(sv, dict):
                            for k, v in _env_items(sv.get("environment")):
                                out.extend(check_kv_secret(k, v, "secrets", str(p), 0, f"[{sn}] environment"))
    # docker CLI credentials stored in plaintext
    dcfg = Path.home() / ".docker" / "config.json"
    txt = read_text(dcfg, 256)
    if txt:
        try:
            d = json.loads(txt)
            auths = d.get("auths") if isinstance(d, dict) else None
            if isinstance(auths, dict):
                plain = [r for r, a in auths.items() if isinstance(a, dict) and a.get("auth")]
                if plain and not d.get("credsStore") and not d.get("credHelpers"):
                    out.append(finding("secrets", "docker.config_plain_auth", "high",
                                       f"Registry credentials stored base64 in ~/.docker/config.json",
                                       "Registries: " + ", ".join(plain[:6]),
                                       "Configure a credential helper (credsStore: pass/secretservice/desktop).",
                                       evidence=", ".join(plain[:6]), target=str(dcfg)))
        except ValueError:
            pass
    if not out:
        out.append(finding("secrets", "secrets.none", "pass", "No secrets found in container files",
                           target=str(root)))
    return out
