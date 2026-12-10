from __future__ import annotations

from typing import Any, Dict, List

from .ansi_colour_system import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]


_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}


_SEV_PENALTY: Dict[str, int] = {
    "critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0, "pass": 0,
}


_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}


_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}


CATEGORIES: Dict[str, str] = {
    "daemon":     "Docker Daemon & Host",
    "dockerfile": "Dockerfile",
    "image":      "Images",
    "container":  "Running Containers",
    "compose":    "Docker Compose",
    "secrets":    "Secrets",
}


CIS: Dict[str, str] = {
    "1.1.1":  "Ensure a separate partition for containers has been created",
    "1.1.3":  "Ensure auditing is configured for the Docker daemon",
    "1.1.18": "Ensure auditing is configured for /var/run/docker.sock",
    "2.1":    "Run the Docker daemon as a non-root user, if possible (rootless)",
    "2.2":    "Ensure network traffic is restricted between containers on the default bridge (icc)",
    "2.3":    "Ensure the logging level is set to 'info'",
    "2.5":    "Ensure insecure registries are not used",
    "2.6":    "Ensure aufs storage driver is not used",
    "2.7":    "Ensure TLS authentication for the Docker daemon is configured",
    "2.9":    "Enable user namespace support (userns-remap)",
    "2.12":   "Ensure centralized and remote logging is configured",
    "2.13":   "Ensure live restore is enabled",
    "2.14":   "Ensure Userland Proxy is disabled",
    "2.16":   "Ensure that experimental features are not implemented in production",
    "2.17":   "Ensure containers are restricted from acquiring new privileges",
    "3.15":   "Ensure that the Docker socket file ownership is set to root:docker",
    "3.16":   "Ensure that the Docker socket file permissions are set to 660 or more restrictive",
    "3.17":   "Ensure that daemon.json file ownership is set to root:root",
    "3.18":   "Ensure that daemon.json file permissions are set to 644 or more restrictive",
    "4.1":    "Ensure that a user for the container has been created",
    "4.2":    "Ensure that containers use only trusted base images",
    "4.3":    "Ensure that unnecessary packages are not installed in the container",
    "4.6":    "Ensure that HEALTHCHECK instructions have been added to container images",
    "4.7":    "Ensure update instructions are not used alone in the Dockerfile",
    "4.8":    "Ensure setuid and setgid permissions are removed",
    "4.9":    "Ensure that COPY is used instead of ADD in Dockerfiles",
    "4.10":   "Ensure secrets are not stored in Dockerfiles",
    "4.11":   "Ensure only verified packages are installed",
    "5.1":    "Ensure AppArmor profile is enabled (if applicable)",
    "5.2":    "Ensure SELinux security options are set (if applicable)",
    "5.3":    "Ensure that Linux kernel capabilities are restricted within containers",
    "5.4":    "Ensure that privileged containers are not used",
    "5.5":    "Ensure sensitive host system directories are not mounted on containers",
    "5.6":    "Ensure sshd is not run within containers",
    "5.7":    "Ensure privileged ports are not mapped within containers",
    "5.9":    "Ensure that the host's network namespace is not shared",
    "5.10":   "Ensure that the memory usage for containers is limited",
    "5.11":   "Ensure that CPU priority is set appropriately on containers",
    "5.12":   "Ensure that the container's root filesystem is mounted as read only",
    "5.13":   "Ensure that incoming container traffic is bound to a specific host interface",
    "5.14":   "Ensure that the 'on-failure' container restart policy is set to '5'",
    "5.15":   "Ensure that the host's process namespace is not shared",
    "5.16":   "Ensure that the host's IPC namespace is not shared",
    "5.17":   "Ensure that host devices are not directly exposed to containers",
    "5.20":   "Ensure that the host's UTS namespace is not shared",
    "5.21":   "Ensure the default seccomp profile is not Disabled",
    "5.25":   "Ensure that the container is restricted from acquiring additional privileges",
    "5.26":   "Ensure that container health is checked at runtime",
    "5.28":   "Ensure that the PIDs cgroup limit is used",
    "5.31":   "Ensure that the Docker socket is not mounted inside any containers",
}


def finding(category: str, check: str, severity: str, title: str,
            detail: str = "", fix: str = "", evidence: str = "",
            cis: str = "", target: str = "", line: int = 0) -> Dict[str, Any]:
    if severity not in _SEV_PENALTY:
        severity = "info"
    return {
        "category": category, "check": check, "severity": severity,
        "title": title, "detail": detail, "fix": fix, "evidence": evidence,
        "cis": cis, "cis_title": CIS.get(cis, ""), "target": target, "line": int(line or 0),
    }


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))


def sev_at_least(sev: str, threshold: str) -> bool:
    """True if `sev` is as severe as `threshold` or worse."""
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(threshold, 99)
