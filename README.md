<h1 align="center">🦉 OContainer</h1>

<p align="center"><b>Docker / OCI Container Security Auditor</b><br/>
daemon exposure · Dockerfile lint · Compose · images & containers · secrets · CIS-mapped</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OContainer/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only hosts, images and projects you own or are authorised to assess. OContainer is read-only. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OContainer is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OContainer audits Docker / OCI container setups for the hardening mistakes that make
a container a soft target or a host-escape risk: an exposed Docker daemon, Dockerfiles
that run as root or pull `:latest`, Compose services with `privileged` or dangerous
capabilities, baked-in secrets and sensitive host mounts. It reads files and, when asked,
queries the local `docker` CLI read-only; every finding is mapped to the CIS Docker
Benchmark and rolled up into a score and grade. **Standard library only.**

---

## 💭 Why I built this

"It works in Docker" usually also means "it runs as root, mounts the Docker
socket, and pulls `:latest`." Those footguns live across the daemon config, the
Dockerfile, the Compose file and the run flags, and each one is easy to miss. I wanted
one auditor that checks all of them the same way, maps them to the CIS Docker
Benchmark and grades the result — and that never changes anything on the host it is
auditing. That is OContainer.

---

## ✨ Features

- **Daemon exposure** — `docker.sock` permissions, TCP 2375/2376, `daemon.json` hardening, auditd rules
- **Dockerfile linter** — root user, `:latest` / unpinned bases, `ADD`, `curl | bash`, ENV/ARG secrets, apt hygiene, `HEALTHCHECK`
- **Compose auditor** — privileged services, capabilities, host mounts, security options
- **Images & running containers** — live via the `docker` CLI, or offline from `docker inspect` JSON
- **Secrets scanner** with masking (`--no-mask` to reveal)
- **CIS Docker mapping**, weighted score and A–F grade
- **Reports** — TXT, Markdown, JSON, CSV; `--fail-on` / `--min-severity` CI gates

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)
- Optional: the `docker` CLI, only for live `--images` / `--containers` audits

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OContainer` from the
[v1.0 release](https://github.com/owlsecx/OContainer/releases/tag/v1.0):

```bash
chmod +x OContainer
./OContainer --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OContainer.git
cd OContainer
python3 -m ocontainer --help        # run in place
pip install .                  # or install the `OContainer` command
```

---

## 🚀 Usage

```bash
OContainer                                       # interactive menu
OContainer --daemon                              # host Docker daemon exposure audit
OContainer --dockerfile ./Dockerfile             # lint a Dockerfile
OContainer --compose docker-compose.yml          # audit a compose file
OContainer --images                              # inspect local images (needs docker)
OContainer --images --inspect-file img.json      # offline image audit
OContainer --containers                          # audit running containers
OContainer --path ./project --json -o r.json     # auto-discover container files
OContainer --path . --format md -o report.md --fail-on high
OContainer --secrets .                           # secrets sweep only
OContainer --version
```

Exit codes: `0` ok · `1` error · `2` findings at or above `--fail-on`.

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ocontainer/`), standard library only:

```
LICENSE
README.md
pyproject.toml
.gitignore
OContainer.desktop
ocontainer/
ocontainer/__init__.py
ocontainer/__main__.py
ocontainer/ansi_colour_system.py
ocontainer/cli_mode.py
ocontainer/configuration.py
ocontainer/entry_point.py
ocontainer/export.py
ocontainer/finding_model.py
ocontainer/generic_helpers.py
ocontainer/interactive_modules.py
ocontainer/menu.py
ocontainer/rendering.py
ocontainer/scoring_aggregation.py
ocontainer/secret_patterns_shared_by_every_module.py
ocontainer/ui_primitives.py
```

---

## 🔍 Transparency

OContainer is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OContainer/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OContainer is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
