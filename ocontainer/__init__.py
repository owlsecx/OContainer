# OContainer — offline container / Dockerfile & image configuration auditor.
#
# Audits Dockerfiles, Compose files and container/runtime configuration for
# hardening gaps: running as root, privileged / capability grants, exposed
# secrets, unpinned base images, host mounts and misconfigured security options.
# Read-only and offline.
#
# Author  : khaled.s.haddad
# Website : owlsec.org
# License : GPL-3.0

__version__ = "1.0.1"
__author__ = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
