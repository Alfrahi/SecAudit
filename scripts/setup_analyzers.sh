#!/usr/bin/env bash
# Optional bootstrap script for SecAudit external analyzer CLIs.
# Installs all Python-based CLIs (apkid, semgrep, mitmproxy, androguard, objection)
# into an isolated .venv-analyzers directory so SecAudit's host .venv never imports
# GPL/LGPL code, while system-wide binaries (rizin, osv-scanner, syft) are hosted
# in Dockerfile.analyzers (secaudit-analyzers:latest) or on host PATH.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ANALYZERS_VENV="${ROOT_DIR}/.venv-analyzers"
ANDROGUARD_VENV="${ROOT_DIR}/.venv-androguard"
DRY_RUN=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [--dry-run] [--help]

Bootstraps optional Python analyzer CLIs into ${ANALYZERS_VENV}
without modifying SecAudit's host .venv.

Python / venv plugins installed into .venv-analyzers:
  - apkid (via pip in .venv-analyzers)
  - semgrep (via pip in .venv-analyzers, with setuptools<82 for pkg_resources)
  - mitmproxy / mitmdump (via pip in .venv-analyzers)
  - objection (via pip in .venv-analyzers)
  - androguard (install into a separate venv via analyzers.androguard.python_bin;
    androguard>=4.1.4 requires cryptography>=46 while mitmproxy==11.1.2 requires <44.1)
  - exodus (built-in data-only tracker signatures; no CLI required)

System-wide native binaries (hosted in Dockerfile.analyzers -> secaudit-analyzers:latest):
  - rizin, osv-scanner, syft
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
    esac
done

run_cmd() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "[dry-run] $*"
    else
        "$@"
    fi
}

echo "[+] Bootstrapping isolated analyzer venv at ${ANALYZERS_VENV}"
if [[ ! -d "${ANALYZERS_VENV}" ]]; then
    run_cmd python3 -m venv "${ANALYZERS_VENV}"
fi
run_cmd "${ANALYZERS_VENV}/bin/pip" install --upgrade pip
run_cmd "${ANALYZERS_VENV}/bin/pip" install \
    "apkid==2.1.5" \
    "semgrep==1.106.0" \
    "mitmproxy==11.1.2" \
    "objection==1.12.5" \
    "frida==17.26.2" \
    "frida-tools==14.13.1" \
    "setuptools==81.0.0"

echo "[+] Bootstrapping isolated Androguard venv at ${ANDROGUARD_VENV}"
if [[ ! -d "${ANDROGUARD_VENV}" ]]; then
    run_cmd python3 -m venv "${ANDROGUARD_VENV}"
fi
run_cmd "${ANDROGUARD_VENV}/bin/pip" install --upgrade pip
run_cmd "${ANDROGUARD_VENV}/bin/pip" install "androguard==4.1.4"

echo
echo "[+] Checking system-wide analyzer binaries (PATH or secaudit-analyzers:latest):"
HAS_SIDECAR=0
if command -v docker >/dev/null 2>&1 && docker image inspect secaudit-analyzers:latest >/dev/null 2>&1; then
    HAS_SIDECAR=1
fi
for bin in rizin osv-scanner syft; do
    if command -v "${bin}" >/dev/null 2>&1; then
        echo "  [OK] ${bin}: $(command -v "${bin}")"
    elif [[ "${HAS_SIDECAR}" -eq 1 ]]; then
        echo "  [OK] ${bin}: docker:secaudit-analyzers:latest"
    else
        echo "  [MISSING] ${bin}: build container via: docker build -f Dockerfile.analyzers -t secaudit-analyzers:latest ."
    fi
done

echo
echo "[+] Done. ./sec-audit resolves Python analyzers from .venv-analyzers and system binaries from PATH or secaudit-analyzers:latest."
