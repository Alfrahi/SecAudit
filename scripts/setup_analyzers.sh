#!/usr/bin/env bash
# Optional bootstrap script for SecAudit external analyzer CLIs.
# Installs Python-based CLIs (apkid, semgrep, mitmproxy) into an isolated
# .venv-analyzers directory so SecAudit's host .venv never imports GPL/LGPL code.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ANALYZERS_VENV="${ROOT_DIR}/.venv-analyzers"
DRY_RUN=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [--dry-run] [--help]

Bootstraps optional external analyzer CLIs into ${ANALYZERS_VENV}
without modifying SecAudit's host .venv.

High-ROI plugins covered:
  - apkid (via pip in .venv-analyzers)
  - semgrep (via pip in .venv-analyzers)
  - mitmproxy / mitmdump (via pip in .venv-analyzers)
  - rizin (system package manager: apt/dnf/brew)
  - osv-scanner, syft (system package manager or GitHub releases)
  - exodus (built-in data-only tracker signatures; no CLI required)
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
    "mitmproxy==11.1.2"

echo
echo "[+] Checking system analyzer binaries on PATH:"
for bin in rizin osv-scanner syft; do
    if command -v "${bin}" >/dev/null 2>&1; then
        echo "  [OK] ${bin}: $(command -v "${bin}")"
    else
        echo "  [MISSING] ${bin}: install via system package manager or use Dockerfile.analyzers"
    fi
done

echo
echo "[+] Done. Add ${ANALYZERS_VENV}/bin to PATH or configure binary paths in audit/config.json."
