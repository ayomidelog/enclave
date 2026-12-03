#!/usr/bin/env bash
# Devcontainer feature script: install enclave and join the socket group.
# Reuses scripts/install.sh for the build-and-install flow, then grants the
# container user access to the daemon socket via the `enclave` group.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
USER_NAME="${REMOTE_USER:-${_REMOTE_USER:-vscode}}"

bash "$REPO_DIR/scripts/install.sh"

if ! getent group enclave >/dev/null; then
  groupadd -r enclave
fi

if id "$USER_NAME" >/dev/null 2>&1; then
  usermod -aG enclave "$USER_NAME"
  echo "[devcontainer] added $USER_NAME to the enclave group; re-login to apply"
else
  echo "[devcontainer][warn] user $USER_NAME not found; skipping group join" >&2
fi

echo "[devcontainer] enclave installed: $(command -v enclave)"
