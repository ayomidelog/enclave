#!/usr/bin/env bash
# Replay the v1 conformance fixtures through the TypeScript, Python, and Rust
# SDK adapters against a fresh ephemeral daemon each, or say what is missing.
#
# Usage: sdk-conformance.sh
set -euo pipefail

# Always stop the iteration daemon and remove its root, even when an
# adapter or daemon-stop failure exits the loop under set -e.
root=""
cleanup() {
  if [[ -n "${root:-}" && -d "${root:-}" ]]; then
    "$enclave_bin" --socket "$root/manager.sock" daemon stop >/dev/null 2>&1 || true
    if [[ -f "$root/manager.pid" ]]; then
      kill "$(cat "$root/manager.pid")" >/dev/null 2>&1 || true
    fi
    rm -rf "$root"
  fi
}
trap cleanup EXIT

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(cd "$script_dir/../.." && pwd)
cd "$repo_dir"

if [[ $(id -u) -ne 0 ]]; then
  printf 'error: SDK conformance needs root; run it with sudo\n' >&2
  exit 2
fi
for tool in node python3 tar; do
  if ! command -v "$tool" >/dev/null; then
    printf 'error: %s is not on PATH\n' "$tool" >&2
    exit 2
  fi
done
busybox=$(command -v busybox || true)
if [[ -z "$busybox" ]]; then
  printf 'error: busybox is not on PATH (busybox-static provides it)\n' >&2
  exit 2
fi

enclave_bin="${ENCLAVE_BIN:-target/debug/enclave}"
if [[ ! -x "$enclave_bin" ]]; then
  printf 'error: build the debug binary first (cargo build)\n' >&2
  exit 2
fi
if [[ ! -f packages/sdk/dist/esm/transport.js ]]; then
  printf 'error: build the TypeScript SDK first (npm run build in packages/sdk)\n' >&2
  exit 2
fi
if [[ ! -x target/debug/examples/conformance ]]; then
  printf 'error: build the Rust adapter first (cargo build -p enclave-client --example conformance)\n' >&2
  exit 2
fi

prepare_cache() {
  local cache="$1/sandboxes/rootfs-cache/bookworm"
  mkdir -p "$cache/bin" "$cache/etc" "$cache/opt" "$cache/usr/bin"
  cp "$busybox" "$cache/bin/busybox"
  ln -sf busybox "$cache/bin/sh"
  ln -sf busybox "$cache/bin/cat"
  ln -sf busybox "$cache/bin/dd"
  ln -sf ../../bin/busybox "$cache/usr/bin/env"
}

start_flags=()
"$enclave_bin" daemon start --help 2>/dev/null | grep -q -- '--ephemeral' \
  && start_flags+=(--ephemeral)
"$enclave_bin" daemon start --help 2>/dev/null | grep -q -- '--wait-secs' \
  && start_flags+=(--wait-secs 20)

for adapter in typescript python rust; do
  root=$(mktemp -d /tmp/enclave-conformance-XXXXXX)
  chmod 700 "$root"
  "$enclave_bin" --socket "$root/manager.sock" daemon start \
    --state-dir "$root/state" --pid-file "$root/manager.pid" \
    "${start_flags[@]}" >/dev/null
  prepare_cache "$root/state"
  echo "--- $adapter ---"
  if [[ "$adapter" == "typescript" ]]; then
    node packages/sdk/conformance/run.mjs --socket "$root/manager.sock"
  elif [[ "$adapter" == "python" ]]; then
    PYTHONPATH="$repo_dir/packages/python" python3 packages/python/conformance/run.py \
      --socket "$root/manager.sock"
  else
    ./target/debug/examples/conformance --socket "$root/manager.sock"
  fi
  "$enclave_bin" --socket "$root/manager.sock" daemon stop >/dev/null
  deadline=$((SECONDS + 30))
  while [[ -e "$root/manager.pid" ]] && [[ $SECONDS -lt $deadline ]]; do
    sleep 0.2
  done
  if mount | grep -q "$root"; then
    printf 'error: %s left mounts behind\n' "$adapter" >&2
    mount | grep "$root" >&2
    exit 1
  fi
  rm -rf "$root"
done
