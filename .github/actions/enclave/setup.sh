#!/usr/bin/env bash
# Composite-action setup: install a signed release asset, start an ephemeral
# daemon, and optionally reconcile an Enclavefile.
set -euo pipefail

version=${ENCLAVE_ACTION_VERSION:-latest}
channel=${ENCLAVE_ACTION_CHANNEL:-stable}
prefix=${ENCLAVE_ACTION_PREFIX:-${RUNNER_TEMP:-/tmp}/enclave}
preflight=${ENCLAVE_ACTION_PREFLIGHT:-true}
cache_rootfs=${ENCLAVE_ACTION_CACHE_ROOTFS:-true}
cache_path=${ENCLAVE_ACTION_CACHE_PATH:-$HOME/.cache/enclave/rootfs}
start_daemon=${ENCLAVE_ACTION_START_DAEMON:-true}
ephemeral=${ENCLAVE_ACTION_EPHEMERAL:-true}
up=${ENCLAVE_ACTION_UP:-false}
workdir=${ENCLAVE_ACTION_WORKDIR:-.}
workspaces=${ENCLAVE_ACTION_WORKSPACES:-}
sandbox_only=${ENCLAVE_ACTION_SANDBOX_ONLY:-false}

if [[ "$(uname -s)" != Linux ]]; then
  echo "::error::Enclave requires Linux" >&2
  exit 1
fi

mkdir -p "$prefix/bin"
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT

if [[ "$version" == latest ]]; then
  if [[ "$channel" == stable ]]; then
    base="https://github.com/ayomidelog/enclave/releases/latest/download"
  else
    tag=$(curl -fsSL --retry 3 "https://api.github.com/repos/ayomidelog/enclave/releases?per_page=10" |
      grep -m1 '"tag_name"' | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/')
    base="https://github.com/ayomidelog/enclave/releases/download/${tag}"
  fi
else
  tag="v${version#v}"
  base="https://github.com/ayomidelog/enclave/releases/download/${tag}"
fi

archive="$temp/enclave-linux-x86_64.tar.gz"
curl -fsSL --retry 3 --proto '=https' -o "$archive" "$base/enclave-linux-x86_64.tar.gz"
curl -fsSL --retry 3 --proto '=https' -o "$archive.sha256" "$base/enclave-linux-x86_64.tar.gz.sha256"
(
  cd "$temp"
  sha256sum -c "enclave-linux-x86_64.tar.gz.sha256"
)
tar -xzf "$archive" -C "$temp"
if [ -f "$temp/enclave" ]; then
  install -m 0755 "$temp/enclave" "$prefix/bin/enclave"
  install -m 0755 "$temp/enclave-netd" "$prefix/bin/enclave-netd"
else
  # Releases before network monitoring shipped one file under the archive name.
  install -m 0755 "$temp/enclave-linux-x86_64" "$prefix/bin/enclave"
fi
"$prefix/bin/enclave" --version

echo "$prefix/bin" >>"${GITHUB_PATH:-/dev/null}"
{
  echo "ENCLAVE_BIN=$prefix/bin/enclave"
} >>"${GITHUB_ENV:-/dev/null}"

if [[ "$start_daemon" != true ]]; then
  echo "binary=$prefix/bin/enclave" >>"${GITHUB_OUTPUT:-/dev/null}"
  exit 0
fi

if [[ "$preflight" == true ]]; then
  "$prefix/bin/enclave" doctor --host
fi

socket_dir="${RUNNER_TEMP:-/tmp}/enclave-runtime"
state_dir="${RUNNER_TEMP:-/tmp}/enclave-state"
mkdir -p "$socket_dir"
sudo mkdir -p "$socket_dir" "$state_dir"
sudo chown root:root "$socket_dir" "$state_dir"

if [[ "$cache_rootfs" == true && -d "$cache_path" ]]; then
  shopt -s nullglob
  for archive in "$cache_path"/*.tar.gz; do
    sudo -E "$prefix/bin/enclave" rootfs import --state-dir "$state_dir" "$archive" || true
  done
  shopt -u nullglob
fi
socket="$socket_dir/manager.sock"
pid_file="$socket_dir/manager.pid"
args=(--socket "$socket" daemon start --state-dir "$state_dir" --pid-file "$pid_file" --wait-secs 30)
if [[ "$ephemeral" == true ]]; then
  args+=(--ephemeral)
fi
sudo -E "$prefix/bin/enclave" "${args[@]}"

{
  echo "socket=$socket"
  echo "binary=$prefix/bin/enclave"
  echo "state-dir=$state_dir"
} >>"${GITHUB_OUTPUT:-/dev/null}"
{
  echo "ENCLAVE_SOCKET=$socket"
} >>"${GITHUB_ENV:-/dev/null}"

if [[ "$up" == true ]]; then
  up_args=(--socket "$socket" up)
  if [[ "$sandbox_only" == true ]]; then
    up_args+=(--sandbox-only)
  fi
  if [[ -n "$workspaces" ]]; then
    up_args+=(--workspaces "$workspaces")
  fi
  (
    cd "$workdir"
    sudo -E "$prefix/bin/enclave" "${up_args[@]}"
  )
fi
