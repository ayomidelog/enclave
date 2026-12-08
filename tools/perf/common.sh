#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
binary=${ENCLAVE_BINARY:-$repo_root/target/release/enclave}

require_binary() {
  if [[ ! -x "$binary" ]]; then
    printf 'binary not found: %s\n' "$binary" >&2
    printf 'build it with: cargo build --release\n' >&2
    exit 2
  fi
  # A binary older than the tree it is meant to describe produces numbers that do
  # not describe the current code, which is worse than no number at all.
  local stale_source
  stale_source=$(find "$repo_root/src" "$repo_root/Cargo.toml" -newer "$binary" -print -quit 2>/dev/null || true)
  if [[ -n "$stale_source" ]]; then
    printf 'warning: %s is older than %s; these numbers do not describe the current tree\n' \
      "$binary" "$stale_source" >&2
  fi
}

host_metadata() {
  printf 'date=%s\n' "$(date -Iseconds)"
  printf 'kernel=%s\n' "$(uname -srmo)"
  printf 'cpu=%s\n' "$(lscpu 2>/dev/null | awk -F: '/Model name/ {gsub(/^ +/, "", $2); print $2; exit}' || printf unknown)"
  # The one-minute load average against the CPU count, because a lifecycle number
  # taken on a busy host is not comparable with one taken on an idle host, and the
  # host metadata is the only place a reader can see which one they are reading.
  printf 'load=%s/%s\n' "$(awk '{print $1}' /proc/loadavg 2>/dev/null || printf unknown)" "$(nproc 2>/dev/null || printf unknown)"
  # Under sudo the secure PATH drops ~/.cargo/bin, and it may also carry a
  # rustc that cannot answer (a rustup proxy with no toolchain for root).
  # Try each candidate and keep the first one whose --version actually
  # prints, rather than trusting whichever PATH lookup finds first.
  rust_version=unknown
  rustc_candidates=("$(command -v rustc 2>/dev/null || true)")
  if [[ -n "${SUDO_USER:-}" ]]; then
    invoker_home=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)
    rustc_candidates+=("$invoker_home/.cargo/bin/rustc")
  fi
  rustc_candidates+=("$HOME/.cargo/bin/rustc" /root/.cargo/bin/rustc)
  for rustc_bin in "${rustc_candidates[@]}"; do
    [[ -n "$rustc_bin" && -x "$rustc_bin" ]] || continue
    # From the repo root, not the caller's cwd: a rustup proxy resolves its
    # toolchain from the nearest rust-toolchain.toml, and a temp working
    # directory has none (and root may have no default toolchain at all).
    if version=$(cd "$repo_root" && "$rustc_bin" --version 2>/dev/null) && [[ -n "$version" ]]; then
      rust_version=$version
      break
    fi
  done
  printf 'rust=%s\n' "$rust_version"
  printf 'filesystem=%s\n' "$(stat -f -c '%T' "$repo_root")"
  printf 'uid=%s\n' "$(id -u)"
}

percentile() {
  local percentile=$1
  awk -v p="$percentile" 'BEGIN { count=0 } { values[++count]=$1 } END { if (count == 0) exit 1; idx=int((p/100)*(count-1))+1; print values[idx] }'
}

run_timed_iterations() {
  local iterations=$1
  shift
  local samples
  samples=$(mktemp)
  trap 'rm -f "$samples" "$samples.sorted"' RETURN
  for _ in $(seq 1 "$iterations"); do
    /usr/bin/time -f '%e' "$@" >/dev/null 2>>"$samples"
  done
  sort -n "$samples" >"$samples.sorted"
  printf 'min_seconds=%s\n' "$(head -n1 "$samples.sorted")"
  printf 'p50_seconds=%s\n' "$(percentile 50 <"$samples.sorted")"
  printf 'p95_seconds=%s\n' "$(percentile 95 <"$samples.sorted")"
  printf 'max_seconds=%s\n' "$(tail -n1 "$samples.sorted")"
  trap - RETURN
  rm -f "$samples" "$samples.sorted"
}
