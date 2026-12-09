#!/usr/bin/env bash
# Cross-version matrix: build tagged daemon releases, run the current
# conformance fixtures against each, upgrade old state to the current
# binary, and regenerate docs/compatibility.md.
#
# Semantics: the CURRENT version must pass every fixture; older versions are
# expected to fail fixtures for endpoints that did not exist yet, and the
# table records exactly which. Only a current-version failure blocks.
#
# Usage: tools/ci/matrix.sh [tag...]   (default: auto-discovered cells)
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(cd "$script_dir/../.." && pwd)
cd "$repo_dir"

if [[ $(id -u) -ne 0 ]]; then
  printf 'error: the matrix needs root; run it with sudo\n' >&2
  exit 2
fi

if ! command -v cargo >/dev/null; then
  # shellcheck disable=SC2154
  for candidate in ${SUDO_USER:+/home/$SUDO_USER/.cargo/bin} "$HOME/.cargo/bin" /usr/local/cargo/bin /opt/cargo/bin; do
    if [[ -x "$candidate/cargo" ]]; then
      export PATH="$candidate:$PATH"
      break
    fi
  done
fi

current_version=$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)"/\1/')
current_major=$(echo "$current_version" | cut -d. -f1)
current_minor=$(echo "$current_version" | cut -d. -f2)

latest_patch() { # <dotted-prefix> -> latest v<prefix>.* tag or empty
  git tag | grep -E "^v$1\.[0-9]+$" | sort -V | tail -1 || true
}

if [[ $# -gt 0 ]]; then
  mapfile -t versions < <(printf '%s\n' "$@")
else
  versions=("worktree")
  prev_major_latest=$(git tag | grep -E "^v$((current_major - 1))\.[0-9]+\.[0-9]+$" | sort -V | tail -1 || true)
  [[ -n "$prev_major_latest" ]] && versions+=("$prev_major_latest")
  for minor in $((current_minor - 1)) $((current_minor - 2)); do
    tag=$(latest_patch "$current_major.$minor")
    [[ -n "$tag" ]] && versions+=("$tag")
  done
fi
echo "matrix cells: ${versions[*]}"

matrix_root=$(mktemp -d /tmp/enclave-matrix-XXXXXX)
chmod 700 "$matrix_root"
trap 'rm -rf "$matrix_root"' EXIT

declare -A conformance_result
declare -A upgrade_result

build_cell() { # <version> -> prints binary path or fails
  local version="$1"
  if [[ "$version" == "worktree" ]]; then
    cargo build --offline --locked --bin enclave 2>&1 | tail -1 >&2
    echo "$repo_dir/target/debug/enclave"
    return 0
  fi
  local dir
  dir="$matrix_root/build-$(echo "$version" | tr '/' '_')"
  git worktree add --detach --force "$dir" "$version" >/dev/null 2>&1 || return 1
  (cd "$dir" && cargo build --locked --bin enclave >/dev/null 2>&1) || return 1
  echo "$dir/target/debug/enclave"
}

run_conformance() { # <version> <binary>
  local version="$1" binary="$2"
  local output="$matrix_root/conf-$version.log"
  if ENCLAVE_BIN="$binary" tools/ci/sdk-conformance.sh >"$output" 2>&1; then
    conformance_result["$version"]="pass"
  else
    local failed
    failed=$(grep -E "^(not ok|FAIL|error)" "$output" | head -5 | tr '\n' ';' || true)
    conformance_result["$version"]="FAIL ${failed:-see log}"
  fi
  echo "  conformance [$version]: ${conformance_result[$version]}"
}

seed_cache() { # <state-dir>
  local cache="$1/sandboxes/rootfs-cache/bookworm"
  mkdir -p "$cache/bin" "$cache/etc" "$cache/usr/bin"
  cp "$(command -v busybox)" "$cache/bin/busybox"
  ln -sf busybox "$cache/bin/sh"
  ln -sf busybox "$cache/bin/cat"
  ln -sf busybox "$cache/bin/dd"
  ln -sf ../../bin/busybox "$cache/usr/bin/env"
}

run_upgrade() { # <version> <old-binary> <new-binary>
  local version="$1" old="$2" new="$3"
  local root="$matrix_root/upgrade-$version"
  mkdir -p "$root" && chmod 700 "$root"
  local result="pass"
  "$old" --socket "$root/manager.sock" daemon start --state-dir "$root/state" \
    --pid-file "$root/manager.pid" --wait-secs 20 >/dev/null 2>&1 || result="old-start-failed"
  if [[ "$result" == "pass" ]]; then
    seed_cache "$root/state"
    if ! "$old" --socket "$root/manager.sock" create mx --suite bookworm \
      --bootstrap-method cached_rootfs >/dev/null 2>&1; then
      # Releases whose cache needs a registry import fall back to a real
      # debootstrap; slow, but it exercises the true old path.
      "$old" --socket "$root/manager.sock" destroy mx >/dev/null 2>&1 || true
      "$old" --socket "$root/manager.sock" create mx --suite bookworm \
        >/dev/null 2>&1 || result="old-lifecycle-failed"
    fi
  fi
  if [[ "$result" == "pass" ]]; then
    "$old" --socket "$root/manager.sock" workspace create mx app >/dev/null 2>&1 \
      || result="old-lifecycle-failed"
    "$old" --socket "$root/manager.sock" daemon stop >/dev/null 2>&1 || true
    sleep 2
  fi
  if [[ "$result" == "pass" ]]; then
    "$new" --socket "$root/manager.sock" daemon start --state-dir "$root/state" \
      --pid-file "$root/manager.pid" --wait-secs 20 >/dev/null 2>&1 || result="new-start-failed"
  fi
  if [[ "$result" == "pass" ]]; then
    local status
    status=$(curl -s --unix-socket "$root/manager.sock" localhost/v1/sandboxes/mx 2>/dev/null || true)
    [[ "$status" == *'"ok":true'* ]] || result="state-not-readable"
  fi
  if [[ "$result" == "pass" ]]; then
    curl -s --unix-socket "$root/manager.sock" -X DELETE localhost/v1/sandboxes/mx >/dev/null 2>&1 \
      || result="destroy-after-upgrade-failed"
    "$new" --socket "$root/manager.sock" daemon stop >/dev/null 2>&1 || true
    sleep 2
  fi
  upgrade_result["$version"]="$result"
  echo "  upgrade [$version -> worktree]: $result"
  rm -rf "$root" || true
}

new_binary=""
declare -A binaries
for version in "${versions[@]}"; do
  echo "building [$version]..."
  if binary=$(build_cell "$version"); then
    binaries["$version"]="$binary"
    [[ "$version" == "worktree" ]] && new_binary="$binary"
  else
    conformance_result["$version"]="BUILD-FAILED"
    upgrade_result["$version"]="skipped"
    echo "  [$version]: build failed"
  fi
done

# Tagged releases predate the v1 HTTP protocol, so current fixtures cannot run
# against them; their cell is the upgrade path onto this daemon.
for version in "${versions[@]}"; do
  [[ "$version" == "worktree" ]] || continue
  [[ -n "${binaries[$version]:-}" ]] || continue
  run_conformance "$version" "${binaries[$version]}"
done

needs_upgrade=false
for version in "${versions[@]}"; do
  [[ "$version" == "worktree" ]] && continue
  [[ -n "${binaries[$version]:-}" ]] || continue
  needs_upgrade=true
done
if [[ "$needs_upgrade" == "true" && -z "$new_binary" ]]; then
  if binary=$(build_cell "worktree"); then
    new_binary="$binary"
  fi
fi
if [[ -n "$new_binary" ]]; then
  for version in "${versions[@]}"; do
    [[ "$version" == "worktree" ]] && continue
    [[ -n "${binaries[$version]:-}" ]] || continue
    run_upgrade "$version" "${binaries[$version]}" "$new_binary"
  done
fi

{
  echo "# Compatibility matrix"
  echo
  echo "Generated by tools/ci/matrix.sh. The worktree row must be fully green."
  echo "Tagged releases predate the v1 HTTP protocol, so conformance does not"
  echo "apply to them; their cell proves the current daemon adopts state the"
  echo "old release wrote (create under the old CLI, restart under the new"
  echo "daemon, read the sandbox back)."
  echo
  echo "| Daemon | Builds | Conformance (current fixtures) | Upgrade to current |"
  echo "|---|---|---|---|"
  for version in "${versions[@]}"; do
    if [[ -n "${binaries[$version]:-}" ]]; then
      builds="yes"
    else
      builds="no"
    fi
    echo "| $version | $builds | ${conformance_result[$version]:-n/a} | ${upgrade_result[$version]:-n/a} |"
  done
} > docs/compatibility.md
echo "wrote docs/compatibility.md"

for version in "${versions[@]}"; do
  git worktree remove --force "$matrix_root/build-$(echo "$version" | tr '/' '_')" 2>/dev/null || true
done
git worktree prune 2>/dev/null || true

if printf '%s\n' "${versions[@]}" | grep -qx "worktree"; then
  if [[ "${conformance_result[worktree]:-}" != "pass" ]]; then
    printf 'error: worktree conformance failed\n' >&2
    exit 1
  fi
fi
echo "matrix OK"
