#!/usr/bin/env bash
# Measured evidence for the section 17.1 performance targets.
#
# Spins an ephemeral release daemon, drives each target with curl-level calls
# plus the stream-throughput example, and prints measured vs target. This is a
# publishing harness, not a gate: absolute numbers describe the host they were
# taken on (see the metadata header), so the script always exits 0 and the
# reader compares. The relative gate lives in check-thresholds.sh.
#
# Needs root (namespaces, mounts, cgroups) and a release build.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source-path=SCRIPTDIR
# shellcheck source=common.sh
. "$script_dir/common.sh"

if [[ $(id -u) -ne 0 ]]; then
  printf 'error: needs root; run with sudo\n' >&2
  exit 2
fi
for tool in curl python3 busybox; do
  if ! command -v "$tool" >/dev/null; then
    printf 'error: %s is not on PATH\n' "$tool" >&2
    exit 2
  fi
done
require_binary

root=$(mktemp -d /tmp/enclave-perf-XXXXXX)
chmod 700 "$root"
sock="$root/manager.sock"
cleanup() {
  "$binary" --socket "$sock" daemon stop >/dev/null 2>&1 || true
  deadline=$((SECONDS + 600))
  while [[ $SECONDS -lt $deadline ]]; do
    if [[ ! -e "$root/manager.pid" ]] && ! grep -q "$root" /proc/mounts 2>/dev/null; then
      break
    fi
    sleep 1
  done
  rm -rf "$root"
}
trap cleanup EXIT

"$binary" --socket "$sock" daemon start --ephemeral \
  --state-dir "$root/state" --pid-file "$root/manager.pid" >/dev/null
cache="$root/state/sandboxes/rootfs-cache/bookworm"
mkdir -p "$cache/bin" "$cache/etc" "$cache/opt" "$cache/usr/bin"
cp "$(command -v busybox)" "$cache/bin/busybox"
ln -sf busybox "$cache/bin/sh"
ln -sf busybox "$cache/bin/cat"
ln -sf busybox "$cache/bin/true"
ln -sf ../../bin/busybox "$cache/usr/bin/env"

api() {
  # -f: HTTP 4xx/5xx must fail the call (clone_failed detection relies
  # on the exit status; without it failures were timed as successes).
  curl -fsS --unix-socket "$sock" -H 'Enclave-Protocol: 1' \
    -H 'Enclave-Client: perf-evidence/1' "$@"
}

host_metadata
printf 'binary=%s\n' "$binary"
printf 'ephemeral_root=%s\n' "$root"

api -X PUT "http://enclave/v1/sandboxes/perf" \
  -H 'Content-Type: application/json' \
  -d '{"bootstrap_method":"cached_rootfs","suite":"bookworm"}' >/dev/null
api -X PUT "http://enclave/v1/sandboxes/perf/workspaces/app" \
  -H 'Content-Type: application/json' -d '{}' >/dev/null

timed_gets() {
  local count=$1 samples
  samples=$(mktemp)
  for _ in $(seq 1 "$count"); do
    api -o /dev/null -w '%{time_total}\n' \
      "http://enclave/v1/daemon/health" >>"$samples"
  done
  sort -n "$samples" >"$samples.sorted"
  printf 'p50_ms=%.1f\n' "$(awk '{print $1*1000}' "$samples.sorted" | percentile 50)"
  printf 'p99_ms=%.1f\n' "$(awk '{print $1*1000}' "$samples.sorted" | percentile 99)"
  rm -f "$samples" "$samples.sorted"
}

timed_puts() {
  local count=$1 path=$2 body=$3 samples
  samples=$(mktemp)
  for _ in $(seq 1 "$count"); do
    api -o /dev/null -w '%{time_total}\n' -X PUT "http://enclave$path" \
      -H 'Content-Type: application/json' -d "$body" >>"$samples"
  done
  sort -n "$samples" >"$samples.sorted"
  printf 'p50_ms=%.1f\n' "$(awk '{print $1*1000}' "$samples.sorted" | percentile 50)"
  printf 'p95_ms=%.1f\n' "$(awk '{print $1*1000}' "$samples.sorted" | percentile 95)"
  rm -f "$samples" "$samples.sorted"
}

printf '\n[control-get]\n'
printf 'target_p99_ms=20\n'
timed_gets 200

printf '\n[ensure-noop]\n'
printf 'target_p95_ms=30\n'
timed_puts 100 "/v1/sandboxes/perf/workspaces/app" '{}'

printf '\n[exec-overhead]\n'
native=$(mktemp)
for _ in $(seq 1 30); do
  /usr/bin/time -f '%e' busybox true 2>&1 >/dev/null | tail -1 >>"$native"
done
sort -n "$native" >"$native.sorted"
native_p50=$(percentile 50 <"$native.sorted")
printf 'native_true_p50_ms=%.1f\n' "$(awk "BEGIN {print $native_p50*1000}")"
rm -f "$native" "$native.sorted"
boxed=$(mktemp)
for _ in $(seq 1 30); do
  api -o /dev/null -w '%{time_total}\n' -X POST \
    "http://enclave/v1/sandboxes/perf/workspaces/app/exec" \
    -H 'Content-Type: application/json' \
    -d '{"argv":["/bin/true"],"cwd":"/home","timeout_ms":10000}' >>"$boxed"
done
sort -n "$boxed" >"$boxed.sorted"
boxed_p50=$(percentile 50 <"$boxed.sorted")
printf 'exec_true_p50_ms=%.1f\n' "$(awk "BEGIN {print $boxed_p50*1000}")"
printf 'overhead_p50_ms=%.1f\n' "$(awk "BEGIN {print ($boxed_p50-$native_p50)*1000}")"
printf 'target_overhead_p50_ms=15\n'
rm -f "$boxed" "$boxed.sorted"

timed_posts() {
  local count=$1 path=$2 samples
  samples=$(mktemp)
  for _ in $(seq 1 "$count"); do
    api -o /dev/null -w '%{time_total}\n' -X POST "http://enclave$path" >>"$samples"
  done
  sort -n "$samples" >"$samples.sorted"
  printf 'p50_ms=%.1f\n' "$(awk '{print $1*1000}' "$samples.sorted" | percentile 50)"
  printf 'max_ms=%.1f\n' "$(awk '{print $1*1000}' "$samples.sorted" | tail -1)"
  rm -f "$samples" "$samples.sorted"
}

printf '\n[pause-resume]\n'
printf 'target_seconds=0.3\n'
printf 'pause:\n'
timed_posts 10 "/v1/sandboxes/perf/workspaces/app/pause" | sed 's/^/  /'
printf 'resume:\n'
timed_posts 10 "/v1/sandboxes/perf/workspaces/app/resume" | sed 's/^/  /'

ws_fs=$(echo "$root"/state/sandboxes/perf-*/workspaces/app-*/fs)
truncate -s 1G "$ws_fs/big.bin"
sync

printf '\n[clone-1gib]\n'
printf 'target_p50_seconds=1.0\n'
printf 'note=sparse 1GiB file; measures metadata plus block sharing, not disk write\n'
clone_times=$(mktemp)
for i in 1 2 3; do
  start=$(date +%s%3N)
  api -o /dev/null -X POST \
    "http://enclave/v1/sandboxes/perf/workspaces/app/clone" \
    -H 'Content-Type: application/json' \
    -d "{\"as\":\"clone-$i\"}" || printf 'clone_failed=%s\n' "$i"
  printf '%s\n' "$(($(date +%s%3N) - start))" >>"$clone_times"
done
sort -n "$clone_times" >"$clone_times.sorted"
printf 'p50_ms=%s\n' "$(percentile 50 <"$clone_times.sorted")"
printf 'max_ms=%s\n' "$(tail -1 "$clone_times.sorted")"
rm -f "$clone_times" "$clone_times.sorted"

printf '\n[restore-1gib]\n'
printf 'target_p50_seconds=3.0\n'
api -o /dev/null -X POST \
  "http://enclave/v1/sandboxes/perf/workspaces/app/snapshots" \
  -H 'Content-Type: application/json' -d '{"name":"bulk"}'
restore_times=$(mktemp)
for _ in 1 2 3; do
  start=$(date +%s%3N)
  api -o /dev/null -X POST \
    "http://enclave/v1/sandboxes/perf/workspaces/app/snapshots/bulk/restore" \
    -H 'Content-Type: application/json' -d '{}' || printf 'restore_failed=1\n'
  printf '%s\n' "$(($(date +%s%3N) - start))" >>"$restore_times"
done
sort -n "$restore_times" >"$restore_times.sorted"
printf 'p50_ms=%s\n' "$(percentile 50 <"$restore_times.sorted")"
printf 'max_ms=%s\n' "$(tail -1 "$restore_times.sorted")"
rm -f "$restore_times" "$restore_times.sorted"

printf '\n[stream-throughput]\n'
printf 'target_mib_per_sec=500\n'
example_bin="$repo_root/target/release/examples/stream-throughput"
example_src="$repo_root/crates/enclave-client/examples/stream-throughput.rs"
if [[ ! -x "$example_bin" ]] || [[ "$example_src" -nt "$example_bin" ]]; then
  cargo_bin=$(command -v cargo 2>/dev/null || printf '%s' "$HOME/.cargo/bin/cargo")
  "$cargo_bin" build --release -q -p enclave-client --example stream-throughput
fi
"$example_bin" --socket "$sock" perf app /home/big.bin

printf '\n[stats-500]\n'
printf 'target_ms=100\n'
for i in $(seq 1 500); do
  api -o /dev/null -X PUT \
    "http://enclave/v1/sandboxes/perf/workspaces/load-$i" \
    -H 'Content-Type: application/json' -d '{}' || printf 'ensure_failed=%s\n' "$i"
  if [[ $((i % 100)) -eq 0 ]]; then printf 'started=%s\n' "$i"; fi
done
stats_times=$(mktemp)
for _ in $(seq 1 20); do
  api -o /dev/null -w '%{time_total}\n' "http://enclave/v1/stats" >>"$stats_times"
done
sort -n "$stats_times" >"$stats_times.sorted"
printf 'p50_ms=%.1f\n' "$(awk '{print $1*1000}' "$stats_times.sorted" | percentile 50)"
printf 'max_ms=%.1f\n' "$(awk '{print $1*1000}' "$stats_times.sorted" | tail -1)"
rm -f "$stats_times" "$stats_times.sorted"

printf '\n[event-latency]\n'
printf 'target_p99_ms=50\n'
api -X PUT "http://enclave/v1/sandboxes/perf/workspaces/flap" \
  -H 'Content-Type: application/json' -d '{}' >/dev/null
events_log=$(mktemp)
api -N -s "http://enclave/v1/events?since=0" >"$events_log" &
sse_pid=$!
sleep 1
event_times=$(mktemp)
for _ in $(seq 1 20); do
  t0=$(date +%s%3N)
  op=$(api -X POST \
    "http://enclave/v1/sandboxes/perf/workspaces/flap/stop?async=true" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["operation_id"])')
  deadline=$((SECONDS + 10))
  while ! grep -q "$op" "$events_log" 2>/dev/null; do
    if [[ $SECONDS -ge $deadline ]]; then break; fi
    sleep 0.005
  done
  t1=$(date +%s%3N)
  printf '%s\n' "$((t1 - t0))" >>"$event_times"
  api -o /dev/null -X POST \
    "http://enclave/v1/sandboxes/perf/workspaces/flap/start"
done
kill "$sse_pid" 2>/dev/null || true
wait "$sse_pid" 2>/dev/null || true
sort -n "$event_times" >"$event_times.sorted"
printf 'p50_ms=%s\n' "$(percentile 50 <"$event_times.sorted")"
printf 'p99_ms=%s\n' "$(percentile 99 <"$event_times.sorted")"
rm -f "$events_log" "$event_times" "$event_times.sorted"

printf '\ndone\n'
