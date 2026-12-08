#!/usr/bin/env bash
# Where a lifecycle request's time goes, read from a daemon log.
#
# With ENCLAVE_PERF=1 the daemon writes one line per timed phase:
#
#   timing operation=<id> phase=<name> elapsed_us=<microseconds>
#
# A phase's share of the request is the answer to "what would I get for making this
# faster", which a total alone cannot give: two phases that each cost a third of a
# request are worth different work than one that costs two thirds. The request total is
# the daemon.request phase, so the shares are of the number a client sees.
#
# Usage: phases.sh DAEMON_LOG [PHASE_PREFIX]
#
# The optional prefix limits the report to the phases of one operation, for example
# workspace.start.
set -euo pipefail

if (($# < 1)); then
  printf 'usage: %s DAEMON_LOG [PHASE_PREFIX]\n' "$0" >&2
  exit 2
fi

log=$1
prefix=${2:-}
if [[ ! -f "$log" ]]; then
  printf 'error: no daemon log at %s\n' "$log" >&2
  exit 1
fi

python3 - "$log" "$prefix" <<'PY'
import json
import re
import statistics
import sys

path, prefix = sys.argv[1], sys.argv[2]
# Two line shapes exist: the text form `operation=<id> phase=<name>
# elapsed_us=<n>` and the JSON form the tracing layer writes
# (`{"phase": ..., "elapsed_us": ..., "operation_id": ...}`). Both are
# accepted; anything else in the log is skipped.
pattern = re.compile(r"operation=(\S*) phase=([a-z._]+) elapsed_us=(\d+)")


def parse_ts(record):
    raw = record.get("ts")
    if not isinstance(raw, str):
        return None
    try:
        from datetime import datetime

        return datetime.fromisoformat(raw).timestamp()
    except ValueError:
        return None


def parse(line):
    if '"phase"' in line and '"elapsed_us"' in line:
        try:
            record = json.loads(line)
            return (
                str(record.get("operation_id") or ""),
                str(record["phase"]),
                int(record["elapsed_us"]),
                parse_ts(record),
            )
        except (ValueError, KeyError, TypeError):
            return None
    match = pattern.search(line)
    if not match:
        return None
    return match.group(1), match.group(2), int(match.group(3)), None


# A block is one operation's phases. A phase may repeat inside a block (the
# batch driver times the same start phase once per workspace), so each phase
# maps to a list; collapsing repeats to the last value would both drop
# samples and shrink the block total the shares are measured against.
blocks = []
by_operation = {}
spans = {}
for line in open(path, errors="replace"):
    parsed = parse(line)
    if parsed is None:
        continue
    operation, phase, elapsed, ts = parsed
    if operation:
        block = by_operation.get(operation)
        if block is None:
            block = {}
            by_operation[operation] = block
            blocks.append(block)
    else:
        block = {}
        blocks.append(block)
    block.setdefault(phase, []).append(elapsed)
    if ts is not None:
        span = spans.setdefault(id(block), [ts, ts])
        span[0] = min(span[0], ts)
        span[1] = max(span[1], ts)

reported = [
    block
    for block in blocks
    if any(phase.startswith(prefix) for phase in block) or not prefix
]
if not reported:
    suffix = f" for {prefix}" if prefix else ""
    print(f"no phase lines in {path}{suffix}")
    raise SystemExit(1)


def first(block, name):
    values = block.get(name)
    return values[0] if values else None


# The request total is the phase the client waits on.

def own_total(block):
    value = first(block, "daemon.request")
    if value:
        return value
    for phase, values in block.items():
        if phase.endswith(".total") and values and values[0]:
            return values[0]
    return None


# Blocks that carry a total, with their time spans, for attribution below.
total_blocks = []
for block in blocks:
    total = own_total(block)
    if total:
        total_blocks.append((total, spans.get(id(block))))
fallback = max((total for total, _ in total_blocks), default=0)


def denominator(block):
    own = own_total(block)
    if own:
        return own
    # A total-less block (one workspace's start inside a batch, an
    # unattributed line) belongs to the smallest total block whose time
    # span contains it; without timestamps (the text line shape) the
    # largest total in the log is the only available denominator. The
    # median request total would come from health checks, not from the
    # operation being profiled.
    span = spans.get(id(block))
    if span is not None:
        containing = [
            (other_span[1] - other_span[0], total)
            for total, other_span in total_blocks
            if other_span is not None and other_span[0] <= span[0] and span[1] <= other_span[1]
        ]
        if containing:
            return min(containing)[1]
    return fallback


totals = [value for value in (first(b, "daemon.request") for b in reported) if value is not None]
print(f"requests={len(reported)}")
if totals:
    ordered = sorted(totals)

    def rank(percent):
        return ordered[min(len(ordered) - 1, int((percent / 100) * (len(ordered) - 1)))]

    print(f"request_p50_us={int(statistics.median(ordered))}")
    print(f"request_p95_us={rank(95)}")
    print(f"request_p99_us={rank(99)}")
    print(f"request_max_us={ordered[-1]}")

phases = {}
for block in reported:
    total = denominator(block)
    for phase, values in block.items():
        if phase == "daemon.request":
            continue
        if prefix and not phase.startswith(prefix):
            continue
        for elapsed in values:
            phases.setdefault(phase, []).append((elapsed, total))

# Sorted by the share of the request a phase contributes on average, which
# is the order the phases are worth looking at. A zero denominator (a
# sub-microsecond sample) contributes no share rather than dividing by it.
rows = []
for phase, samples in phases.items():
    elapsed = [value for value, _ in samples]
    shares = [value / total for value, total in samples if total > 0]
    share = statistics.mean(shares) * 100 if shares else 0.0
    rows.append((share, phase, statistics.median(elapsed), len(samples)))
rows.sort(reverse=True)

print()
print(f"{'phase':32s} {'median_us':>10s} {'share':>7s} {'samples':>8s}")
for share, phase, median, count in rows:
    print(f"{phase:32s} {int(median):10d} {share:6.1f}% {count:8d}")
PY
