#!/usr/bin/env bash
# Fail if the privileged suites leaked host resources.
#
# The suites run on a fresh runner, so when they finish nothing Enclave owns
# may remain: no mounts, no cgroups, no veth interfaces or bridge, no network
# namespaces, no loop devices, and no firewall rules. Anything left is either a
# test that did not clean up or a daemon path that leaks, and both are bugs.
#
# This only inspects; it removes nothing.
#
# Usage: check-no-leaks.sh
set -euo pipefail

failures=0
report() {
  printf 'leak: %s\n' "$1"
  failures=$((failures + 1))
}

if [[ $(id -u) -ne 0 ]]; then
  printf 'error: the leak check reads host state; run it with sudo\n' >&2
  exit 2
fi

while IFS= read -r mount; do
  report "mount still present: $mount"
done < <(mount | grep -i enclave || true)

while IFS= read -r cgroup; do
  report "cgroup still present: $cgroup"
done < <(find /sys/fs/cgroup -maxdepth 3 -name 'enclave-*' 2>/dev/null || true)

while IFS= read -r link; do
  report "interface still present: $link"
done < <(ip -o link show 2>/dev/null | grep -oE 'veth-[0-9]+-[0-9a-f]{6}[^:]*' || true)
if ip link show enclave0 >/dev/null 2>&1; then
  report "bridge still present: enclave0"
fi

if [[ -d /var/run/netns ]] && [[ -n "$(ls -A /var/run/netns 2>/dev/null)" ]]; then
  report "network namespaces still present: $(ls /var/run/netns | tr '\n' ' ')"
fi

while IFS= read -r loop; do
  report "loop device still attached: $loop"
done < <(losetup -a 2>/dev/null | grep -i enclave || true)

while IFS= read -r rule; do
  report "firewall rule still present: $rule"
done < <(iptables-save 2>/dev/null | grep 'enclave:' || true)

if [[ $failures -gt 0 ]]; then
  printf '%s leak(s) found\n' "$failures" >&2
  exit 1
fi
printf 'no leaks found\n'
