#!/usr/bin/env bash
# Publish the @enclave/* npm packages in dependency order.
#
# The tree links workspace packages with file: dependencies for local
# development; each package is rewritten to the released ^range before it is
# packed and restored afterwards, so the tree never carries registry ranges.
# Usage: tools/release/publish-npm.sh [--dry-run]
set -euo pipefail

dry_run=false
if [[ "${1:-}" == "--dry-run" ]]; then
  dry_run=true
fi

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

# Leaves first: every package's @enclave/* dependencies are published before it.
order=(sdk runtime adapter-kit mcp testing testcontainers ai-tools)

for name in "${order[@]}"; do
  dir="packages/$name"
  version="$(node -p "require('./$dir/package.json').version")"
  echo "--- @enclave/$name@$version"
  # Rewrite file: links to the released range. Workspace links live in
  # dependencies only; devDependencies carry no @enclave/* entries.
  for dep in $(node -p "
    Object.entries(require('./$dir/package.json').dependencies ?? {})
      .filter(([name, range]) => name.startsWith('@enclave/') && String(range).startsWith('file:'))
      .map(([name]) => name)
      .join('\n')"); do
    npm pkg set "dependencies.$dep=^$version" --prefix "$dir" >/dev/null
  done
  (cd "$dir" && npm ci --ignore-scripts && npm test)
  if [[ "$dry_run" == true ]]; then
    (cd "$dir" && npm pack --dry-run)
  else
    (cd "$dir" && npm publish --provenance --access public)
  fi
  git checkout -- "$dir/package.json" "$dir/package-lock.json" 2>/dev/null || true
done
echo "published ${order[*]}"
