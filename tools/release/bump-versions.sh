#!/usr/bin/env bash
# Set every releasable version from one argument: the Rust binary, the npm
# packages, and the Python SDK. Crates keep independent versions and are not
# published by the release workflow (see docs/ci.md).
#
# Usage: tools/release/bump-versions.sh 2.5.0
# Commit the result, then tag v2.5.0; the release workflow refuses a tag whose
# tree does not carry the same version everywhere.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <version>" >&2
  exit 2
fi
version="${1#v}"
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "error: '$1' is not X.Y.Z" >&2
  exit 2
fi

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

# Root crate: the [package] version, then the matching Cargo.lock entry.
sed -i "0,/^version = \".*\"/s//version = \"$version\"/" Cargo.toml
perl -0pi -e "s/name = \"enclave\"\nversion = \"[^\"]+\"/name = \"enclave\"\nversion = \"$version\"/" Cargo.lock

# npm packages. Cross-package file: links stay file: in the tree; publish
# rewrites them to the released range.
for package in packages/*/package.json; do
  sed -i "s/^  \"version\": \".*\"/  \"version\": \"$version\"/" "$package"
done

# Python SDK.
sed -i "s/^version = \".*\"/version = \"$version\"/" packages/python/pyproject.toml

echo "versions set to $version:"
grep -m1 '^version = ' Cargo.toml
grep -m1 '"version"' packages/sdk/package.json
grep -m1 '^version = ' packages/python/pyproject.toml
