#!/usr/bin/env bash
# Keep the comparison code and its tests at the review commit, outside this build.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git archive 22cc120fad988edd7899bdc3663e7471a2887d4d src test script examples foundry.toml | tar -x -C "$work"
cp -R "$PWD/lib" "$work/lib"
cd "$work"
forge test --offline -vv
