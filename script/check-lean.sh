#!/usr/bin/env bash
# Reproduce the unmodified upstream deployment fixture without linking it into the project.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
forge build --offline --out "$work/out" --cache-path "$work/cache" lib/lean-account/src/LeanAccount.sol >/dev/null
jq '{bytecode: {object: .bytecode.object}}' "$work/out/LeanAccount.sol/LeanAccount.json" > "$work/LeanAccount.json"
if [[ "${1-}" == --write ]]; then
  cp "$work/LeanAccount.json" test/fixtures/LeanAccount.json
fi
cmp "$work/LeanAccount.json" test/fixtures/LeanAccount.json
cast keccak "$(jq -r .bytecode.object "$work/LeanAccount.json")"
