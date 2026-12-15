#!/usr/bin/env bash
# Disposable local demo. No private keys, remote RPC, or project npm installation required.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
cleanup() {
  if [[ -n "${node_pid:-}" ]]; then kill "$node_pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
forge build --offline -q
cp examples/*.mjs "$work/"
npm install --prefix "$work" --no-fund --no-audit --ignore-scripts ethers@6.16.0
node "$work/vectors.mjs" > "$work/vectors.json"
cmp examples/vectors.json "$work/vectors.json"
anvil --host 127.0.0.1 --port 0 --chain-id 31337 > "$work/node.log" 2>&1 &
node_pid=$!
for _ in {1..100}; do
  if grep -q 'Listening on' "$work/node.log"; then break; fi
  sleep 0.1
done
port=$(sed -n 's/^Listening on 127\.0\.0\.1:\([0-9]*\)$/\1/p' "$work/node.log")
[[ -n "$port" ]]
rpc="http://127.0.0.1:$port"
relay=$(cast rpc --rpc-url "$rpc" eth_accounts | jq -r '.[0]')
for name in Deploy DeployHandoffs; do
  forge script "script/$name.s.sol:$name" --offline --rpc-url "$rpc" --sender "$relay" --unlocked --broadcast -q
done
node "$work/local.mjs" "$rpc"
