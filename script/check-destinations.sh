#!/usr/bin/env bash
# Rebuild the pinned Lean account and extract MetaMask's published CREATE2 inputs.
# METAMASK_SOURCE can point to a local clone for an offline check.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
forge build --offline --out "$work/out" --cache-path "$work/cache" lib/lean-account/src/LeanAccount.sol >/dev/null
jq '{bytecode: {object: .bytecode.object}}' "$work/out/LeanAccount.sol/LeanAccount.json" > "$work/LeanAccount.json"

commit=bfbdf9795a976833ed2fa000baf42fbb83958b03
fetch() {
  local source="broadcast/$1.s.sol/1/$2.json"
  if [[ -n "${METAMASK_SOURCE:-}" ]]; then
    git -C "$METAMASK_SOURCE" show "$commit:$source"
  else
    curl -fsSL --retry 3 "https://raw.githubusercontent.com/MetaMask/delegation-framework/$commit/$source"
  fi
}
fetch DeployDelegationFramework run-latest > "$work/manager.json"
fetch DeployCaveatEnforcers run-1743424334 > "$work/enforcers.json"
jq -es '
  [.[].transactions[] | select(.transactionType == "CREATE2" and
      .transaction.to == "0x4e59b44847b379578588920ca78fbf26c0b4956c") |
    select(.contractName == "DelegationManager" or .contractName == "ExactExecutionEnforcer"
      or .contractName == "LimitedCallsEnforcer") |
    {key: .contractName, value: .transaction.input}]
  | if length == 3 then from_entries else error("expected three CREATE2 deployments") end
' "$work/manager.json" "$work/enforcers.json" > "$work/MetaMask.json"

for fixture in LeanAccount MetaMask; do
  if [[ "${1:-}" == --write ]]; then cp "$work/$fixture.json" "test/fixtures/$fixture.json"; fi
  cmp "$work/$fixture.json" "test/fixtures/$fixture.json"
done
echo "Verified pinned Lean creation code and MetaMask v1.3.0 deployment inputs."
