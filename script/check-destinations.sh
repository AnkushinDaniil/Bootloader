#!/usr/bin/env bash
# Check the release and replay the published manager and caveat enforcers locally.
set -euo pipefail
cd "$(dirname "$0")/.."
framework=lib/delegation-framework
commit=bfbdf9795a976833ed2fa000baf42fbb83958b03
if [[ "$(git -C "$framework" rev-parse HEAD)" != "$commit" ]]; then
  echo "Expected MetaMask v1.3.0. Run git submodule update --init lib/delegation-framework." >&2
  exit 1
fi
git -C "$framework" diff --exit-code "$commit" -- \
  broadcast/DeployDelegationFramework.s.sol/1/run-latest.json \
  broadcast/DeployCaveatEnforcers.s.sol/1/run-1743424334.json
forge test --offline --match-contract '^(Transport7710Test|Transport1271Test|DestinationsTest|KeyConfigTest)$'
