#!/usr/bin/env bash
# Check the transitive compilation inputs and the inherited public surface.
set -euo pipefail
cd "$(dirname "$0")/.."
forge build --offline -q
check_unit() {
  local artifact="out/$1.sol/$2.json"
  jq -e --arg sources "$3" --arg methods "$4" '
    (all(.metadata.sources | keys[]; test($sources) | not)) and
    (all(.methodIdentifiers | keys[]; test($methods) | not))
  ' "$artifact" >/dev/null || { echo "Unexpected dependency or selector in $2" >&2; exit 1; }
}
frames='[Ff]rame'
aa='account-abstraction|EntryPoint|ERC7821|BatchExecutionLib|TransientAuthLib'
integrated='src/(integrated/|Bootloader|UpdateManager|handoffs/)|ERC7710|LeanAccount.sol|BunkerAccount.sol'
transport_methods='validateUserOp|entryPoint|senderCreator|[Ff]rame|^execute\(|executionHash|supportsExecutionMode|redeemDelegations|isValidSignature|executeWithAction'
for unit in CanonicalBootloader CanonicalDeployer DeployCanonical; do
  file=$unit
  if [[ "$unit" == DeployCanonical ]]; then file=DeployCanonical.s; fi
  check_unit "$file" "$unit" "$frames|$aa|$integrated|src/transports/" "$transport_methods"
done
check_unit Account4337 Account4337 "$frames|$integrated" "$frames"
check_unit AccountFrames AccountFrames "$aa|$integrated" 'validateUserOp|entryPoint|^execute\(|supportsExecutionMode'
jq -e '
  (.methodIdentifiers | keys) == ([
    "authorityHash()", "ecdsaVerifier()", "executeUpdates(uint256,bytes[])",
    "executeWithSignature(bytes,uint256,bytes)", "initialize((address,bytes)[])",
    "install(address,bytes,bytes)", "isRetired(address)", "keyProofHash(bytes32,uint256)",
    "leanSphincsVerifier()", "oneTime()", "proxiableUUID()", "signedUpdateHash(bytes,uint256)",
    "signers()", "signersHash()", "updateImplementation(address,bytes)", "updateNonce()",
    "updateSigners((address,bytes)[])", "verifierSetHash()"
  ] | sort)' out/CanonicalBootloader.sol/CanonicalBootloader.json >/dev/null
echo "Passed canonical build, deploy script, selectors and single-transport dependency checks."
