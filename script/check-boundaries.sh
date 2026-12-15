#!/usr/bin/env bash
# Check transitive compilation inputs, inherited methods and the absence of a fallback.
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
transport_methods='validateUserOp|entryPoint|senderCreator|[Ff]rame|^execute\(|executionHash|supportsExecutionMode|redeemDelegations|isValidSignature|executeWithAction'
for unit in Bootloader BootloaderFactory Deploy; do
  file=$unit
  if [[ "$unit" == Deploy ]]; then file=Deploy.s; fi
  check_unit "$file" "$unit" "$frames|$aa|src/(transports/|AccountUpdates)|ERC7710" "$transport_methods"
done
check_unit Account4337 Account4337 "$frames" "$frames"
check_unit AccountFrames AccountFrames "$aa" 'validateUserOp|entryPoint|^execute\(|supportsExecutionMode'
jq -e '
  (.methodIdentifiers == {
     "setSigners((address,bytes)[])":"2be7fe01",
     "migrate(address,address,bytes,bytes)":"cdf39753"
  }) and (all(.abi[]; .type != "fallback" and .type != "receive"))
' out/Bootloader.sol/Bootloader.json >/dev/null
echo "Passed the two-function Bootloader ABI, factory, deployment script and transport dependency checks."
