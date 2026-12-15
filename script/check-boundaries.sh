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
schemes='SlotDerivation\.sol|src/Verifiers\.sol|/lean-account/src/|/lean-sphincs/|/ECDSA\.sol|/SignatureChecker\.sol'
methods='ecdsaVerifier|oneTime|isRetired|sphincsVerifier|verifierSetHash|signers\('
transport_methods='validateUserOp|entryPoint|senderCreator|[Ff]rame|^execute\(|executionHash|supportsExecutionMode|redeemDelegations|isValidSignature|executeWithAction'
for unit in Bootloader BootloaderFactory Deploy; do
  file=$unit
  if [[ "$unit" == Deploy ]]; then file=Deploy.s; fi
  check_unit "$file" "$unit" "$frames|$aa|$schemes|src/(transports/|AccountUpdates)|ERC7710" "$methods|$transport_methods"
done
check_unit AccountUpdates AccountUpdates "$frames|$aa|$schemes" "$frames|$methods"
check_unit Account4337 Account4337 "$frames|$schemes" "$frames|$methods"
check_unit FactoryAdapters Factory4337 "$frames|$schemes" "$frames|$methods"
for verifier in Secp256k1Verifier SphincsVerifier; do
  check_unit Verifiers "$verifier" "$frames" "$frames"
done
# Frames receivers only know the transport interface. Resolution runs in an external static call.
check_unit AccountFrames AccountFrames "$aa|$schemes|/Frame(Claims|Code)\.sol" "$methods|validateUserOp|entryPoint|^execute\(|supportsExecutionMode|frameClaim"
check_unit AccountDual AccountDual "$schemes|/Frame(Claims|Code)\.sol" "$methods|frameClaim"
check_unit FrameClaims FrameClaims "$aa|$schemes|/FrameCode\.sol" '^$'
jq -e '
  (.methodIdentifiers == {
     "setSigner((address,bytes))":"0c5e8ffc",
     "migrate(address,address,bytes,bytes)":"cdf39753"
  }) and (all(.abi[]; .type != "fallback" and .type != "receive"))
' out/Bootloader.sol/Bootloader.json >/dev/null
jq -e '
  .methodIdentifiers["updateSigners((address,bytes)[])"] == "fa5726a1" and
  .methodIdentifiers["updateImplementation(address,bytes)"] == "b69cbd4c"
' out/AccountUpdates.sol/AccountUpdates.json >/dev/null
echo "Passed the Bootloader ABI, update selectors and verifier, factory and transport dependency checks."
