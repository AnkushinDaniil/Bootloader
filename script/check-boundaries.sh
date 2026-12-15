#!/usr/bin/env bash
# Check transitive compilation inputs, inherited methods and the Bootloader's exact ABI.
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
aa='account-abstraction|EntryPoint|ERC4337Utils|BatchExecutionLib|TransientAuthLib'
batch='ERC7821|BatchExecutionLib'
schemes='SlotDerivation\.sol|src/Verifiers\.sol|/lean-account/src/|/lean-sphincs/|/ECDSA\.sol|/SignatureChecker\.sol'
methods='ecdsaVerifier|oneTime|isRetired|sphincsVerifier|verifierSetHash|signers\('
delegation='redeemDelegations|delegationNonce|delegationHash|supportsDelegationMode'
management='installTransport|removeTransport|activateWithTransports|transportFor|executorFor'
transport_methods="validateUserOp|entryPoint|senderCreator|[Ff]rame|^execute\(|executionHash|supportsExecutionMode|$delegation|$management|isValidSignature|executeWithAction"
for unit in Bootloader BootloaderFactory Deploy; do
  file=$unit
  if [[ "$unit" == Deploy ]]; then file=Deploy.s; fi
  check_unit "$file" "$unit" "$frames|$aa|$batch|$schemes|src/(transports/|AccountUpdates)|ERC7710" "$methods|$transport_methods"
done
check_unit AccountUpdates AccountUpdates "$frames|$aa|$batch|$schemes" "$methods|$transport_methods"
check_unit TransportAccount TransportAccount "$frames|$aa|$schemes|Account4337|Account7710" "$frames|$methods|$delegation|$management|entryPoint|validateUserOp"
check_unit AccountModular AccountModular "$frames|$aa|$schemes|Account4337|Account7710|AccountDual|TransportConfigs" "$frames|$methods|$delegation|entryPoint|validateUserOp|isValidSignature"
for receiver in Account4337 Account7710 AccountFrames AccountDual AccountModular; do
  jq -e '
    .methodIdentifiers["execute(bytes32,bytes)"] == "e9ae5c53" and
    .methodIdentifiers["supportsExecutionMode(bytes32)"] == "d03c7914"
  ' "out/$receiver.sol/$receiver.json" >/dev/null
done
# An installed route must never be shadowed by a native function on the router.
reserved=$(sed -n '/function _reserved(/,/^    }/p' src/transports/AccountModular.sol)
while read -r method; do
  [[ "$reserved" == *"this.$method.selector"* ]] || {
    echo "Missing reserved router selector for $method" >&2
    exit 1
  }
done < <(jq -r '.abi[] | select(.type == "function") | .name' out/AccountModular.sol/AccountModular.json)
check_unit Account4337 Account4337 "$frames|$schemes|Account7710" "$frames|$methods|$delegation"
check_unit Account7710 Account7710 "$frames|$aa|$schemes|Account4337" "$frames|$methods|validateUserOp|entryPoint|isValidSignature"
check_unit FactoryAdapters Factory4337 "$frames|$schemes|$batch" "$frames|$methods"
for verifier in Secp256k1Verifier SphincsVerifier; do
  check_unit Verifiers "$verifier" "$frames" "$frames"
done
# Frames receivers only know the transport interface. Resolution runs in an external static call.
check_unit AccountFrames AccountFrames "$aa|$schemes|/Frame(Claims|Code)\.sol|Account7710" "$methods|$delegation|validateUserOp|entryPoint|frameClaim"
check_unit AccountDual AccountDual "$schemes|/Frame(Claims|Code)\.sol|Account7710" "$methods|$delegation|frameClaim"
check_unit FrameClaims FrameClaims "$aa|$batch|$schemes|/FrameCode\.sol" '^$'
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
jq -e '.methodIdentifiers["redeemDelegations(bytes[],bytes32[],bytes[])"] == "cef6d209"' \
  out/Account7710.sol/Account7710.json >/dev/null
echo "Passed the Bootloader ABI, update selectors and verifier, factory and transport dependency checks."
