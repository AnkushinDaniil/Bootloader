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
schemes='SlotDerivation\.sol|src/auth/Verifiers\.sol|/lean-account/src/|/lean-sphincs/|/ECDSA\.sol|/SignatureChecker\.sol'
methods='ecdsaVerifier|oneTime|isRetired|sphincsVerifier|verifierSetHash|signers\('
delegation='redeemDelegations|delegationNonce|delegationHash|supportsDelegationMode'
management='installTransport|removeTransport|activate|transportFor|executorFor'
transport_methods="validateUserOp|entryPoint|senderCreator|[Ff]rame|^execute\(|executeFromExecutor|executionHash|supportsExecutionMode|$delegation|$management|isValidSignature|executeWithAction"
for unit in Bootloader BootloaderFactory Deploy; do
  file=$unit
  if [[ "$unit" == Deploy ]]; then file=Deploy.s; fi
  check_unit "$file" "$unit" "$frames|$aa|$batch|$schemes|src/(transports/|AccountUpdates|AccountModular)|ERC7710" "$methods|$transport_methods"
done
check_unit AccountUpdates AccountUpdates "$frames|$aa|$batch|$schemes" "$methods|$transport_methods"
check_unit AccountModular AccountModular "$frames|$aa|$schemes|src/transports/|TransportConfigs" "$frames|$methods|$delegation|executeFromExecutor|entryPoint|validateUserOp|isValidSignature"
# Only one concrete contract in src can serve as the proxy's installed implementation.
implementations=$(jq -r '
  select((.bytecode.object | length) > 2 and .methodIdentifiers["proxiableUUID()"] != null)
  | .metadata.settings.compilationTarget | to_entries[]
  | select(.key | startswith("src/")) | [.key, .value] | @tsv
' out/*.sol/*.json | while read -r source contract; do
  if [[ -f "$source" ]]; then echo "$contract"; fi
done)
[[ "$implementations" == AccountModular ]] || { echo "Expected AccountModular only, found $implementations" >&2; exit 1; }
jq -e '
  .methodIdentifiers["execute(bytes32,bytes)"] == "e9ae5c53" and
  .methodIdentifiers["supportsExecutionMode(bytes32)"] == "d03c7914" and
  .methodIdentifiers["proxiableUUID()"] == "52d1902d" and
  .methodIdentifiers["installTransport((address,bytes4[],address))"] != null and
  .methodIdentifiers["activate(bytes32,(address,bytes4[],address)[])"] != null and
  .methodIdentifiers["removeTransport(address)"] != null
' out/AccountModular.sol/AccountModular.json >/dev/null

# Each transport exposes only its protocol methods and the shared execution entry point.
module_sources="$schemes|src/(AccountModular|AccountUpdates|Bootloader|auth/KeyConfig|auth/AccountAuth)"
module_methods="$management|proxiableUUID|migrate|updateImplementation|updateSigners|executeUpdates|executeWithSignature|signer\(|authorityHash"
check_unit Transport4337 Transport4337 "$module_sources|$frames|Transport7710" "$module_methods|$frames|$delegation"
check_unit Transport7710 Transport7710 "$module_sources|$frames|$aa|Transport4337|DelegationManager" "$module_methods|$frames|$delegation|validateUserOp|entryPoint|isValidSignature"
check_unit DelegationManager DelegationManager "$module_sources|$frames|$aa|/Transport(4337|7710)?\.sol" "$module_methods|$frames|validateUserOp|entryPoint|^execute"
check_unit TransportFrames TransportFrames "$module_sources|$aa|/Frame(Claims|Code)\.sol|Transport7710" "$module_methods|$delegation|validateUserOp|entryPoint|frameClaim"
for module in Transport4337 Transport7710 TransportFrames; do
  jq -e '
    .methodIdentifiers["execute(bytes32,bytes)"] == "e9ae5c53" and
    (all(.abi[]; .type != "fallback" and .type != "receive"))
  ' "out/$module.sol/$module.json" >/dev/null
done
# An installed route must never be shadowed by a native function on the router.
reserved=$(sed -n '/function _reserved(/,/^    }/p' src/AccountModular.sol)
while read -r method; do
  [[ "$reserved" == *"this.$method.selector"* ]] || {
    echo "Missing reserved router selector for $method" >&2
    exit 1
  }
done < <(jq -r '.abi[] | select(.type == "function") | .name' out/AccountModular.sol/AccountModular.json)
check_unit FactoryAdapters Factory4337 "$frames|$schemes|$batch" "$frames|$methods"
for verifier in Secp256k1Verifier SphincsVerifier; do
  check_unit Verifiers "$verifier" "$frames" "$frames"
done
check_unit FrameClaims FrameClaims "$module_sources|$aa|$batch|/FrameCode\.sol" '^$'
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
jq -e '.methodIdentifiers == {
    "execute(bytes32,bytes)": "e9ae5c53",
    "executeFromExecutor(bytes32,bytes)": "d691c964"
}' out/Transport7710.sol/Transport7710.json >/dev/null
jq -e '
  .methodIdentifiers["redeemDelegations(bytes[],bytes32[],bytes[])"] == "cef6d209" and
  .methodIdentifiers["delegationNonce(address)"] == "94b7175c"
' out/DelegationManager.sol/DelegationManager.json >/dev/null
echo "Passed the Bootloader, modular account, transport, verifier and factory boundary checks."
