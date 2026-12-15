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
batch='ERC7821|BatchExecution|BatchTransport'
schemes='SlotDerivation\.sol|src/examples/Verifiers\.sol|/lean-account/src/|/lean-sphincs/|/ECDSA\.sol|/SignatureChecker\.sol'
methods='ecdsaVerifier|oneTime|isRetired|sphincsVerifier|verifierSetHash|signers\('
delegation='redeemDelegations|delegationNonce|delegationHash|supportsDelegationMode'
management='installTransport|removeTransport|activate|transportFor|executorFor'
transport_methods="validateUserOp|entryPoint|senderCreator|[Ff]rame|^execute\(|executeFromExecutor|executionHash|supportsExecutionMode|$delegation|$management|isValidSignature|executeWithAction"
for unit in Bootloader BootloaderFactory Deploy; do
  file=$unit
  if [[ "$unit" == Deploy ]]; then file=Deploy.s; fi
  check_unit "$file" "$unit" "$frames|$aa|$batch|$schemes|src/examples/|ERC7710" "$methods|$transport_methods"
done
# Target-specific readiness and authority checks stay out of canonical deployment.
for unit in Bootloader BootloaderFactory; do
  check_unit "$unit" "$unit" 'IERC1822|UUPSUpgradeable|IERC165|ERC165Checker|IAccountSigner|EstimateVerifier' \
    'proxiableUUID|authorityHash|initialAuthority|supportsInterface'
done
# Every source outside src/examples must belong to the factory's dependency tree.
diff -u \
  <(jq -r '.metadata.sources | keys[] | select(startswith("src/"))' out/BootloaderFactory.sol/BootloaderFactory.json) \
  <(find src -type f \( -name '*.sol' -o -name '*.yul' \) ! -path 'src/examples/*' | LC_ALL=C sort)
check_unit AccountUpdates AccountUpdates "$frames|$aa|$batch|$schemes" "$methods|$transport_methods"
check_unit AccountModular AccountModular "$frames|$aa|$schemes|src/examples/transports/|TransportConfigs" "$frames|$methods|$delegation|executeFromExecutor|entryPoint|validateUserOp|isValidSignature"
# AccountModular is the only UUPS implementation shipped under src/examples.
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
  .methodIdentifiers["supportsInterface(bytes4)"] == "01ffc9a7" and
  .methodIdentifiers["signer()"] == "238ac933" and
  .methodIdentifiers["signerHash()"] == "1eab0ead" and
  .methodIdentifiers["installTransport((address,bytes4[],address))"] != null and
  .methodIdentifiers["activate(bytes32,(address,bytes4[],address)[])"] != null and
  .methodIdentifiers["removeTransport(address)"] != null
' out/AccountModular.sol/AccountModular.json >/dev/null

# Only transports with external executors expose execute. Frames authorizes native account self-calls.
module_sources="$schemes|src/(examples/(AccountModular|AccountUpdates)|Bootloader|auth/KeyConfig|auth/AccountAuth)"
module_methods="$management|proxiableUUID|migrate|updateImplementation|updateSigners|executeUpdates|executeWithSignature|signer\(|authorityHash"
check_unit Transport1271 Transport1271 "$module_sources|$frames|$aa|$batch|Transport4337|Transport7710|DelegationManager" "$module_methods|$frames|$delegation|^execute"
check_unit Transport4337 Transport4337 "$module_sources|$frames|Transport7710|Transport1271|EstimateVerifier" "$module_methods|$frames|$delegation"
check_unit Transport7710 Transport7710 "$module_sources|$frames|$aa|Transport4337|DelegationManager" "$module_methods|$frames|$delegation|validateUserOp|entryPoint|isValidSignature"
check_unit DelegationManager DelegationManager "$module_sources|$frames|$aa|/Transport(4337|7710)?\.sol" "$module_methods|$frames|validateUserOp|entryPoint|^execute"
check_unit TransportFrames TransportFrames "$module_sources|$aa|$batch|/Frame(Claims|Code)\.sol|Transport7710" "$module_methods|$delegation|validateUserOp|entryPoint|frameClaim"
jq -e '
  .methodIdentifiers == {
    "frameLogic()": "735539de",
    "verifyFrame(bytes32)": "7c2d30d0"
  } and (all(.abi[]; .type != "fallback" and .type != "receive"))
' out/TransportFrames.sol/TransportFrames.json >/dev/null
jq -e '
  .methodIdentifiers == {"isValidSignature(bytes32,bytes)": "1626ba7e"} and
  (all(.abi[]; .type != "fallback" and .type != "receive")) and
  (all(.abi[] | select(.type == "function"); .stateMutability == "view"))
' out/Transport1271.sol/Transport1271.json >/dev/null
for module in Transport4337 Transport7710; do
  jq -e '
    .methodIdentifiers["execute(bytes32,bytes)"] == "e9ae5c53" and
    (all(.abi[]; .type != "fallback" and .type != "receive"))
  ' "out/$module.sol/$module.json" >/dev/null
done
# An installed route must never be shadowed by a native function on the router.
reserved=$(sed -n '/function _reserved(/,/^    }/p' src/examples/AccountModular.sol)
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
     "initialize((address,bytes))":"15ee6895",
     "executeWithSignature(address,bytes[],bytes)":"8f1f4092",
     "setSigner((address,bytes),bytes)":"cb0d5ee8",
     "migrate(address,bytes)":"c3fbb6fd",
     "signer()":"238ac933",
     "updateNonce()":"0feca68a"
  }) and (all(.abi[]; .type != "fallback" and .type != "receive"))
' out/Bootloader.sol/Bootloader.json >/dev/null
jq -e '.methodIdentifiers == {
    "bootloader()":"f796dee6",
    "createAccount((address,bytes),bytes[],bytes)":"51ed7080",
    "getAddress((address,bytes))":"c81697b5"
}' out/BootloaderFactory.sol/BootloaderFactory.json >/dev/null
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
