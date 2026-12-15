#!/usr/bin/env bash
# Replay signed modular first uses on a disposable local Cancun node.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
cleanup() {
  if [[ -n "${node_pid:-}" ]]; then kill "$node_pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
if [[ "${1:-}" == --estimate ]]; then
  forge build --offline test/Estimation.t.sol -q
fi
BOOTLOADER_EXPORT_COSTS=true forge test --offline --match-contract FirstUseCosts --json -vv > "$work/tests.json"
anvil --steps-tracing --host 127.0.0.1 --port 0 --hardfork cancun --chain-id 31337 >"$work/node.log" 2>&1 &
node_pid=$!
for _ in {1..100}; do
  if grep -q 'Listening on' "$work/node.log"; then break; fi
  sleep 0.1
done
port=$(sed -n 's/^Listening on 127\.0\.0\.1:\([0-9]*\)$/\1/p' "$work/node.log")
[[ -n "$port" ]]
url="http://127.0.0.1:$port"
anvil_rpc() { cast rpc --rpc-url "$url" "$@"; }
relay=$(anvil_rpc eth_accounts | jq -r '.[0]')
vectors=src/examples/vectors.json
ep=$(jq -r .entryPoint "$vectors")
deterministic=$(jq -r .deployer "$vectors")
zero=$(jq -r .salt "$vectors")
# Run a constructor or deterministic deployment, returning its raw output.
install_code() {
  local call output hash
  call=$(jq -nc --arg from "$relay" --arg to "$1" --arg data "$2" '{from:$from,to:$to,data:$data,gas:"0xe00000"}')
  output=$(anvil_rpc eth_call "$call" latest | jq -r .)
  hash=$(anvil_rpc eth_sendTransaction "$call" | jq -r .)
  anvil_rpc eth_getTransactionReceipt "$hash" | jq -e '.status == "0x1"' >/dev/null
  echo "$output"
}
deploy_deterministic() {
  local init args
  init=$(jq -r .bytecode.object "out/$1.sol/$2.json")
  args=${3:-0x}
  install_code "$deterministic" "$zero${init#0x}${args#0x}"
}
# Run the real pinned constructor at EntryPoint's v0.9 address, including its SenderCreator child.
anvil_rpc anvil_setNonce "$ep" 0x1 >/dev/null
anvil_rpc anvil_setCode "$ep" "$(jq -r .bytecode.object out/EntryPoint.sol/EntryPoint.json)" >/dev/null
anvil_rpc anvil_setCode "$ep" "$(install_code "$ep" 0x)" >/dev/null
creator=$(cast call --rpc-url "$url" "$ep" 'senderCreator()(address)')
[[ "$creator" == "$(jq -r .senderCreator "$vectors")" ]]
# Verifiers are independently deployed. No application supplies them to the canonical factory constructor.
secp=$(deploy_deterministic Verifiers Secp256k1Verifier)
sphincs=$(deploy_deterministic Verifiers SphincsVerifier)
[[ "$(cast to-checksum "$secp")" == "$(jq -r .ecdsa "$vectors")" ]]
[[ "$(cast to-checksum "$sphincs")" == "$(jq -r .sphincs "$vectors")" ]]
issuer=$(deploy_deterministic BootloaderFactory BootloaderFactory)
[[ "$(cast to-checksum "$issuer")" == "$(jq -r .factory "$vectors")" ]]
core=$(cast call --rpc-url "$url" "$issuer" 'bootloader()(address)')
[[ "$core" == "$(jq -r .bootloader "$vectors")" ]]
transport=$(deploy_deterministic Transport4337 Transport4337)
modular=$(deploy_deterministic AccountModular AccountModular "$(cast abi-encode 'f(address)' "$issuer")")
[[ "$(cast to-checksum "$transport")" == "$(jq -r .transport4337 "$vectors")" ]]
[[ "$(cast to-checksum "$modular")" == "$(jq -r .modular "$vectors")" ]]
deploy_deterministic FactoryAdapters Factory4337 "$(cast abi-encode 'f(address,address)' "$issuer" "$creator")" >/dev/null

topic=$(cast keccak 'UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)')
printf '%-27s %9s %9s %9s %10s %10s\n' Profile InitCode UserOp HandleOps TxGas EventGas
for profile in ECDSA LeanSphincs; do
  snapshot=$(anvil_rpc evm_snapshot | jq -r .)
  jq -r --arg test "test$profile()" '.[].test_results[$test].decoded_logs[]' "$work/tests.json" > "$work/fields"
  read_benchmark_field() { awk -v key="$1" '$1==key {print $NF}' "$work/fields"; }
  marker=$(read_benchmark_field marker)
  anvil_rpc anvil_setCode "$marker" "$(jq -r .deployedBytecode.object out/AccountSetup.sol/Marker.json)" >/dev/null
  anvil_rpc anvil_setBalance "$(read_benchmark_field proxy)" 0x4563918244f40000 >/dev/null
  anvil_rpc anvil_setBalance "$(read_benchmark_field payer)" 0xde0b6b3a7640000 >/dev/null
  anvil_rpc anvil_setBalance 0x0000000000000000000000000000000000b00001 0xde0b6b3a7640000 >/dev/null
  anvil_rpc anvil_setNextBlockBaseFeePerGas 0x3b9aca00 >/dev/null
  hash=$(anvil_rpc eth_sendRawTransaction "$(read_benchmark_field tx)" | jq -r .)
  anvil_rpc eth_getTransactionReceipt "$hash" > "$work/receipt"
  jq -e '.status == "0x1"' "$work/receipt" >/dev/null
  event=$(jq -er --arg topic "$topic" '.logs[] | select(.topics[0] == $topic) | .data' "$work/receipt")
  [[ "${event:129:1}" == 1 && $((16#${event:194:64})) == "$(read_benchmark_field UserOperationEvent)" ]]
  [[ "$(cast call --rpc-url "$url" "$marker" 'hits()(uint256)')" == 1 ]]
  if [[ "$profile" == ECDSA ]]; then
    if [[ "${1:-}" == --estimate ]]; then node script/check-estimation.cjs "$url" "$marker"; fi
    # EntryPoint itself reads the clock. Its children must not use the direct relay deadline path.
    anvil_rpc debug_traceTransaction "$hash" '{"disableMemory":true,"disableStack":true,"disableStorage":true}' |
      jq -e '[.structLogs[] | select(.depth > 1) | .op] as $ops |
        ([$ops[] | select(. == "CREATE2")] | length) == 1 and
        ([$ops[] | select(. == "TIMESTAMP" or . == "CREATE")] | length) == 0' >/dev/null
  fi
  gas=$(jq -r .gasUsed "$work/receipt")
  printf '%-27s %9d %9d %9d %10d %10d\n' "$profile" "$(read_benchmark_field initCode)" "$(read_benchmark_field 'abi.encode(op)')" \
    "$(read_benchmark_field handleOps)" "$((gas))" "$(read_benchmark_field UserOperationEvent)"
  anvil_rpc evm_revert "$snapshot" | jq -e . >/dev/null
done
