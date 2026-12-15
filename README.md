# Bootloader

[Bootloader](src/Bootloader.sol) runs only during deployment. Its entire external interface is two functions.

```solidity
function setSigners(Signer[] calldata initial) external;
function migrate(address route, address implementation, bytes calldata initData, bytes calldata signatures) external;
```

[BootloaderFactory](src/BootloaderFactory.sol) calls both in one transaction. It passes `setSigners` to the ERC-1967 proxy constructor, then calls `migrate` on the new proxy. The proxy verifies every initial signer's approval before running the exact signed setup and installing the destination. Failure reverts creation. No factory method can reset an existing proxy.

Once installed, the account handles its own authorization and upgrades. It never calls the Bootloader again.

## One account, two changes

```sh
forge test --match-contract TransportLifecycle -vv
```

The [example](test/TransportLifecycle.t.sol) prints the proxy, implementation, ordered signer hash, update nonce and available transports at each step. The application only records a marker or reads the signer hash.

| Active code | Update nonce | Evidence |
| --- | ---: | --- |
| [ERC-4337](src/transports/Account4337.sol) | 1 | UserOp 0 deploys and executes. A signed Frames request reaches a missing VERIFY selector. |
| [ERC-4337 + Frames](src/transports/AccountDual.sol) | 2 | UserOp 1 calls `updateImplementation` in validation with empty application calldata. UserOp 2 and Frames nonce 1 both succeed. |
| [Frames](src/transports/AccountFrames.sol) | 3 | Frames nonce 2 calls `updateImplementation` through SENDER. Frames nonce 3 succeeds. Fresh UserOp 3 reaches the missing validation selector. |

The proxy stays at `0x5EED7fC1D46FAa51C667305270A55092FAa4119D`. Its ordered signer hash stays at `0xf9241b9b1353b73d28562e9601b1c5652bc98fa0a06e246ed45675d532de5b70`. The final test independently verifies the current signature and EntryPoint nonce before checking `AA23 reverted`.

## Address and first use

The factory is the only CREATE2 issuer. It deploys the native verifiers and Bootloader once. The [deployment script](script/Deploy.s.sol) needs no EntryPoint or Frames helper.

```text
S0       = ordered (address verifier, bytes key)[]
setup    = abi.encodeCall(Bootloader.setSigners, (S0))
creation = ERC1967Proxy.creationCode || abi.encode(bootloader, setup)
proxy    = last20(keccak256(0xff || factory || bytes32(0) || keccak256(creation)))
```

Only S0 varies per account. The chain ID, adapter, destination, initialization bytes and approval are absent from CREATE2. Identical inputs predict the same proxy across chains. [Tests](test/FrameRoutes.t.sol) recreate the infrastructure for ERC-4337, Frames and a direct relay on three clean chain snapshots. A rotation on one chain leaves S0 in control of undeployed accounts elsewhere.

The [vectors](examples/vectors.json) changed with the factory code and constructor call. The integrated build at [22cc120f](https://github.com/leekt/Bootloader/tree/22cc120f) predicted `0x2C44ba90F2392eb08400f91A05E4eC36E5BfCBE4` for its 36-byte fixture. The exact same tuple now predicts `0x818B4A267b47f897C0Aae37418F3be1461a89632`. Using the new native leanSPHINCS verifier with those bytes predicts `0x415191EE617BACe26bD4dc1C20D8AE41f51c78cB`.

### Signing

1. Compute `state = keccak256(abi.encode(bootloader, uint256(0), S0))`. Use the EIP-712 domain `Bootloader`, version `1`, the current chain ID and the predicted proxy.
2. Sign `Migrate(bytes32 state,address route,address implementation,bytes initData)`. The route is the adapter or direct relayer that calls `factory.createAndMigrate(initial, implementation, initData, signatures)`. EIP-712 hashes the full initializer bytes. Each ordered [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) signature has a two-byte big-endian length prefix.
3. For [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337), put the approval in `initCode` **before** hashing the UserOp. The [adapter](src/transports/FactoryAdapters.sol) accepts only the configured SenderCreator. The installed account validates `Execution(bytes32 state,bytes32 userOpHash)` with the new authority. The real [EntryPoint v0.9](https://github.com/eth-infinitism/account-abstraction/tree/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410) runs locally.

The approved [receiver](src/transports/TransportAccount.sol) prepares the account by delegatecall **before** the implementation slot changes. This lets possession proofs use the original authority. `activate` confirms the expected signer hash. `activateWithSigners` replaces the list and retires one-time credentials. A one-time initial signer must use the second path. Only the successor signs the UserOp. A fresh reusable key proves possession at its index. Retained keys and new one-time keys need no proof.

The Bootloader checks the UUPS slot, verifier identities and the receiver's commitment to the installed implementation, epoch and signer list. The signed code is trusted and must follow that setup convention. Deployment has no clock check. An unused approval remains valid for its signed state and route. Local nonces cannot protect credentials exposed by dropped transactions, orphaned blocks or signatures on other chains.

### After installation

[AccountUpdates](src/AccountUpdates.sol) provides independent `updateSigners` and `updateImplementation` operations. A single approval can bind both in that order. Each write advances the persistent epoch. The existing account also accepts expiring signed updates through `executeWithSignature`.

* ERC-4337 uses the `BL01` signature envelope. Mandatory updates commit in validation. Empty `callData` skips execution. The installed implementation receives any optional [ERC-7821](https://eips.ethereum.org/EIPS/eip-7821) atomic batch. A pending dispatch binds implementation, UserOp hash and exact calldata. A second validation or update is blocked while it is pending.
* If the application reverts or exhausts its gas, a settled bundle retains the update, retirement and consumed authorization. Failed mandatory setup prevents application execution. An outer revert, including a later validation failure, rolls everything back.
* The [Frames model](test/FrameSetup.sol) follows the [pinned EIP-8141 draft](https://github.com/ethereum/EIPs/blob/7dbd3287/EIPS/eip-8141.md). It verifies an ECDSA proof over the typed RLP request, optionally deploys in DEFAULT and checks the installed authority under STATICCALL in VERIFY. The driver models APPROVE and nonce consumption before one SENDER self-call. Static VERIFY rejects active one-time keys. A failed VERIFY unwinds deployment. A failed SENDER consumes the protocol nonce and reverts that call.

## Local measurements

The [benchmark](script/measure-first-use.sh) replays signed transactions on disposable Cancun Anvil snapshots. Each comparison uses the same key material, a cold marker call, equal prefunding and no paymaster. The integrated measurements are from the [previous comparison](https://github.com/leekt/Bootloader/tree/b36c587). Gas limits for validation, execution and pre-verification were 480,000 / 180,000 / 60,000 for ECDSA and 2,000,000 / 180,000 / 250,000 for leanSPHINCS.

| First use | Account signatures | initCode bytes | ABI UserOp bytes | handleOps bytes | Receipt gas |
| --- | ---: | ---: | ---: | ---: | ---: |
| Integrated ECDSA | 1 | 248 | 1,184 | 1,284 | 361,625 |
| ECDSA | 2 | 568 | 1,504 | 1,604 | 435,819 |
| Integrated leanSPHINCS | 1 | 280 | 6,784 | 6,884 | 590,870 |
| leanSPHINCS | 2 | 6,168 | 12,672 | 12,772 | 857,653 |

A framed signature costs 67 bytes for ECDSA and 5,648 for the pinned leanSPHINCS test signer. Public bundler acceptance is unverified. The two-signature leanSPHINCS UserOp exceeds the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) 8,192-byte limit. Both leanSPHINCS measurements exceed the public validation gas setting. Frames uses modeled instructions on Cancun and omits client fee and state-gas accounting. The modeled first-use prefix exceeds the draft public gas limits.

| Component | Runtime bytes |
| --- | ---: |
| Bootloader | 5,419 |
| BootloaderFactory | 2,313 |
| Account4337 | 14,012 |
| AccountDual | 14,270 |
| AccountFrames | 10,821 |
| FrameClaims | 2,232 |
| Each adapter | 918 |

The frozen runtime shrank from 11,093 bytes in the previous experiment. Each installed implementation now includes the shared update logic. The tradeoff favors a small, fixed address derivation contract when future transports are uncertain. Two large signatures remain a first-use constraint.

## Checks

Use Foundry 1.9.0, Solidity 0.8.28 and the pinned submodules. The comparison script runs the original Lean, Bunker, signed execution and delegation suites from commit `22cc120f` in a temporary directory.

```sh
git submodule update --init lib/lean-account lib/bunker lib/leekt-bunker lib/oz-bunker
git -C lib/lean-account submodule update --init
git -C lib/bunker submodule update --init contracts/lib/openzeppelin-contracts
forge fmt --check
forge test -vv
forge build --sizes
./script/check-boundaries.sh
./script/measure-first-use.sh
./script/check-baseline.sh
```
