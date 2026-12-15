# Bootloader

One ERC-1967 proxy stores **one verifier address and one opaque key**. The wallet chooses the pair. The [Bootloader](src/Bootloader.sol) runs only at first use and exposes two functions.

```solidity
function setSigner(Signer calldata initial) external;
function migrate(address route, address implementation, bytes calldata initData, bytes calldata signature) external;
```

The [factory](src/BootloaderFactory.sol) creates the proxy with `setSigner` as constructor data. It then calls `migrate` in the same transaction. The proxy checks the initial signer's approval, runs the signed initializer, installs the implementation and checks the activated authority. A failure rolls back creation. Repeating the factory call cannot reset an existing account.

| Migration path | Caller | Authorization |
| --- | --- | --- |
| First use · `Bootloader.migrate` | Factory | The initial signer approves the exact route, destination and setup. |
| Later · `AccountUpdates.migrate(implementation, initData)` | Account itself | An authenticated self-call uses `updateImplementation` internally. It needs no additional migration signature. |

## One account, two changes

```sh
forge test --match-contract TransportLifecycle -vv
```

The [example](test/TransportLifecycle.t.sol) prints the same proxy and signer hash at each step.

| Active implementation | Update nonce | Evidence |
| --- | ---: | --- |
| [ERC-4337](src/transports/Account4337.sol) | 1 | UserOp 0 deploys and executes. A signed Frames request reaches a missing VERIFY selector. |
| [ERC-4337 + Frames](src/transports/AccountDual.sol) | 2 | UserOp 1 upgrades in validation with empty application calldata. UserOp 2 and Frames nonce 1 both succeed. |
| [Frames](src/transports/AccountFrames.sol) | 3 | Frames nonce 2 upgrades through SENDER. Frames nonce 3 succeeds. A freshly signed UserOp 3 reaches the missing validation selector. |

## Address and key storage

```text
initial  = (address verifier, bytes key)
setup    = abi.encodeCall(Bootloader.setSigner, initial)
creation = ERC1967Proxy.creationCode || abi.encode(bootloader, setup)
proxy    = last20(keccak256(0xff || factory || bytes32(0) || keccak256(creation)))
```

The [deployment script](script/Deploy.s.sol) deploys just the factory and its Bootloader. The [example verifiers](src/Verifiers.sol) deploy independently. Prediction never calls them. The chain ID, adapter, destination, initializer and signature are absent from CREATE2. The same pair with identical deployment inputs gives the same address across chains. A local rotation leaves the original pair in control of undeployed accounts on other chains.

The [deployment vectors](examples/vectors.json) changed with the new factory bytecode, independent verifier deployments and single-pair ABI. The previous example predicted `0x5EED7fC1D46FAa51C667305270A55092FAa4119D`. This build predicts `0x15F278142BF725A5586ba218f7B2c0fD9e6230b8`.

[KeyConfig](src/KeyConfig.sol) isolates the proxy's credential storage. A future implementation can override `_signer` and `_setSigner` and move the pair in a signed initializer. The outgoing implementation checks that the destination reads the agreed signer, implementation and epoch. The [storage tests](test/KeyConfig.t.sol) import the pair into another layout, clear the previous slots and validate subsequent rotation and execution. Omitting the import reverts the switch.

[Constants.sol](src/Constants.sol) contains the precomputed storage slots, typed-data hashes and protocol constants. Only the [slot tests](test/Constants.t.sol) derive the ERC-7201 values at runtime.

## Wallet integration

1. Choose a deployed [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) verifier and a nonempty key. Check the verifier's code and behavior on each chain. The account passes the raw key, digest and raw signature to `verify` by static call and checks for the full ABI-encoded magic word. The verifier defines the key and signature formats.
2. Compute `state = keccak256(abi.encode(bootloader, uint256(0), initial))`. Use EIP-712 domain `Bootloader`, version `1`, the chain ID and the predicted proxy. Sign `Migrate(bytes32 state,address route,address implementation,bytes initData)`. The route is the adapter or relayer that calls `factory.createAndMigrate`. Encode one approval as `uint16_be(length) || rawSignature`.
3. For [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337), put the setup approval into `initCode` before signing the UserOp. The [adapter](src/transports/FactoryAdapters.sol) accepts only the configured SenderCreator. The installed receiver validates `Execution(bytes32 state,bytes32 userOpHash)` with its current signer. The [EntryPoint v0.9](https://github.com/eth-infinitism/account-abstraction/tree/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410) tests run locally.

`activate` checks `keccak256(abi.encode(initial))`. To install a different signer atomically, use `activateWithSigner(next, proof)`. The successor proves possession over `keyProofHash(keccak256(abi.encode(next)), 0)` using the pre-update authority. The proof is the raw signature. The successor signs the first UserOp.

The signed implementation and initializer are trusted code. The account has no scheme-specific retirement policy. Use credentials suitable for every signature the selected route requires. An unused setup approval has no expiry. Nonces cannot prevent exposure from dropped transactions, orphaned blocks or use on other chains.

### After installation

[AccountUpdates](src/AccountUpdates.sol) keeps the `updateSigners` and `updateImplementation` selectors. The existing `updateSigners((address,bytes)[])` wire format accepts exactly one pair. A new pair requires a raw proof in a one-element `abi.encode(bytes[] proofs)` suffix. An unchanged pair needs no proof. A single authorization may bind both updates in that order. Each write advances the epoch. The current authority is `keccak256(abi.encode(implementation, epoch, signer))`.

* Direct relays use `executeWithSignature` for expiring updates. The self-call path uses the same upgrade checks.
* ERC-4337 uses the `BL01` signature envelope. Mandatory updates commit in validation. Empty `callData` skips execution. The installed implementation receives any optional [ERC-7821](https://eips.ethereum.org/EIPS/eip-7821) atomic batch. A pending dispatch binds the implementation, UserOp hash and exact calldata and blocks a second validation or update.
* If execution reverts or exhausts its gas, a settled bundle retains the update and consumed authorization. Failed setup prevents application execution. A reverted bundle rolls everything back.

### Frames transport

Only the [Frames receivers](src/transports/AccountFrames.sol) expose `verifyFrame`. They check the protocol caller and signed authority, then call [FrameClaims](src/transports/frames/FrameClaims.sol) statically with the current pair. The validator reads the current index, checks the allowed scope, verifies the claim over the transaction signature hash and permits one final SENDER self-call. Only APPROVE runs by delegatecall in the account.

Supply `FrameClaims(factory, helper, proof, secpVerifier, sphincsVerifier)` with separately deployed contracts. The last two arguments map the sample verifier addresses to proof formats in this transport only. Other verifiers can expose [frameClaim](src/transports/frames/IFrameVerifier.sol). An unresolved claim fails VERIFY. The constructor checks code presence. Verify the supplied bytecode before deployment.

The [model](test/FrameSetup.sol) follows [EIP-8141 at 7dbd3287](https://github.com/ethereum/EIPs/blob/7dbd3287/EIPS/eip-8141.md). Failed VERIFY unwinds DEFAULT deployment. Failed SENDER consumes the protocol nonce and reverts that call. Cancun tests model the new instructions and omit client fees and state-gas accounting. The [Yul helper](src/transports/frames/FrameHelper.yul) and [test creation code](test/fixtures/FrameCode.sol) are pinned to [9b9fda7](https://github.com/ethereum/lean-account/tree/9b9fda777ffcbdd70bfe8a6920f2debe82c12895).

## Local measurements

The [benchmark](script/measure-first-use.sh) replays signed transactions on disposable Cancun Anvil snapshots with equal prefunding, a cold marker and no paymaster. Integrated values come from the [previous comparison](https://github.com/leekt/Bootloader/tree/b36c587).

| First use | Signatures | initCode bytes | ABI UserOp bytes | handleOps bytes | Receipt gas |
| --- | ---: | ---: | ---: | ---: | ---: |
| Integrated ECDSA | 1 | 248 | 1,184 | 1,284 | 361,625 |
| ECDSA | 2 | 504 | 1,440 | 1,540 | 398,273 |
| Integrated SPHINCS | 1 | 280 | 6,784 | 6,884 | 590,870 |
| SPHINCS | 2 | 6,104 | 12,608 | 12,708 | 824,730 |

Each framed approval costs 67 bytes for ECDSA and 5,648 bytes for the pinned SPHINCS signer. Public bundler acceptance is unverified. The two-signature SPHINCS UserOp exceeds the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) 8,192-byte limit.

| Component | Runtime bytes |
| --- | ---: |
| Bootloader | 3,192 |
| BootloaderFactory | 1,934 |
| Account4337 | 11,077 |
| AccountDual | 11,581 |
| AccountFrames | 7,758 |
| FrameClaims | 1,872 |
| Each adapter | 790 |

## Checks

Use Foundry 1.9.0, Solidity 0.8.28 and the pinned submodules. The baseline script runs commit `22cc120f` in a temporary directory.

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
