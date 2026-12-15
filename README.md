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

## Choose transports at runtime

Install [AccountModular](src/transports/AccountModular.sol) once. The owner can then add and remove external transports on the proxy. The proxy address, implementation and signer stay fixed during these changes. Each change advances `updateNonce()`, so old approvals stay stale even after reinstalling the same module.

```sh
forge test --match-contract ModularLifecycleTest -vv
```

The [test](test/AccountModular.t.sol) deploys through EntryPoint v0.9, installs Frames through a UserOp, then removes ERC-4337 through a modeled Frames SENDER call. A fresh Frames request succeeds and a freshly signed UserOp fails at the missing validation route.

**Trust every installed module as an implementation.** The router uses `delegatecall` to preserve the proxy's address, storage and original caller. A module can write any proxy storage, including the signer and implementation. Review the runtime code and its dependencies before signing. The pinned code hash covers the module itself. It cannot freeze an upgradeable target or external dependency.

### Install or remove a transport

For first use, sign `activateWithTransports(signerHash, configs)` as the initializer in the usual factory approval. Use `activate(signerHash)` to start with no modules. An existing fixed account can opt in with `updateImplementation(modular, "")`, then install its first module by signed update. The factory and Bootloader need no module configuration.

Each configuration contains `(address module, bytes32 codeHash, bytes4[] selectors, address executor)`. The account checks the deployed runtime hash at installation and on every dispatch. See the [wallet helpers](examples/TransportConfigs.sol) for the three supplied transports.

| Module | Calls routed by selector | Caller routed to the module's `execute` |
| --- | --- | --- |
| Account4337 | `validateUserOp`, `entryPoint` and both signing helpers | EntryPoint v0.9 |
| AccountFrames | `verifyFrame` and `frameLogic` | The proxy during SENDER |
| Account7710 | `redeemDelegations`, both delegation helpers and mode discovery | Zero disables a direct route. A signed batch authorizes its own internal call. |

For another transport, deploy its contract and choose its selectors and optional executor. The module authenticates the caller and can use namespaced proxy storage. A module that handles batches can inherit [TransportAccount](src/transports/TransportAccount.sol) and implement `_authorizeExecution()`. See `CustomTransport` in the [tests](test/AccountModular.t.sol). Native account methods are reserved. Two modules cannot own the same selector or executor.

Here is the wallet encoding for a relayed install. Check the expected module code hash independently. For removal, set `calls[0] = abi.encodeCall(AccountModular.removeTransport, module)` and sign that update.

```solidity
bytes[] memory calls = new bytes[](1);
calls[0] = abi.encodeCall(AccountModular.installTransport, config);
bytes memory change = abi.encodeCall(AccountUpdates.executeUpdates, (account.updateNonce(), calls));
bytes32 digest = account.signedUpdateHash(change, deadline);
// The current signer signs digest off chain. The relayer submits the framed signature.
account.executeWithSignature(change, deadline, abi.encodePacked(uint16(signature.length), signature));
```

Each management call is a standalone update. An authenticated self-call can call it directly. A UserOp carries the update in `BL01` during validation. Use empty `callData` when removing ERC-4337 through itself. A pending application blocks reconfiguration. Removal clears every registered route without calling the module, even if the module's code disappears. The direct signed path remains available after removing the last transport.

Read `transport(module)`, `transportFor(selector)` and `executorFor(caller)` on the proxy. Index `TransportInstalled` and `TransportRemoved` to discover modules. Removal leaves module-specific state such as delegation nonces intact. Switching away from the router also leaves its storage intact. Remove unwanted routes before switching away because they become active again on return.

## Fixed implementations

```sh
forge test --match-contract TransportLifecycle -vv
```

The [example](test/TransportLifecycle.t.sol) sends the same marker batch through ERC-4337 and Frames. It prints the same proxy and signer hash at each step.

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

The [deployment vectors](examples/vectors.json) predict `0x15F278142BF725A5586ba218f7B2c0fD9e6230b8` with either account design. The modular implementation and the updated ERC-4337, ERC-7710 and dual receivers have separate deployment addresses. The factory, Bootloader and proxy creation hash are unchanged.

[KeyConfig](src/KeyConfig.sol) isolates the proxy's credential storage. A future implementation can override `_signer` and `_setSigner` and move the pair in a signed initializer. The outgoing implementation checks that the destination reads the agreed signer, implementation and epoch. The [storage tests](test/KeyConfig.t.sol) import the pair into another layout, clear the previous slots and validate subsequent rotation and execution. Omitting the import reverts the switch.

[Constants.sol](src/Constants.sol) contains the precomputed storage slots, typed-data hashes and protocol constants. Only the [slot tests](test/Constants.t.sol) derive the ERC-7201 values at runtime.

## Wallet integration

1. Choose a deployed [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) verifier and a nonempty key. Check the verifier's code and behavior on each chain. The account passes the raw key, digest and raw signature to `verify` by static call and checks for the full ABI-encoded magic word. The verifier defines the key and signature formats.
2. Compute `state = keccak256(abi.encode(bootloader, uint256(0), initial))`. Use EIP-712 domain `Bootloader`, version `1`, the chain ID and the predicted proxy. Sign `Migrate(bytes32 state,address route,address implementation,bytes initData)`. The route is the adapter or relayer that calls `factory.createAndMigrate`. Encode one approval as `uint16_be(length) || rawSignature`.
3. For [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337), put the setup approval into `initCode` before signing the UserOp. The [adapter](src/transports/FactoryAdapters.sol) accepts only the configured SenderCreator. The installed receiver validates `Execution(bytes32 state,bytes32 userOpHash)` with its current signer. The [EntryPoint v0.9](https://github.com/eth-infinitism/account-abstraction/tree/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410) tests run locally.

`activate` checks `keccak256(abi.encode(initial))`. To install a different signer atomically, use `activateWithSigner(next, proof)`. The successor proves possession over `keyProofHash(keccak256(abi.encode(next)), 0)` using the pre-update authority. The proof is the raw signature. The successor signs the first UserOp.

Both initializers keep their existing selectors. Solidity clients using type-qualified `abi.encodeCall` should import [TransportSetup](src/transports/TransportAccount.sol) and use `TransportSetup.activate` or `TransportSetup.activateWithSigner`.

The signed implementation and initializer are trusted code. The account has no scheme-specific retirement policy. Use credentials suitable for every signature the selected route requires. An unused setup approval has no expiry. Nonces cannot prevent exposure from dropped transactions, orphaned blocks or use on other chains.

### After installation

[AccountUpdates](src/AccountUpdates.sol) keeps the `updateSigners` and `updateImplementation` selectors. The existing `updateSigners((address,bytes)[])` wire format accepts exactly one pair. A new pair requires a raw proof in a one-element `abi.encode(bytes[] proofs)` suffix. An unchanged pair needs no proof. A single authorization may bind both updates in that order. Each write advances the epoch. The current authority is `keccak256(abi.encode(implementation, epoch, signer))`.

* Direct relays use `executeWithSignature` for expiring updates. The self-call path uses the same upgrade checks.
* ERC-4337 uses the `BL01` signature envelope. Mandatory updates commit in validation. Empty `callData` skips execution. Use empty `callData` when switching to a transport without the same EntryPoint. A pending dispatch binds the implementation, UserOp hash and exact calldata and blocks a second validation or update.
* If execution reverts or exhausts its gas, a settled bundle retains the update and consumed authorization. Failed setup prevents application execution. A reverted bundle rolls everything back.

### Shared batch execution

[TransportAccount](src/transports/TransportAccount.sol) implements [ERC-7821](https://eips.ethereum.org/EIPS/eip-7821) once. The supplied transports accept exactly `execute(bytes32(bytes1(0x01)), abi.encode(calls))` with a nonempty array of `(address target, uint256 value, bytes data)`. The shared code checks the full encoding and rejects zero and self targets before executing the first call. A failed call reverts the batch with its original error.

Each transport implements `_authorizeExecution()`. Mode discovery tells wallets how to encode a batch. Caller authorization is separate.

| Implementation | Authorized caller of `execute` |
| --- | --- |
| [Account4337](src/transports/Account4337.sol) | EntryPoint v0.9 with the matching pending UserOp. The marker stays live throughout the batch. |
| [AccountFrames](src/transports/AccountFrames.sol) | The proxy itself through an approved SENDER frame. |
| [AccountDual](src/transports/AccountDual.sol) | Either path. A pending UserOp blocks the self-call path. |
| [Account7710](src/transports/Account7710.sol) | The proxy itself during a signed batch redemption. Delegates call `redeemDelegations`. |
| [AccountModular](src/transports/AccountModular.sol) | Routes by caller to an installed module. That module checks the caller and any required authorization. |

### Delegation transport

Install [Account7710](src/transports/Account7710.sol) as a module or a fixed implementation. The proxy is its own [ERC-7710 manager](https://eips.ethereum.org/EIPS/eip-7710). The delegate calls `redeemDelegations(contexts, modes, executions)` on the proxy. This flow needs no external manager approval, EntryPoint or ERC-1271 signature path.

Each permission authorizes one exact [ERC-7579 execution](https://eips.ethereum.org/EIPS/eip-7579#execution-behavior). Query `supportsDelegationMode` for redemption modes. Use 32-byte unsigned integers for value, deadline and gas limit.

```text
single    = target[20] || value[32] || calldata
batch     = abi.encode(calls)
digest    = proxy.delegationHash(delegate, mode, execution, deadline, gasLimit, updates)
context   = deadline[32] || gasLimit[32] || uint16_be(signature.length) || signature || updates
```

Use `single` or `batch` as `execution` and sign the digest with the current credential. It binds the chain, proxy, authority, redeeming caller, delegation nonce and all call parameters. An ordinary call consumes only `delegationNonce()`. The shared `updateNonce()` advances for each signer, implementation or transport change.

| Intent | Mode | Execution and updates |
| --- | --- | --- |
| Call an application | `bytes32(0)` | Use a nonzero gas limit and empty updates. A revert rolls back redemption. |
| Run an atomic batch | `bytes32(bytes1(0x01))` | Sign the batch bytes with a nonzero gas limit and empty updates. The proxy calls its shared `execute` internally. |
| Update only | `bytes32(0)` | Target the proxy with zero value and gas limit. Use `executeUpdates` as calldata and leave the context suffix empty. |
| Try an application, optionally after a mandatory update | `bytes32(bytes2(0x0001))` | Target the application with a nonzero gas limit. Append any mandatory `executeUpdates` calldata to the context. A failed call emits `Redeemed` with `success = false`. |

Use one TRY permission to retain an update after application failure. Invalid authorization, failed setup, insufficient outer gas or a reverted outer transaction rolls everything back. Batch entries use consecutive delegation nonces and the authority resulting from preceding updates. A switch to another implementation or removal of the delegation module must be last. The [delegation tests](test/Account7710.t.sol) cover the wallet encoding and failure cases. Permission contexts are specific to this manager.

### Frames transport

The [Frames receivers](src/transports/AccountFrames.sol) implement `verifyFrame`. They check the protocol caller and signed authority, then call [FrameClaims](src/transports/frames/FrameClaims.sol) statically with the current pair. The validator reads the current index, checks the allowed scope, verifies the claim over the transaction signature hash and permits one final SENDER self-call. The receiver delegates APPROVE to the helper in the proxy's context.

Supply `FrameClaims(factory, helper, proof, secpVerifier, sphincsVerifier)` with separately deployed contracts. The last two arguments map the sample verifier addresses to proof formats in this transport only. Other verifiers can expose [frameClaim](src/transports/frames/IFrameVerifier.sol). An unresolved claim fails VERIFY. The constructor checks code presence. Verify the supplied bytecode before deployment.

The [model](test/FrameSetup.sol) follows [EIP-8141 at 7dbd3287](https://github.com/ethereum/EIPs/blob/7dbd3287/EIPS/eip-8141.md). Failed VERIFY unwinds DEFAULT deployment. Failed SENDER consumes the protocol nonce and reverts that call. Cancun tests model the new instructions and omit client fees and state-gas accounting. The [Yul helper](src/transports/frames/FrameHelper.yul) and [test creation code](test/fixtures/FrameCode.sol) are pinned to [9b9fda7](https://github.com/ethereum/lean-account/tree/9b9fda777ffcbdd70bfe8a6920f2debe82c12895).

## Local measurements

The [benchmark](script/measure-first-use.sh) replays signed transactions on disposable Cancun Anvil snapshots with equal prefunding, a cold marker and no paymaster. Integrated values come from the [previous comparison](https://github.com/leekt/Bootloader/tree/b36c587).

| First use | Signatures | initCode bytes | ABI UserOp bytes | handleOps bytes | Receipt gas |
| --- | ---: | ---: | ---: | ---: | ---: |
| Integrated ECDSA | 1 | 248 | 1,184 | 1,284 | 361,625 |
| Fixed ECDSA | 2 | 504 | 1,440 | 1,540 | 396,972 |
| Modular ECDSA | 2 | 888 | 1,824 | 1,924 | 647,142 |
| Integrated SPHINCS | 1 | 280 | 6,784 | 6,884 | 590,870 |
| Fixed SPHINCS | 2 | 6,104 | 12,608 | 12,708 | 823,195 |
| Modular SPHINCS | 2 | 6,488 | 12,992 | 13,092 | 1,075,798 |

The modular cases install only Account4337 with the four routes from `TransportConfigs.erc4337`. They add 384 calldata bytes and about 250,000 gas on first use. Both designs use predeployed implementations and the same marker application.

Each framed approval costs 67 bytes for ECDSA and 5,648 bytes for the pinned SPHINCS signer. Public bundler acceptance is unverified. The two-signature SPHINCS UserOp exceeds the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) 8,192-byte limit.

| Component | Runtime bytes |
| --- | ---: |
| Bootloader | 3,192 |
| BootloaderFactory | 1,934 |
| Account4337 | 10,721 |
| Account7710 | 10,350 |
| AccountDual | 11,291 |
| AccountFrames | 8,619 |
| AccountModular | 12,863 |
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
