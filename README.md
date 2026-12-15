# Bootloader

[BootloaderFactory](src/BootloaderFactory.sol) deploys a deterministic ERC-1967 proxy. [Bootloader](src/Bootloader.sol) sets its initial ERC-7913 signer and verifies the signed installation of the owner's chosen implementation.

The [examples](src/examples) show how a wallet can install [AccountModular](src/examples/AccountModular.sol) and add or remove transports at runtime. The canonical contracts have no dependency on the examples.

```sh
forge test --match-contract ModularLifecycleTest -vv
```

The [example](test/TransportLifecycle.t.sol) prints the proxy, implementation, signer hash, update nonce and enabled transports at each step.

| Update nonce | Enabled transports | What happens |
| ---: | --- | --- |
| 1 | ERC-4337 | EntryPoint v0.9 deploys the account and runs the first UserOp. A signed Frames request fails at the missing route. |
| 2 | ERC-4337 and Frames | A UserOp installs Frames during validation. Both transports run a marker call. |
| 3 | Frames | A modeled SENDER call removes ERC-4337. A fresh frame succeeds and a freshly signed UserOp fails at the missing validation route. |

## Contract layout

| Source | Responsibility |
| --- | --- |
| [BootloaderFactory](src/BootloaderFactory.sol) and [Bootloader](src/Bootloader.sol) | Predict and create the proxy, set the initial signer and verify the signed installation. |
| [auth](src/auth) and [constants](src/Constants.sol) | Store the initial signer, verify signatures and compute the authority and EIP-712 digests. |

### Example contracts

| Source | Responsibility |
| --- | --- |
| [AccountModular](src/examples/AccountModular.sol) and [AccountUpdates](src/examples/AccountUpdates.sol) | Activate the account, route calls, manage transports and apply authorized signer or implementation updates. |
| [Verifiers](src/examples/Verifiers.sol) | Check secp256k1 and SPHINCS signatures using ERC-7913. |
| [Example constants](src/examples/ExampleConstants.sol) | Define the storage slots, modes and message types used by the example account and its transports. |
| [BatchExecution](src/examples/BatchExecution.sol) | Validate and run atomic batches for the account and its external executors. |
| [Transport modules](src/examples/transports) | Authenticate protocol callers and expose optional execution routes. |
| [DelegationManager](src/examples/transports/DelegationManager.sol) | Verify signed delegations externally, track per-account nonces and call the registered account callbacks. |
| [TransportConfigs](src/examples/TransportConfigs.sol) | Build the wallet's selector and executor lists for the supplied modules. |

## Install a transport

A configuration is `(address module, bytes4[] selectors, address executor)`. The module must have deployed code and at least one selector or executor. Each selector and executor belongs to one module. Native account functions are reserved.

**The activated proxy can always call its own `execute` without installing a transport.** The account handles that call directly. The proxy address is reserved, so `executorFor(proxy)` stays zero. Pending UserOp and reentrancy checks still apply. An external caller needs a registered executor route.

**An installed module has full account privileges.** The proxy uses `delegatecall`, so the module can change any proxy storage, including the signer and implementation. The owner approves an address. If the code or its dependencies change, the new behavior is trusted immediately. Review each module before signing.

| Module | Selectors routed by the account | Registered executor |
| --- | --- | --- |
| [Transport4337](src/examples/transports/Transport4337.sol) | `validateUserOp`, `entryPoint`, `executionHash`, `validationUpdateHash` | EntryPoint v0.9 with the matching pending UserOp |
| [TransportFrames](src/examples/transports/frames/TransportFrames.sol) | `verifyFrame`, `frameLogic` | None. An approved SENDER frame calls the proxy directly. |
| [Transport1271](src/examples/transports/Transport1271.sol) | `isValidSignature` | None. The caller and message are signed. |
| [Transport7710](src/examples/transports/Transport7710.sol) | `executeFromExecutor` | The external delegation manager selected by the owner |

For a custom transport, deploy the module, choose its selectors and optionally assign an executor. A module that only handles selectors can inherit [Transport](src/examples/transports/Transport.sol). To accept an external executor, inherit [BatchTransport](src/examples/transports/BatchTransport.sol) and implement `_authorizeExecution()`. The [account interface](src/examples/transports/ITransportAccount.sol) exposes the current signer and authority without requiring modules to know the key storage layout. See `CustomTransport` in the [module tests](test/AccountModular.t.sol).

### First use

The [factory](src/BootloaderFactory.sol) is the sole CREATE2 issuer. Every route derives the account from the same initial signer and the same Bootloader.

```text
initial  = (address verifier, bytes key)
setup    = abi.encodeCall(Bootloader.setSigner, initial)
creation = ERC1967Proxy.creationCode || abi.encode(bootloader, setup)
proxy    = last20(keccak256(0xff || factory || bytes32(0) || keccak256(creation)))
```

The [deployment vectors](src/examples/vectors.json) predict `0xEB0315998326ef7a8Dfa2A9Daca65221c0c3e19a`. Identical deployment inputs give the same proxy address on different chains. Rotating the signer changes local authority. The initial pair still controls first use on chains where the account remains undeployed.

**PoC vector change since `da897a8`.** The factory creation code embeds the Bootloader creation code. The formula stayed fixed, while the new bytecode changed the deterministic inputs. Use a matching factory and vector file on every chain.

| Address | `da897a8` | Current build |
| --- | --- | --- |
| Factory | `0x125542Ddcc3dA94Bf59D76cf1184A12F50616cFb` | `0xb686Fd851502b77C0fD1E5eF2722393b90b5893C` |
| Bootloader | `0x7125Ba47975E096DD794582AD375598d95bF58E8` | `0xD63E58775AA72d37609427b9BB0A84e44321F183` |
| Example ECDSA proxy | `0x15F278142BF725A5586ba218f7B2c0fD9e6230b8` | `0xEB0315998326ef7a8Dfa2A9Daca65221c0c3e19a` |

1. Choose a deployed [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) verifier and a nonempty key. The [example verifiers](src/examples/Verifiers.sol) accept a 20-byte secp256k1 address or a 36-byte SPHINCS public key. Address prediction makes no verifier calls.
2. Select the destination and encode its initializer. For `AccountModular`, include the initial routes. An empty list leaves the direct signed update path available.
3. Compute `state = keccak256(abi.encode(bootloader, uint256(0), initial))`. Sign `Migrate(bytes32 state,address route,address implementation,bytes initData)` with the initial signer. The route is the adapter or relayer calling `factory.createAndMigrate`. Sign the exact target address and initializer bytes.
4. Use the EIP-712 domain `Bootloader`, version `1`, chain ID and predicted proxy for installation and direct updates. Encode each approval as `uint16_be(length) || rawSignature`. The factory deploys and installs in one transaction. A failed setup rolls back creation. The factory refuses to repeat first use for a deployed proxy.

The [installation code](src/auth/AccountAuth.sol) writes the signed [ERC-1967](https://eips.ethereum.org/EIPS/eip-1967) implementation, then calls the proxy with the exact signed initializer. The initializer sees the proxy as `msg.sender` and the new implementation in the slot. It must revert on failure. First use requires at least a four-byte selector and a deployed target distinct from the proxy and Bootloader. A redirect to another implementation reverts. The Bootloader never queries UUPS, a destination activation slot or `authorityHash()`.

**Only sign a trusted implementation and a known initializer.** A successful call cannot prove an arbitrary account configured its keys. A permissive fallback could silently accept incorrect calldata. Review the target's ABI and intended policy before signing. Simulate the signed setup locally and check the destination's effective authority before submitting. The example account maintains its own activation record and nonce. Its initial nonce is one, or two with a signer change.

```solidity
AccountModular.Transport[] memory routes = new AccountModular.Transport[](1);
routes[0] = TransportConfigs.erc4337(module4337);
bytes memory initData = abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(initial)), routes));
```

To replace the signer at first use, encode `AccountModular.activateWithSigner(next, proof, routes)`. The successor supplies a raw proof over `AcceptKey(bytes32 state,bytes32 nextSigners,uint256 index)` with the pre-installation state, `keccak256(abi.encode(next))` and index zero. The successor signs the first UserOp. The [first-use tests](test/Authority.t.sol) construct both approvals independently.

### Runtime changes

To add Frames through a relayer, build a standalone update, have the current signer sign the digest, then submit the framed signature.

```solidity
bytes[] memory calls = new bytes[](1);
AccountModular.Transport memory config = TransportConfigs.frames(moduleFrames);
calls[0] = abi.encodeCall(AccountModular.installTransport, config);
bytes memory change = abi.encodeCall(AccountUpdates.executeUpdates, (account.updateNonce(), calls));
bytes32 digest = account.signedUpdateHash(change, deadline);
// The signer returns rawSignature for digest.
account.executeWithSignature(change, deadline, abi.encodePacked(uint16(rawSignature.length), rawSignature));
```

To remove a module, set `calls[0] = abi.encodeCall(AccountModular.removeTransport, module)` and sign the new change. An authenticated self-call may invoke either management function directly. Removal clears the stored routes without calling the module. It works even if the module has disappeared. Signed updates and native self-execution remain available after removal of the last module.

Read `transport(module)`, `transportFor(selector)` and `executorFor(caller)` on the proxy. Discover changes through `TransportInstalled` and `TransportRemoved`. The update nonce advances with every management operation. Removing the ERC-7710 module revokes both callbacks. Reinstalling it with the same manager preserves that manager’s per-account nonce. The new authority hash invalidates old permissions.

The current authority is `keccak256(abi.encode(implementation, updateNonce, signer))`. The account also supports separate `updateSigners` and `updateImplementation` operations, or both signed together in that order. Each write advances the nonce. A signer update takes exactly one pair. A fresh pair requires its raw proof over `keyProofHash(keccak256(abi.encode(next)), 0)` in a one-element `abi.encode(bytes[] proofs)` suffix. An authenticated `migrate(implementation, initData)` self-call uses the same upgrade checks.

### Switching implementations

The optional [IAccountSigner](src/examples/IAccountSigner.sol) profile advertises [ERC-165](https://eips.ethereum.org/EIPS/eip-165) ID `0x3d21c79e`. Read `signer()` and `signerHash()` on the proxy. A candidate matches when `keccak256(abi.encode(candidate))` equals the hash, using **one tuple** containing the verifier address and key. Equality identifies the credential. It says nothing about executors, recovery permissions or proof of possession.

* If the destination implementation advertises the profile, `updateImplementation` checks both signer getters through the upgraded proxy. The signer must match the one active immediately before the switch, including a proven successor in a paired update. A compatible implementation can use an empty initializer.
* Other targets require explicit signed setup. Their initializer defines the new authority and may select a different policy. The outgoing account checks the implementation and its own incremented nonce. The destination needs no Bootloader-specific methods. A foreign account has its own storage and replay rules. This PoC leaves old storage in place. Review dormant grants before returning to an older implementation.

The [destination tests](test/Destinations.t.sol) exercise first use and validation-time upgrades with unmodified implementations. Use an update-only UserOp with empty `callData` to leave the modular account. A nonempty follow-up requires the destination to retain the exact ERC-4337 transport and executor for that pending operation.

| Tested target | Signed initializer and next authorization |
| --- | --- |
| [LeanAccount](https://github.com/ethereum/lean-account/blob/9b9fda777ffcbdd70bfe8a6920f2debe82c12895/src/LeanAccount.sol) | `initialize((address,bytes)[])` with Lean's boolean ECDSA verifier and the same raw key. Lean requires `isKey` and a boolean return. The account's next UserOp signs its own `userOpHash` with length-prefixed signatures in signer order. |
| [Yoav's Bunker](https://github.com/yoavw/bunker_mode_account/blob/5a74bbea54e0e26a94560944faceb63568421fc3/contracts/src/SimpleBunkerModeAccount.sol) | `initialize(address[])` with fresh, independently authorized keys. A raw ECDSA signature over `userOpHash` authorizes `rotateAndExecute(next, calls)`. The destination records retirement. |
| [leekt Bunker](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/BunkerAccount.sol) | `initialize(address,address)` with fresh keys. The next UserOp uses a signer-specific nonce, a raw signature and Bunker's own rotation mode. Its primary keys cannot authorize raw ERC-1271 messages. |

Both two-key Bunker examples deliberately grant **either key** authority. The Bootloader has no one-time key policy. Use fresh signing streams for each chain. The tests exercise these policies locally.

A separate local check used [Kernel at `6a098bc`](https://github.com/zerodevapp/kernel/blob/6a098bc8f9a7001fe7ae801368e96a5ee635ddb1/src/Kernel.sol) and its ECDSA validator. First use and a validation-time switch both succeeded, followed by a fresh root-validator UserOp. The initializer used `0x01 || validator[20]`, a zero hook, the packed owner address and empty hook data and configuration. Kernel is outside the default suite.

## Protocol behavior

### ERC-4337

The [factory adapter](src/examples/transports/FactoryAdapters.sol) accepts the configured SenderCreator. Sign setup first, include it in `initCode`, then sign the UserOp using the installed authority. The account has no scheme-specific retirement policy. Choose credentials suitable for every required signature. An unused installation approval has no expiry. Nonces cannot prevent exposure from dropped transactions, orphaned blocks or use on other chains.

An ordinary UserOp signs `Execution(bytes32 state,bytes32 userOpHash)`. For an update, use the proxy's `validationUpdateHash(userOpHash, change)` and encode `"BL01" || uint32_be(change.length) || change || framedSignature`. Use empty `callData` for an update alone, including when removing ERC-4337 through itself.

For an application, use the [ERC-7821](https://eips.ethereum.org/EIPS/eip-7821) atomic batch `execute(bytes32(bytes1(0x01)), abi.encode(calls))`. Calls are nonempty, canonically encoded tuples of `(address target, uint256 value, bytes data)`. The account and supplied modules reject zero and self targets inside the batch. A failed call reverts the entire batch.

Mandatory updates commit in validation. Pending execution binds the implementation, module, UserOp hash and exact calldata. A pending call blocks further validation and reconfiguration. An application revert or out-of-gas error leaves the update and consumed authorization in place when the bundle settles. A failed mandatory update prevents application execution. A reverted bundle unwinds all changes.

#### Estimation for a deployed ECDSA account

[ERC-4337](https://eips.ethereum.org/EIPS/eip-4337#smart-contract-account) recommends completing normal validation work for gas estimation. The live module checks the batch for a well-framed dummy approval, then reports signature failure without changing signers, switching code or arming execution. Such a simulation can still miss the cost of a state transition and all application work.

Use the [wallet helper](src/examples/estimate.cjs) with ethers v6 and an RPC supporting `eth_call` state overrides. Pass a packed v0.9 UserOp with real calldata, gas fields and nonce. Supply the exact `executeUpdates` bytes including the successor proof, or `"0x"` for an ordinary operation.

```js
const { estimate } = require("./src/examples/estimate.cjs")
const result = await estimate(provider, packedUserOp, change)
console.log(result.preOpGas, result.paid)
```

The helper pins a block, uses [EntryPointSimulations](https://github.com/eth-infinitism/account-abstraction/blob/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410/contracts/core/EntryPointSimulations.sol) and scopes a disposable public key to one proxy, active raw key and approval digest in a [simulation-only verifier](test/helpers/EstimateVerifier.sol). The account's signer storage stays unchanged during signature verification. New-key proofs still use their actual keys. Both overrides expire with the RPC call. Never deploy the fixture as a wallet verifier.

The example covers the pinned ECDSA verifier, an existing proxy and no paymaster. `preOpGas` includes pre-verification gas. `paid` is the simulated charge. Neither value directly gives a submission gas limit. Check the application outcome separately. The optional target's success flag describes the observation call only. Re-simulate the final signed operation without a verifier override. A public bundler may use a different estimation method.

### Frames

Deploy `FrameClaims(helper, proof, secpVerifier, sphincsVerifier)` with separately deployed dependencies, then deploy `TransportFrames(frameClaims)`. During static VERIFY, [FrameClaims](src/examples/transports/frames/FrameClaims.sol) reads the calling proxy's signer, resolves its claim, checks scope and permits one final SENDER self-call. Custom verifiers can expose [frameClaim](src/examples/transports/frames/IFrameVerifier.sol). An unresolved claim fails verification.

The [Cancun model](test/helpers/FrameSetup.sol) follows [EIP-8141 at 7dbd3287](https://github.com/ethereum/EIPs/blob/7dbd3287/EIPS/eip-8141.md). A failed VERIFY unwinds DEFAULT deployment. A failed SENDER consumes the protocol nonce and reverts that call. The model omits client fees and state-gas accounting. The [helper](src/examples/transports/frames/FrameHelper.yul) and [test creation code](test/fixtures/FrameCode.sol) come from [9b9fda7](https://github.com/ethereum/lean-account/tree/9b9fda777ffcbdd70bfe8a6920f2debe82c12895).

### ERC-7710

Deploy [DelegationManager](src/examples/transports/DelegationManager.sol) once. Each account owner can register it as an executor using `TransportConfigs.erc7710(module7710, address(manager))`. The delegate calls [`redeemDelegations`](https://eips.ethereum.org/EIPS/eip-7710) on the manager. The manager verifies the current ERC-7913 signer, consumes `delegationNonce(proxy)` in its own storage and calls the proxy. The application sees the proxy as `msg.sender`.

**Choosing a manager grants execution authority.** The [module](src/examples/transports/Transport7710.sol) checks the caller against `executorFor(msg.sender)`. The manager is responsible for verifying the permission. The supplied manager accepts exact, single-use permissions. Its context format is specific to this PoC.

| Signed callback | Supported actions |
| --- | --- |
| [`execute`](https://eips.ethereum.org/EIPS/eip-7821) (`0xe9ae5c53`) | Atomic batch only. Registering the manager as executor is sufficient. |
| [`executeFromExecutor`](https://eips.ethereum.org/EIPS/eip-7579#execution-behavior) (`0xd691c964`) | Single call or atomic batch. Register this selector on the same module. The callback returns one result per call. |

For a batch, use `mode = bytes32(bytes1(0x01))`, `execution = abi.encode(calls)`, a nonzero gas limit and empty `updates`. Both callbacks reject empty batches, noncanonical encodings, zero addresses and self targets. For singles, encode `target[20] || value[32] || calldata`.

1. Choose the callback and get the digest below. Use the EIP-712 domain `Bootloader`, version `1`, the current chain ID and **the manager address** as `verifyingContract`. The signed message includes the proxy, current authority hash, redeemer, per-account manager nonce, callback, mode, execution, deadline, gas limit and updates.
2. Sign the digest with the account's current signer. Pack the permission as shown below. The redeemer submits the three matching arrays to the manager.

```solidity
bytes32 digest = manager.delegationHash(proxy, redeemer, callback, mode, execution, deadline, gasLimit, updates);
// Sign digest off chain, then pack the 20-byte proxy, 4-byte selector and two uint256 fields.
bytes memory context = abi.encodePacked(
    proxy, callback, deadline, gasLimit, uint16(rawSignature.length), rawSignature, updates
);
bytes[] memory contexts = new bytes[](1);
bytes32[] memory modes = new bytes32[](1);
bytes[] memory executions = new bytes[](1);
(contexts[0], modes[0], executions[0]) = (context, mode, execution);
manager.redeemDelegations(contexts, modes, executions);
```

| Single mode | Behavior |
| --- | --- |
| `bytes32(0)` | A failed call reverts redemption. For a mandatory update alone, target the proxy with zero value and gas limit, encode `executeUpdates` as calldata and leave the update suffix empty. |
| `bytes32(bytes2(0x0001))` | TRY permits a failed external application. An optional `executeUpdates` suffix runs first as a mandatory self-call. The manager then calls `executeFromExecutor` in default single mode with the signed gas limit and records success or failure in `Redeemed`. |

The application gas limit includes the proxy and module. A failed TRY callback retains the update and consumed permission when the transaction settles. Missing routes, failed mandatory updates, insufficient outer gas or a later failed redemption revert the whole batch. A switch of implementation or revocation of the manager must be last. A TRY follow-up requires the same module and manager to remain installed. See the [delegation tests](test/Transport7710.t.sol).

### MetaMask and contract signatures

The [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) route is optional and read-only. Register the external manager as the ERC-7710 executor and the signature checker as a selector-only module. The two routes can be installed and removed independently.

```solidity
routes[0] = TransportConfigs.erc1271(module1271);
routes[1] = TransportConfigs.erc7710(module7710, address(metaMaskManager));
```

[MetaMask's v1.3.0 manager](https://github.com/MetaMask/delegation-framework/blob/bfbdf9795a976833ed2fa000baf42fbb83958b03/src/DelegationManager.sol) computes the delegation digest and calls `isValidSignature` on the proxy. Use that digest as `hash` in `AccountSignature(bytes32 state,address caller,bytes32 hash)`. Use the current authority hash as `state`, the manager as `caller` and the Bootloader EIP-712 domain with the **proxy** as verifying contract. Put the length-prefixed signature over this wrapper in the delegation. The caller, chain, account and authority are bound even when another app supplies the same hash.

[The runnable example](test/Transport1271.t.sol) replays the manager's published CREATE2 input and the exact-execution and limited-call enforcers on the local EVM. A delegate redeems one exact marker call. The manager calls `executeFromExecutor` in single mode. Replay protection here comes from the signed caveats. ERC-1271 itself consumes no nonce. The example covers the contracts and a custom wallet signer. MetaMask extension support has not been tested.

## Local checks

Use Foundry 1.9.0 and Solidity 0.8.28 with the pinned libraries.

```sh
git submodule update --init
git -C lib/lean-account submodule update --init
git -C lib/bunker submodule update --init contracts/lib/openzeppelin-contracts
forge fmt --check
forge test -vv
forge build --sizes
./script/check-boundaries.sh
./script/measure-first-use.sh
```

Run `./script/check-destinations.sh` to reproduce the checked-in test fixtures. It rebuilds Lean and checks MetaMask's published deployment inputs. Pass `METAMASK_SOURCE=/path/to/delegation-framework` to use a local clone containing the pinned commit. Ordinary tests use the checked-in fixtures offline.

For the optional Anvil RPC comparison, install ethers in a temporary directory and run

```sh
deps=$(mktemp -d)
npm install --prefix "$deps" --no-save ethers@6.16.0
NODE_PATH="$deps/node_modules" ./script/measure-first-use.sh --estimate
```

The [RPC check](script/check-estimation.cjs) observed these `preOpGas` values on a deployed account using a pre-verification gas field of 60,000. The dummy signature produced zero new marker calls. Both other runs executed the marker once. No RPC simulation persisted a write.

| Request | Dummy | Scoped estimate | Signed |
| --- | ---: | ---: | ---: |
| Ordinary | 120,193 | 128,868 | 124,283 |
| Signer rotation and execution | 121,626 | 167,551 | 162,519 |

The [benchmark](script/measure-first-use.sh) replays signed first-use transactions through [EntryPoint v0.9](https://github.com/eth-infinitism/account-abstraction/tree/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410) on a disposable Cancun Anvil node. Each case installs the ERC-4337 module and runs one marker call with no paymaster. Public bundler acceptance is unverified.

| Signer | Signatures | initCode bytes | ABI UserOp bytes | handleOps bytes | Receipt gas |
| --- | ---: | ---: | ---: | ---: | ---: |
| ECDSA | 2 | 856 | 1,792 | 1,892 | 601,576 |
| SPHINCS | 2 | 6,456 | 12,960 | 13,060 | 1,030,157 |

Each framed approval is 67 bytes for ECDSA or 5,648 bytes for SPHINCS. The SPHINCS UserOp exceeds the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) 8,192-byte limit.

| Contract | Runtime bytes |
| --- | ---: |
| Bootloader | 2,972 |
| BootloaderFactory | 1,934 |
| AccountModular | 14,014 |
| Transport4337 | 5,167 |
| Transport1271 | 1,334 |
| Transport7710 | 3,128 |
| DelegationManager | 4,198 |
| TransportFrames | 834 |
| FrameClaims | 1,937 |
| Each factory adapter | 790 |
