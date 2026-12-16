# Bootloader

[BootloaderFactory](src/BootloaderFactory.sol) creates a deterministic ERC-1967 proxy. [Bootloader](src/Bootloader.sol) stores a nonempty ordered list of ERC-7913 credentials. **Every current signer approves the same digest.** The account can rotate the list, install another implementation or do both in order.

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
| [BootloaderFactory](src/BootloaderFactory.sol) and [Bootloader](src/Bootloader.sol) | Predict and deploy the proxy, initialize the ordered signer list, authorize rotation and install a destination. |
| [auth](src/auth) and [constants](src/Constants.sol) | Share the ordered signer layout and update nonce, verify approvals and new-key proofs, and install implementations. |

### Example contracts

| Source | Responsibility |
| --- | --- |
| [AccountModular](src/examples/AccountModular.sol) and [AccountUpdates](src/examples/AccountUpdates.sol) | Activate the account, route calls, manage transports and apply authorized signer or implementation updates. |
| [Verifiers](src/examples/Verifiers.sol) | Check secp256k1, leanSPHINCS and composite signatures using ERC-7913. |
| [Example constants](src/examples/ExampleConstants.sol) | Define the storage slots, modes and message types used by the example account and its transports. |
| [BatchExecution](src/examples/BatchExecution.sol) | Validate and run atomic batches for the account and its external executors. |
| [Transport modules](src/examples/transports) | Authenticate protocol callers and expose optional execution routes. |
| [DelegationManager](src/examples/transports/DelegationManager.sol) | Verify signed delegations externally, track per-account nonces and call the registered account callbacks. |
| [TransportConfigs](src/examples/TransportConfigs.sol) | Build the wallet's selector and executor lists for the supplied modules. |

## Install a transport

A configuration is `(address module, bytes4[] selectors, address executor)`. The module must have deployed code and at least one selector or executor. Each selector and executor belongs to one module. Native account functions are reserved.

**The activated proxy can always call its own `execute` without installing a transport.** The account handles that call directly. The proxy address is reserved, so `executorFor(proxy)` stays zero. Pending UserOp and reentrancy checks still apply. An external caller needs a registered executor route.

**An installed module has full account privileges.** The proxy uses `delegatecall`, so the module can change any proxy storage, including the signer list and implementation. The owner approves an address. If the code or its dependencies change, the new behavior is trusted immediately. Review each module before signing.

| Module | Selectors routed by the account | Registered executor |
| --- | --- | --- |
| [Transport4337](src/examples/transports/Transport4337.sol) | `validateUserOp`, `entryPoint`, `executionHash`, `validationUpdateHash` | EntryPoint v0.9 with the matching pending UserOp |
| [TransportFrames](src/examples/transports/frames/TransportFrames.sol) | `verifyFrame`, `frameLogic` | None. An approved SENDER frame calls the proxy directly. |
| [Transport1271](src/examples/transports/Transport1271.sol) | `isValidSignature` | None. The caller and message are signed. |
| [Transport7710](src/examples/transports/Transport7710.sol) | `executeFromExecutor` | The external delegation manager selected by the owner |

For a custom transport, deploy the module, choose its selectors and optionally assign an executor. A module that only handles selectors can inherit [Transport](src/examples/transports/Transport.sol). To accept an external executor, inherit [BatchTransport](src/examples/transports/BatchTransport.sol) and implement `_authorizeExecution()`. The [account interface](src/examples/transports/ITransportAccount.sol) exposes the current signer list and authority without requiring modules to know the key storage layout. See `CustomTransport` in the [module tests](test/AccountModular.t.sol).

### First use

[BootloaderFactory](src/BootloaderFactory.sol) alone issues CREATE2. Its constructor deploys one fixed Bootloader. Use a nonempty ordered `(address verifier, bytes key)[]` for every operation, including a one-element list. Each verifier must have deployed code and each key must be nonempty. Exact duplicate pairs revert. The same verifier may appear with distinct keys. Order is part of identity.

```text
setup    = abi.encodeCall(Bootloader.initializeBootloader, (initial))
creation = ERC1967Proxy.creationCode || abi.encode(bootloader, setup)
proxy    = last20(keccak256(0xff || factory || bytes32(nonce) || keccak256(creation)))
```

The caller supplies a uint256 CREATE2 salt `nonce` per account. The same initial list and nonce always predict the same address; different nonces deploy distinct proxies whose update nonce still starts at zero. Only the factory can set the initial list during construction. `getAddress(initial, nonce)`, `create(initial, nonce)` and `createAccount(initial, nonce, calls, signature)` run identical structural checks. **On-chain prediction needs verifier code on that chain.** The checks make no verifier calls. They cannot establish key format, possession, future availability or support for another transport. The [example verifiers](src/examples/Verifiers.sol) use a 20-byte ECDSA address or the 36-byte leanSPHINCS `P || root`. A custom verifier only needs the [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) verifier ABI.

| Route | Fresh proxy | Existing proxy |
| --- | --- | --- |
| `factory.create(initial, nonce)` | Anyone can deploy. Bootloader stays installed with the original list and update nonce zero. No signature, setup or execution. | Returns the same address without calling or resetting it, even after rotation or migration. The initial list must still pass validation. |
| `factory.createAccount(initial, nonce, calls, signature)` | Deploy and authorize the entire ordered call list in the same transaction. | Reverts. Use the proxy directly with its current authority. |
| Signed ERC-4337 and Frames adapters | Same CREATE2 issuer, same list and fresh-only signed flow. The adapter is the signed route. | Direct calls to the creation methods revert. EntryPoint v0.9 skips initCode if code exists. Omit the Frames deploy frame for an installed account. |

Permissionless deployment can precede a wallet's prepared first-use request. Bare Bootloader has no transport hooks. In this case obtain a direct `executeWithSignature` approval bound to the relayer, install the wallet and submit a fresh request without deployment. The relayer cannot use the old adapter-bound signature. See [the regression test](test/SignerPolicy.t.sol).

### Shared signer storage

[KeyConfig.Layout](src/auth/KeyConfig.sol) matches [Kassandra's PR #3](https://github.com/kassandraoftroy/lean-account/blob/0eac2ec1870054362d0d317db009ece75614141a/src/IPortableAccountCore.sol). The ERC-7201 root `leanaccount.storage.LeanAccount` is `0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00`. Its first word is the array length. Each pair uses two words starting at `keccak256(abi.encode(root))`, with Solidity's short or long `bytes` representation. The uint256 update nonce is at `root + 1`. Activation, module routes and EntryPoint nonces remain separate. [The independent reader](test/PortableLayout.t.sol) checks both key sizes against raw storage.

`signers()` returns the full ordered list. `updateNonce()` starts at zero. Rotation, migration and each runtime transport change consume one nonce apiece. Rotation followed by migration consumes two. An implementation-only switch preserves the native list. `checkSigners(list)` on the native **implementation** validates a proposed list and returns the namespace. It rejects calls through a proxy. It makes no statement about a transport's support for those credentials.

**Fresh deployments only.** The old singleton and separate update nonce slots are never read or imported. Upgrading an existing singleton proxy in place would leave the new layout uninitialized. Existing bytecode and proxies keep their original behavior. This PoC supplies no conversion. Neither signatures nor deterministic addresses carry over from the old encoding.

CREATE2 excludes the route, destination, setup, approvals and application calls. Rotation changes authority only on the chain where it executes. On an [undeployed chain](test/UndeployedChain.t.sol), the original list still controls first use, even at a funded address. Choose keys you can protect for that entire period. The examples cover an [offline PQ key](test/PqRoot.t.sol), a [native ECDSA and PQ list](test/OrderedSigners.t.sol) and a [composite AllOfVerifier credential](test/AllOfRoot.t.sol). A composite credential has its own key and signature format and a different address from a native two-entry list.

### ABI and address changes

| Function | Selector |
| --- | --- |
| `initializeBootloader((address,bytes)[])` | `0xf230edee` |
| `signers()` | `0x46f0975a` |
| `checkSigners((address,bytes)[])` | `0x76429de9` |
| `getAddress((address,bytes)[],uint256)` | `0x8ddbe1b0` |
| `create((address,bytes)[],uint256)` | `0xa5920159` |
| `createAccount((address,bytes)[],uint256,bytes[],bytes)` | `0xd9ffa247` |
| `setSigners((address,bytes)[],bytes[])` on Bootloader | `0x5c7ba10f` |
| `updateSigners((address,bytes)[],bytes[])` on AccountModular | `0xb904b653` |
| `migrate(address,bytes)` | `0xc3fbb6fd` |

The EIP-712 domain fields and message types are unchanged. The array preimage changes signer hashes, authority state and dependent digests even for one key. Recompute the proxy address, verifying contract, action bytes and signatures for this build.

Matching the [reference issuer recipe](https://github.com/kassandraoftroy/lean-account/blob/0eac2ec1870054362d0d317db009ece75614141a/src/BootloaderFactory.sol) does not imply equal factory addresses, implementation addresses or proxy init code across builds. The table compares this build with `484fba1`. The example ECDSA and leanSPHINCS verifier addresses are unchanged.

| Address | `484fba1` | Current build |
| --- | --- | --- |
| Factory | `0x7B29F1a15203129B95b0aB025243580BB6456A60` | `0x31A25E7c75E03bE64635c05f7C604B4D7539f06B` |
| Bootloader | `0xf9ced5BC4def704C276fb6B701188A1c9098881e` | `0x578b7E68A065a6dE4fEE19DFAb6593fF66CaeB6B` |
| ECDSA proxy | `0xa357B7b4Ec7B8D416CD6161D7D459f6844702e76` | `0x0F76ca8e2c6B8Bdc9418ae5fb03fc5798b1c7B7E` |
| SPHINCS proxy | `0x5379b5231871F55028b90C8317a2d9709924D076` | `0x199EDbf43Da7a5179471A6A9D25393136989af8C` |
| AccountModular | `0xa312A67B7d6e17945C81bc9F2178D4C2a474cC6E` | `0xD3e09A01871F33e0AAA355198AE26A7f6bc49fc9` |
| Transport4337 | `0x4aE5F4Da53391415f0d7d0cc86774E603B39154b` | `0x9242697c19dFAFa8035E491f23A534bc27e0834E` |
| Factory4337 | `0x52e094FfCE65CA77A7b1a967a104EE95046C21Aa` | `0x994421c806C9a67918Fa90DD82a6012ff42CB0EE` |
| FactoryFrames | `0x075b40b199F6FE3378af76B81CCfC65b61F7aC07` | `0xcB46B871beecf201056e034A10D2Ed77A916C311` |

In the [ordered fixtures](src/examples/vectors.json), ECDSA followed by leanSPHINCS predicts `0x4dd098639097d73cf697972D786aa9F7bCc5ea08`. Reversing those same pairs predicts `0x2926ee35013a43E0a8d05571F35C3e12F186711D`. The repeated 36-byte key in these address fixtures illustrates encoding. [Hybrid authorization tests](test/OrderedSigners.t.sol) generate real keys and signatures.

### Signed Bootloader calls

Call `factory.createAccount(initial, nonce, calls, signature)` for signed first use. The factory forwards its original caller as `route` to `Bootloader.executeWithSignature(route, calls, signature)`. The proxy verifies all signers active before the first call over one ordered request.

| Allowed calls | Result | Nonce change |
| --- | --- | ---: |
| `[setSigners(next, proofs)]` | Stay on Bootloader with the new ordered list. | +1 |
| `[migrate(implementation, initData)]` | Install the destination and run its initializer. | +1 |
| `[setSigners(next, proofs), migrate(implementation, initData)]` | Replace the list and install the destination atomically. | +2 |

Only the proxy itself can call `setSigners` and `migrate(address,bytes)`. Migration ends the call list. A failed approval, proof or initializer rolls back the entire call, including first-use deployment.

**To [migrate later](test/BootloaderExecution.t.sol)**, read `signers()` and `updateNonce()` on the deployed proxy. Every current signer approves a fresh request. Its named relayer calls `executeWithSignature` on the proxy. Bare Bootloader does not execute applications.

#### Wallet signing

Use the [EIP-712](https://eips.ethereum.org/EIPS/eip-712#definition-of-encodedata) domain `Bootloader`, version `1`, the chain ID and the predicted proxy as verifying contract. Compute `state = keccak256(abi.encode(implementation, updateNonce, currentSigners))` with the active implementation address and the whole ordered array.

* All current keys sign `Execute(bytes32 state,address route,bytes[] calls)`. Pass the raw calls to the typed-data encoder. It hashes the ordered concatenation of their hashes.
* For each fresh pair, sign `AcceptKey(bytes32 state,bytes32 nextSigners,uint256 index)` with the same pre-update state, `keccak256(abi.encode(next))` and the zero-based new index. Pass the proof raw in `proofs[i]`. Retained pairs have empty entries, even when reordered.
* Concatenate `uint16_be(length) || rawSignature` once per current signer in storage order, without an outer count. Each verifier must return exactly one ABI word with `0x024ad318` left-aligned and zero padding. Extra bytes, missing signatures and boolean responses fail. ECDSA uses `r || s || v` with v = 27 or 28. For the example leanSPHINCS verifier, sign `digest || 0x00000000`. The signed Bootloader route has no deadline. See [SignerValidation at the reference pin](https://github.com/kassandraoftroy/lean-account/blob/0eac2ec1870054362d0d317db009ece75614141a/src/SignerValidation.sol) for the framing and verifier return value.

This ethers v6 example starts with two ECDSA signers. The first is retained. The successor proves possession at index 1. Both original signers approve the rotation, then the new pair approves migration. Run inside an async function with the relayer-connected factory, compiled interfaces, deployed verifier and implementation addresses, chain ID and three local test wallets.

```js
const { AbiCoder, Contract, concat, dataLength, keccak256, toBeHex } = require("ethers");
const abi = AbiCoder.defaultAbiCoder();
const list = "tuple(address verifier,bytes key)[]";
const initial = [[verifier, owner.address], [verifier, coOwner.address]];
const next = [initial[0], [verifier, successor.address]];
const proxy = await factory["getAddress((address,bytes)[],uint256)"](initial, 0);
const bootloader = await factory.bootloader();
const boot = new Contract(proxy, bootInterface, factory.runner);
const route = await factory.runner.getAddress();
const domain = { name: "Bootloader", version: "1", chainId, verifyingContract: proxy };
const state = (signers, nonce) => keccak256(abi.encode(
  ["address", "uint256", list], [bootloader, nonce, signers]
));
const execute = { Execute: [
  { name: "state", type: "bytes32" }, { name: "route", type: "address" },
  { name: "calls", type: "bytes[]" }
] };
const accept = { AcceptKey: [
  { name: "state", type: "bytes32" }, { name: "nextSigners", type: "bytes32" },
  { name: "index", type: "uint256" }
] };
const frame = raw => concat([toBeHex(dataLength(raw), 2), raw]);
async function approval(wallets, state, calls) {
  const signatures = await Promise.all(wallets.map(wallet =>
    wallet.signTypedData(domain, execute, { state, route, calls })));
  return concat(signatures.map(frame));
}
const before = state(initial, 0);
const nextHash = keccak256(abi.encode([list], [next]));
const proof = await successor.signTypedData(domain, accept, {
  state: before, nextSigners: nextHash, index: 1
});
const rotate = bootInterface.encodeFunctionData("setSigners", [next, ["0x", proof]]);
const signed = await approval([owner, coOwner], before, [rotate]);
await (await factory.createAccount(initial, 0, [rotate], signed)).wait();

const init = modularInterface.encodeFunctionData("activate", [nextHash, []]);
const migrate = bootInterface.encodeFunctionData("migrate(address,bytes)", [implementation, init]);
const current = state(await boot.signers(), await boot.updateNonce());
const sig = await approval([owner, successor], current, [migrate]);
await (await boot.executeWithSignature(route, [migrate], sig)).wait();
```

For a single transaction, use `approval([owner, coOwner], before, [rotate, migrate])` and supply both calls to `createAccount` with the same salt nonce. To deploy without any approvals, call `factory.create(initial, nonce)` and submit the signed rotation directly on the proxy at update nonce zero. For ERC-4337, sign the installation first with the adapter route, then build and independently sign the UserOp as in the [hybrid test](test/OrderedSigners.t.sol).

For a migration, the [installation code](src/auth/AccountAuth.sol) checks that the destination has code and is distinct from the proxy and Bootloader. It switches the ERC-1967 implementation and calls the proxy with the signed initializer. The initializer sees the proxy as `msg.sender`. It must have at least a four-byte selector and revert on failure. A redirect to another implementation reverts. Bootloader does not require UUPS, a particular activation slot or a destination authority getter.

**Review the destination's effective authority before signing.** A permissive fallback can accept incorrect setup bytes. AccountModular checks the expected signer hash and continues the shared nonce. A foreign account defines its own key configuration and replay rules.

### Runtime changes

Once AccountModular is active, use its expiring `executeWithSignature(change, deadline, signatures)` for relayed updates. The Bootloader call list applies only while Bootloader is installed.

To add Frames through a relayer, construct a standalone update and collect all current approvals over the returned digest.

```solidity
bytes[] memory calls = new bytes[](1);
AccountModular.Transport memory config = TransportConfigs.frames(moduleFrames);
calls[0] = abi.encodeCall(AccountModular.installTransport, config);
bytes memory change = abi.encodeCall(AccountUpdates.executeUpdates, (account.updateNonce(), calls));
bytes32 digest = account.signedUpdateHash(change, deadline);
// Concatenate one framed signature per current signer over digest.
account.executeWithSignature(change, deadline, framedSignatures);
```

To remove a module, set `calls[0] = abi.encodeCall(AccountModular.removeTransport, module)` and sign the new change. An authenticated self-call may invoke either management function directly. Removal clears the stored routes without calling the module. It works even if the module has disappeared. Signed updates and native self-execution remain available after removal of the last module.

Read `transport(module)`, `transportFor(selector)` and `executorFor(caller)` on the proxy. Discover changes through `TransportInstalled` and `TransportRemoved`. The update nonce advances with every management operation. Removing the ERC-7710 module revokes both callbacks. Reinstalling it with the same manager preserves that manager’s per-account nonce. The new authority hash invalidates old permissions.

The installed authority uses `keccak256(abi.encode(implementation, updateNonce, signers))`. In `executeUpdates`, use `updateSigners(next, proofs)`, `updateImplementation(destination, initData)` or both in that order. Supply a `bytes[]` with one entry per proposed signer as the second ABI argument. Each fresh pair signs `keyProofHash(keccak256(abi.encode(next)), i)`. Retained pairs use empty entries. A paired update uses the pre-update authority and advances the nonce twice.

### Implementation changes

Bootloader and the installed wallet first switch the ERC-1967 implementation, then call the proxy with the signed initialization data. A failed initializer rolls back the switch. The caller can query `checkSigners` on a candidate before signing. Migration does not require this query or infer setup semantics from the initializer selector.

The installed wallet’s optional [IAccountSigner](src/examples/IAccountSigner.sol) profile uses [ERC-165](https://eips.ethereum.org/EIPS/eip-165) ID `0x585b99f7`. It exposes `signers()` and `signerHash()`, where the hash is `keccak256(abi.encode(signers()))`. If the destination advertises this profile, the wallet checks both getters against the complete effective list after setup. Other destinations require explicit setup and determine their own authorization policy. Review dormant permissions before returning to an older implementation.

The signer array stays populated during setup. Initializers that require an empty array at the same slot, including the old LeanAccount at `9b9fda7`, are unsupported. Sharing a storage layout with Kassandra’s PR #3 does not establish two-way migration. Its setup order and migration API differ.

The [destination tests](test/Destinations.t.sol) exercise first use and validation-time upgrades with unmodified implementations. Use an update-only UserOp with empty `callData` to leave the modular account. A nonempty follow-up requires the destination to retain the exact ERC-4337 transport and executor for that pending operation.

| Tested target | Signed initializer and next authorization |
| --- | --- |
| [Yoav's Bunker](https://github.com/yoavw/bunker_mode_account/blob/5a74bbea54e0e26a94560944faceb63568421fc3/contracts/src/SimpleBunkerModeAccount.sol) | `initialize(address[])` with fresh, independently authorized keys. A raw ECDSA signature over `userOpHash` authorizes `rotateAndExecute(next, calls)`. The destination records retirement. |
| [leekt Bunker](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/BunkerAccount.sol) | `initialize(address,address)` with fresh keys. The next UserOp uses a signer-specific nonce, a raw signature and Bunker's own rotation mode. Its primary keys cannot authorize raw ERC-1271 messages. |

Both two-key Bunker examples deliberately grant **either key** authority. The Bootloader has no one-time key policy. Use fresh signing streams for each chain. The tests exercise these policies locally.

## Protocol behavior

### ERC-4337

The [factory adapter](src/examples/transports/FactoryAdapters.sol) accepts the configured SenderCreator. Sign the Bootloader calls with the adapter as `route`, build `initCode = adapter[20] || abi.encodeCall(FactoryAdapter.createAccount, (initial, nonce, calls, signature))`, then sign the UserOp using the installed authority. The account has no scheme-specific retirement policy. Choose credentials suitable for every required signature. Nonces cannot prevent exposure from dropped transactions, orphaned blocks or use on other chains.

All current signers approve an ordinary UserOp over `Execution(bytes32 state,bytes32 userOpHash)`. For an update, use the proxy's `validationUpdateHash(userOpHash, change)` and encode `"BL01" || uint32_be(change.length) || change || framedSignatures`. The approval covers the entire `executeUpdates` call and the UserOp hash. Use empty `callData` for an update alone, including when removing ERC-4337 through itself.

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

The estimator requires a deployed proxy, exactly one signer using the pinned ECDSA verifier and no paymaster. It rejects multi-signer lists. `preOpGas` includes pre-verification gas. `paid` is the simulated charge. Neither value directly gives a submission gas limit. Check the application outcome separately. The optional target's success flag describes the observation call only. Re-simulate the final signed operation without a verifier override. A public bundler may use a different estimation method.

### Frames

Deploy `FrameClaims(helper, proof, secpVerifier, sphincsVerifier)` with separately deployed dependencies, then `TransportFrames(frameClaims)`. During static VERIFY, [FrameClaims](src/examples/transports/frames/FrameClaims.sol) resolves all current signers and requires a distinct proof claim for every credential over the same transaction digest. Missing, unresolved and duplicate claims fail. Custom verifiers may expose [frameClaim](src/examples/transports/frames/IFrameVerifier.sol). The route permits one final SENDER self-call.

The [Cancun model](test/helpers/FrameSetup.sol) follows [EIP-8141 at 7dbd3287](https://github.com/ethereum/EIPs/blob/7dbd3287/EIPS/eip-8141.md). A failed VERIFY unwinds DEFAULT deployment. A failed SENDER consumes the protocol nonce and reverts that call. State changes run in the authorized SENDER self-call. The model omits client fees and state-gas accounting. The [helper](src/examples/transports/frames/FrameHelper.yul) and [test creation code](test/fixtures/FrameCode.sol) come from [9b9fda7](https://github.com/ethereum/lean-account/tree/9b9fda777ffcbdd70bfe8a6920f2debe82c12895).

### ERC-7710

Deploy [DelegationManager](src/examples/transports/DelegationManager.sol) once. Each account owner can register it as an executor using `TransportConfigs.erc7710(module7710, address(manager))`. The delegate calls [`redeemDelegations`](https://eips.ethereum.org/EIPS/eip-7710) on the manager. The manager verifies every current ERC-7913 signer, consumes `delegationNonce(proxy)` in its own storage and calls the proxy. The application sees the proxy as `msg.sender`.

**Choosing a manager grants execution authority.** The [module](src/examples/transports/Transport7710.sol) checks the caller against `executorFor(msg.sender)`. The manager is responsible for verifying the permission. The supplied manager accepts exact, single-use permissions. Its context format is specific to this PoC.

| Signed callback | Supported actions |
| --- | --- |
| [`execute`](https://eips.ethereum.org/EIPS/eip-7821) (`0xe9ae5c53`) | Atomic batch only. Registering the manager as executor is sufficient. |
| [`executeFromExecutor`](https://eips.ethereum.org/EIPS/eip-7579#execution-behavior) (`0xd691c964`) | Single call or atomic batch. Register this selector on the same module. The callback returns one result per call. |

For a batch, use `mode = bytes32(bytes1(0x01))`, `execution = abi.encode(calls)`, a nonzero gas limit and empty `updates`. Both callbacks reject empty batches, noncanonical encodings, zero addresses and self targets. For singles, encode `target[20] || value[32] || calldata`.

1. Choose the callback and get the digest below. Use the EIP-712 domain `Bootloader`, version `1`, the current chain ID and **the manager address** as `verifyingContract`. The signed message includes the proxy, current authority hash, redeemer, per-account manager nonce, callback, mode, execution, deadline, gas limit and updates.
2. Collect one approval from every current signer, in order. Pack the permission as shown below. The redeemer submits the three matching arrays.

```solidity
bytes32 digest = manager.delegationHash(proxy, redeemer, callback, mode, execution, deadline, gasLimit, updates);
// The manager reads exactly N length-prefixed proofs before the signed updates.
bytes memory context = abi.encodePacked(
    proxy, callback, deadline, gasLimit, framedSignatures, updates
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

[MetaMask's v1.3.0 manager](https://github.com/MetaMask/delegation-framework/blob/bfbdf9795a976833ed2fa000baf42fbb83958b03/src/DelegationManager.sol) computes the delegation digest and calls `isValidSignature` on the proxy. Use that digest as `hash` in `AccountSignature(bytes32 state,address caller,bytes32 hash)`. Use the current authority hash as `state`, the manager as `caller` and the Bootloader EIP-712 domain with the **proxy** as verifying contract. Put the concatenated length-prefixed signatures over this wrapper in the delegation, in current signer order. The caller, chain, account and authority are bound even when another app supplies the same hash.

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

Run `./script/check-destinations.sh` to verify the MetaMask deployment inputs. Pass `METAMASK_SOURCE=/path/to/delegation-framework` for a local clone containing the pinned commit. Ordinary tests use the checked-in fixture offline.

To reproduce the [deployment vectors](script/deployment-vectors.cjs) and run the optional Anvil RPC comparison, install ethers in a temporary directory after building.

```sh
deps=$(mktemp -d)
npm install --prefix "$deps" --no-save ethers@6.16.0
NODE_PATH="$deps/node_modules" node script/deployment-vectors.cjs | diff - src/examples/vectors.json
NODE_PATH="$deps/node_modules" ./script/measure-first-use.sh --estimate
```

The [RPC check](script/check-estimation.cjs) observed these `preOpGas` values on a deployed account using a pre-verification gas field of 60,000. The dummy signature produced zero new marker calls. Both other runs executed the marker once. No RPC simulation persisted a write.

| Request | Dummy | Scoped estimate | Signed |
| --- | ---: | ---: | ---: |
| Ordinary | 121,725 | 130,460 | 125,875 |
| Signer rotation and execution | 123,204 | 170,116 | 165,084 |

The [benchmark](script/measure-first-use.sh) replays signed first-use transactions through [EntryPoint v0.9](https://github.com/eth-infinitism/account-abstraction/tree/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410) on a disposable Cancun Anvil node. Receipt gas covers the full local transaction and can vary with the signed bytes. Each case installs the ERC-4337 module and runs one marker call with no paymaster. Public bundler acceptance is unverified.

| First use | Signatures | initCode bytes | ABI UserOp bytes | handleOps bytes | Receipt gas | Change from `484fba1` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ECDSA | 2 | 1,080 | 2,016 | 2,116 | 633,931 | +29,714 |
| SPHINCS | 2 | 6,680 | 13,184 | 13,284 | 1,061,488 | +29,676 |

Each framed signature is 67 bytes for ECDSA or 5,648 bytes for SPHINCS. The SPHINCS UserOp exceeds the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) 8,192-byte limit.

| Contract | Runtime bytes | Change from `484fba1` |
| --- | ---: | ---: |
| Bootloader | 5,955 | +1,340 |
| BootloaderFactory | 2,969 | +992 |
| AccountModular | 14,803 | +1,443 |
| Transport4337 | 5,332 | +165 |
| Transport1271 | 1,642 | +308 |
| Transport7710 | 3,128 | 0 |
| DelegationManager | 4,830 | +632 |
| TransportFrames | 834 | 0 |
| FrameClaims | 2,322 | +385 |
| Each factory adapter | 999 | +118 |
