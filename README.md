# Bootloader

[BootloaderFactory](src/BootloaderFactory.sol) creates a deterministic ERC-1967 proxy. [Bootloader](src/Bootloader.sol) stores a nonempty ordered list of ERC-7913 credentials. **Every current signer approves the same digest.** The account can rotate the list, install another implementation or do both in order.

Bootloader and AccountModular share [one ERC-7821 entry point](src/IPortableAccount.sol). Signed updates go in `opData`. Bootloader requires an empty application batch. Once AccountModular is installed, an approval can also cover application calls after a rotation or transport change.

Choose the account address first.

* **New proxy.** [Predict the address](#first-use) from an ordered signer list and deployment nonce. Use [a one-time migration approval](#relayed-initial-migration) to install a wallet, or [rotate on Bootloader](#erc-7821-signed-updates) before migrating. Ordinary deployment and ERC-7913 signatures work without EntryPoint, EIP-7702 or Frames.
* **Existing EOA.** [Delegate to Account7702](#eip-7702-onboarding) and initialize the ERC-4337 route at the EOA address. This path bypasses the factory.

The [examples](src/examples) keep [AccountModular](src/examples/AccountModular.sol) and its transports separate from the canonical issuer. You can try the modular lifecycle locally.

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
| [IPortableAccount and UpdateExecution](src/IPortableAccount.sol) | Define the common selectors and the canonical ERC-7821 encoding for signed updates. |
| [auth](src/auth) and [constants](src/Constants.sol) | Share the ordered signer layout and update nonce, verify approvals and new-key proofs, and install implementations. |
| [NativeFrames](src/frames/NativeFrames.sol) and [Frames](src/frames/Frames.sol) | Resolve optional native claims, read frame parameters and issue APPROVE. |

### Example contracts

| Source | Responsibility |
| --- | --- |
| [AccountModular](src/examples/AccountModular.sol) and [AccountUpdates](src/examples/AccountUpdates.sol) | Activate the account, route calls, manage transports and apply authorized signer or implementation updates. |
| [Account7702](src/examples/Account7702.sol) | Initialize an EOA with the shared signer layout and a fixed first ERC-4337 route. |
| [Verifiers](src/examples/Verifiers.sol) | Check secp256k1, leanSPHINCS and composite signatures using ERC-7913. |
| [Example constants](src/examples/ExampleConstants.sol) | Define the storage slots, modes and message types used by the example account and its transports. |
| [BatchExecution](src/examples/BatchExecution.sol) | Validate and run atomic batches for the account and its external executors. |
| [Transport modules](src/examples/transports) | Authenticate protocol callers and expose optional execution routes. |
| [MetaMask Delegation Framework v1.3.0](https://github.com/MetaMask/delegation-framework/tree/v1.3.0) | The external singleton validates delegation chains, checks revocation, runs caveat hooks and calls the root delegator. |
| [TransportConfigs](src/examples/TransportConfigs.sol) | Build the wallet's selector and executor lists for the supplied modules. |

## Install a transport

A configuration is `(address module, bytes4[] selectors, address executor)`. The module must have deployed code and at least one selector or executor. Each selector and executor belongs to one module. Native account functions are reserved.

**The activated proxy can always call its own `execute` without installing a transport.** The proxy address is reserved, so `executorFor(proxy)` stays zero. External callers need a registered executor for ordinary batches. A relayer with a valid signed update can use the native `opData` mode even after the last transport is removed. Both paths respect pending UserOps and reentrancy checks.

**An installed module has full account privileges.** The proxy uses `delegatecall`, so the module can change any proxy storage, including the signer list and implementation. The owner approves an address. If the code or its dependencies change, the new behavior is trusted immediately. Review each module before signing.

| Module | Selectors routed by the account | Registered executor |
| --- | --- | --- |
| [Transport4337](src/examples/transports/Transport4337.sol) | `validateUserOp`, `entryPoint`, `executionHash`, `validationUpdateHash` | EntryPoint v0.9 with the matching pending UserOp |
| [TransportFrames](src/examples/transports/frames/TransportFrames.sol) | `verifyFrame`, `frameLogic` | None. An approved SENDER frame calls the proxy directly. |
| [Transport1271](src/examples/transports/Transport1271.sol) | `isValidSignature` | None. The caller and message are signed. |
| [Transport7710](src/examples/transports/Transport7710.sol) | `redeemDelegations`, `executeFromExecutor` | The selected delegation manager, for `executeFromExecutor` only |

For a custom transport, deploy the module, choose its selectors and optionally assign an executor. A module that only handles selectors can inherit [Transport](src/examples/transports/Transport.sol). To expose `execute` to an external executor, inherit [BatchTransport](src/examples/transports/BatchTransport.sol) and implement `_authorizeExecution()`. The [account interface](src/examples/transports/ITransportAccount.sol) exposes the current signer list, authority and executor bindings without requiring modules to know the storage layout. See `CustomTransport` in the [module tests](test/AccountModular.t.sol).

## First use

[BootloaderFactory](src/BootloaderFactory.sol) is the sole CREATE2 issuer for proxies. Deploy it with [Deploy.s.sol](script/Deploy.s.sol). Its constructor creates one Bootloader and caches the hash of the fixed proxy creation code. Each wallet chooses a uint256 `deploymentNonce`. It has no connection to the account update nonce, EntryPoint sequence, transaction nonce or deployment order.

```solidity
bytes32 salt = keccak256(abi.encode(initial, deploymentNonce));
bytes32 proxyHash = keccak256(abi.encodePacked(
    type(ERC1967Proxy).creationCode, abi.encode(address(bootloader), bytes(""))
));
address predicted = Create2.computeAddress(salt, proxyHash, address(factory));
```

Use a nonempty ordered `(address verifier, bytes key)[]` even for a single signer. Every verifier needs deployed code. Empty keys and exact duplicate pairs revert. The same verifier can appear with different keys. On-chain prediction, eager creation and both adapters use the same checks. They validate structure without asking verifiers to prove possession or key format. The example keys are a 20-byte secp256k1 address or a 36-byte leanSPHINCS `P || root`. The plain signature path only needs [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913).

| Factory call | What it does | If code already exists |
| --- | --- | --- |
| `getAddress(initial, deploymentNonce)` | Predict using the formula above. | Returns the original address. |
| `create(initial, deploymentNonce)` | Deploy and initialize the list at update nonce zero. | Return it untouched, even if still bare, rotated or migrated. |
| `deploy(salt)` | Deploy a bare proxy with only the ERC-1967 implementation slot written. No preimage is supplied. | CREATE2 reverts. |
| `createAccount(initial, deploymentNonce, updates, signature)` | Deploy, initialize and run one route-bound ERC-7821 request. Both transport adapters call this method. | Reverts. |
| `createAndMigrateWithSig(...)` or `createAndMigrateWithClaim(...)` | Deploy, initialize and install the signed destination. | Reverts. Use the proxy directly. |

A failed fresh authorization, compatibility check or setup reverts the deployment as well. `AccountCreated` retains the initial signer hash for eager deployment. `ProxyDeployed` reports the salt for a bare deployment.

**Finishing a predeployed proxy.** Check the implementation slot, ordered signers and update nonce first. While the proxy runs its original Bootloader at nonce zero, anyone can supply `initializeProxy(initial, deploymentNonce)`. The immutable factory recomputes the address. A wrong preimage fails. The correct call stores the list once and tolerates repeats. For deferred Frames deployment, DEFAULT calls `deploy(salt)`, static VERIFY calls `verifyInitialFrame(initial, deploymentNonce)` to check the commitment and claims, then SENDER calls `initializeProxy` to persist the list. [Installation tests](test/Installation.t.sol) cover both eager and deferred recovery.

An unmodified initialized proxy can reuse the original [migration approval](#relayed-initial-migration) directly. For a prepared adapter-bound request, obtain a fresh `execute` approval naming the actual relayer. EntryPoint may skip deployment when the sender already has code, and the bare proxy has no ERC-4337 module. Install the wallet first, then sign a new UserOp with empty `initCode`. A direct relayer cannot reuse the adapter's approval. See [SignerPolicy](test/SignerPolicy.t.sol).

### Shared signer storage

[KeyConfig.Layout](src/auth/KeyConfig.sol) retains the [ordered layout](https://github.com/kassandraoftroy/lean-account/blob/4fdc0a23d776d8e518ccdca2dcae3d6e8b21e686/src/interfaces/IPortableAccountCore.sol). The Keystore / KeyConfig design remains open. The ERC-7201 root `leanaccount.storage.LeanAccount` is `0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00`. Its first word is the array length. Each pair uses two words starting at `keccak256(abi.encode(root))`, with Solidity's short or long `bytes` representation. The uint256 update nonce is at `root + 1`. Activation, module routes and EntryPoint nonces remain separate. [The independent reader](test/PortableLayout.t.sol) checks both key sizes against raw storage.

`signers()` returns the full ordered list. `updateNonce()` starts at zero. Rotation, migration and each runtime transport change consume one nonce apiece. Rotation followed by migration consumes two. An implementation-only switch preserves the native list. `checkSigners(list)` on the native **implementation** validates a proposed list and returns the namespace. It rejects calls through a proxy. It makes no statement about a transport's support for those credentials.

**Storage scope.** There is no import from the old singleton or separate nonce slots. A wallet with a different namespace needs a separate conversion. Rotation and deployment do not synchronize signer state across chains.

CREATE2 excludes the route, destination, setup, approvals and application calls. Rotation changes authority only on the chain where it executes. On an [undeployed chain](test/UndeployedChain.t.sol), the original list still controls first use, even at a funded address. Choose keys you can protect for that entire period. The examples cover an [offline PQ key](test/PqRoot.t.sol), a [native ECDSA and PQ list](test/OrderedSigners.t.sol) and a [composite AllOfVerifier credential](test/AllOfRoot.t.sol). A composite credential has its own key and signature format and a different address from a native two-entry list.

### ABI and address changes

This checkout retains the [Bootloader PR #8](https://github.com/leekt/Bootloader/pull/8) ERC-7821 `execute(bytes32,bytes)` interface, including mode, route and possession proofs. `initializeProxy` replaces the constructor-only `initializeBootloader`. Select the full signature for the overloaded `setSigners`. The existing `create`, `getAddress` and adapter `createAccount` selectors are unchanged. [Boundary checks](script/check-boundaries.sh) pin the complete ABIs.

| Contract | Function | Selector |
| --- | --- | --- |
| BootloaderFactory | `deploy(bytes32)` | `0x2b85ba38` |
| BootloaderFactory | `createAndMigrateWithSig((address,bytes)[],uint256,address,bytes,uint256,bytes)` | `0x018a483d` |
| BootloaderFactory | `createAndMigrateWithClaim((address,bytes)[],uint256,address,bytes,uint256)` | `0xd9aec257` |
| Bootloader | `implementation()` | `0x5c60da1b` |
| Bootloader | `initializeProxy((address,bytes)[],uint256)` | `0x5d127d76` |
| Bootloader | `verifyInitialFrame((address,bytes)[],uint256)` | `0xbfa83b17` |
| Bootloader | `verifyFrame()` | `0x4334241b` |
| Bootloader | `setSigners((address,bytes)[])` | `0x2be7fe01` |
| Bootloader | `setSigners((address,bytes)[],bytes[])` | `0x5c7ba10f` |
| Bootloader | `setSignersAndMigrate((address,bytes)[],address,bytes)` | `0x9377651f` |
| Bootloader | `migrationHash(address,address,bytes,uint256)` | `0x00aa01ca` |
| Bootloader | `migrateSigned(address,bytes,uint256,bytes)` | `0x5e3fcc9b` |
| Bootloader | `migrateWithClaim(address,bytes,uint256)` | `0x67640ba2` |
| Bootloader | `execute(bytes32,bytes)` | `0xe9ae5c53` |
| Bootloader | `migrate(address,bytes)` | `0xc3fbb6fd` |
| Bootloader | `checkSigners((address,bytes)[])` | `0x76429de9` |
| AccountModular | `requiredActivationSlot()` | `0xc84ca86f` |
| Account7702 | `initialize4337((address,bytes)[])` | `0x77899d87` |
| Account7702 | `initializeSponsored4337((address,bytes)[],bytes)` | `0xde10cfd6` |
| Account7702 | `sponsoredSetupHash(address,(address,bytes)[])` | `0x51d6e661` |

**Breaking address change.** The [reference factory](https://github.com/kassandraoftroy/lean-account/blob/4fdc0a23d776d8e518ccdca2dcae3d6e8b21e686/src/UniversalAccountFactory.sol) uses the same formula. Matching addresses also require identical issuer, proxy creation code, Bootloader address and ordered verifier/key bytes. Recompute addresses and signatures for each build. The example verifiers now expose `frameClaim(bytes)`, which changes their deterministic addresses too. Previously deployed accounts keep their code.

The [ethers fixtures](src/examples/vectors.json) use the zero-salt infrastructure deployer, ECDSA key `0xe05fcC23807536bEe418f142D19fa0d21BB0cfF7` and deployment nonce zero unless specified. The 36 repeated bytes in PQ address fixtures are encoding examples. [Hybrid tests](test/OrderedSigners.t.sol) use real keys.

| Address | Main `cb1e0bd` | ERC-7821 `aebd694` | This build |
| --- | --- | --- | --- |
| Factory | `0x31A25E7c75E03bE64635c05f7C604B4D7539f06B` | `0xA1DcE04c611C69365FA93d7eAC3acfe82A1328E8` | `0x0CB2B5E42045CBce0f5618BD744472cFF02E7cB0` |
| Bootloader | `0x578b7E68A065a6dE4fEE19DFAb6593fF66CaeB6B` | `0x2a98f8e01A3703E4b37df0882811c315FE4372ee` | `0x6cA9F754cce4ABB86c568eb284Ad5b408fAb2867` |
| ECDSA proxy | `0x0F76ca8e2c6B8Bdc9418ae5fb03fc5798b1c7B7E` | `0x2d0bC8F59a68c08da3420CC3cD20ca4D19810071` | `0x3f21F059aD952682A013037D32a5d6c784384646` |
| SPHINCS proxy | `0x199EDbf43Da7a5179471A6A9D25393136989af8C` | `0xB070aF17B5102d142748D7ABbea190B557e7C33f` | `0x9dDa0a6D3c4a7b30E0886F3e347aBD5AdC81555b` |
| AccountModular | `0xD5656743A650b1449d8e22Ec7535cEf32CB01d32` | `0x9AFD1B1e3897790cFd3c83C5E221bdA6957614E7` | `0x839415DA08509B18431469258B3f3D19996bfCa4` |
| Factory4337 | `0x994421c806C9a67918Fa90DD82a6012ff42CB0EE` | `0x25027934A51423aC638a591b46A03B40A9Ae7179` | `0xc1AB403d60DbE6a1c3dAb716d235b512a2542E8E` |
| FactoryFrames | `0xcB46B871beecf201056e034A10D2Ed77A916C311` | `0xC2f66a78C0F12Fdda77ff7C36eFBBF0E473815a8` | `0xB2F085F40840f1f9d868bE5eBD1726F41a51DF90` |

With deployment nonce 7 the same ECDSA key predicts `0xa9719984f9da49f33da6F4fE053C9DF1380A3638`. At nonce zero the hybrid order ECDSA then leanSPHINCS predicts `0x8Ba5385D77Da9A46dFB09C7A4506b69c8A62eFfB`. Reversing the two credentials predicts `0xb5E2F1B90C032cd55Bed47eFcDf1fd260020eA9F`. The [adapter tests](test/Deployment.t.sol) deploy through both routes using the actual factory.

## ERC-7821 signed updates

Use [ERC-7821 single-batch mode with opData](https://eips.ethereum.org/EIPS/eip-7821#specification), right-padded to 32 bytes. The exact mode is `0x0100000000007821000100000000000000000000000000000000000000000000`. Both implementations reject nested batches, noncanonical encodings and attached ETH on this route.

```solidity
// Call = (address target, uint256 value, bytes data)
bytes memory opData = abi.encode(route, updates, authorization);
account.execute(BATCH_OPDATA_MODE, abi.encode(calls, opData));
```

| Field | Bootloader | AccountModular |
| --- | --- | --- |
| `Call[] calls` | Empty | Optional atomic application batch. Must be empty for migration. |
| `address route` | Factory's original caller or the direct relayer | Named relayer or zero for any relayer |
| `bytes[] updates` | One or two ordered self-calls, shown below | Same portable actions, or a standalone transport change |
| `bytes authorization` | Framed signatures | `uint256(deadline)` as 32 big-endian bytes followed by framed signatures |

Each signed request requires an update. The signed authority includes `updateNonce`, which advances with each change. Use basic mode for standalone application calls after installation. The installed account itself may also omit `opData` in the optional mode by passing just `abi.encode(calls)`. The ERC-4337 executor accepts only basic mode for application batches. ERC-7710 uses its own callback and execution modes. A wallet should display the updates inside `opData` even when the outer application list is empty.

### Bootloader

Call `factory.createAccount(initial, nonce, updates, signature)` for signed first use. The factory builds the above payload with its original caller as `route` and an empty application batch. The proxy verifies all signers active before the first update over one ordered request.

| Allowed calls | Result | Nonce change |
| --- | --- | ---: |
| `[setSigners(next, proofs)]` | Stay on Bootloader with the new ordered list. | +1 |
| `[migrate(implementation, initData)]` | Install the destination and run its initializer. | +1 |
| `[setSigners(next, proofs), migrate(implementation, initData)]` | Replace the list and install the destination atomically. | +2 |

Only the proxy itself can call `setSigners` and `migrate(address,bytes)`. Migration ends the call list. A failed approval, proof or initializer rolls back the entire call, including first-use deployment.

**To [migrate later](test/BootloaderExecution.t.sol)**, read `signers()` and `updateNonce()` on the deployed proxy. Every current signer approves a fresh request. Its named relayer calls `execute` on the proxy. Bootloader advertises only the update mode.

### Wallet signing

Use the [EIP-712](https://eips.ethereum.org/EIPS/eip-712#definition-of-encodedata) domain `Bootloader`, version `1`, the chain ID and the predicted proxy as verifying contract. Compute `state = keccak256(abi.encode(implementation, updateNonce, currentSigners))` with the active implementation address and the whole ordered array.

* All current keys sign `Execute(bytes32 state,address route,bytes[] calls)`. The historical typed-data field `calls` contains the **updates**. The outer ERC-7821 application list is always empty here.
* For each fresh pair, sign `AcceptKey(bytes32 state,bytes32 nextSigners,uint256 index)` with the same pre-update state, `keccak256(abi.encode(next))` and the zero-based new index. Pass the proof raw in `proofs[i]`. Retained pairs have empty entries, even when reordered.
* Concatenate `uint16_be(length) || rawSignature` once per current signer in storage order, without an outer count. Each verifier must return exactly one ABI word with `0x024ad318` left-aligned and zero padding. Extra bytes, missing signatures and boolean responses fail. ECDSA uses `r || s || v` with v = 27 or 28. For the example leanSPHINCS verifier, sign `digest || 0x00000000`. The route-bound Bootloader `Execute` type has no deadline. See [SignerValidation at the reference pin](https://github.com/kassandraoftroy/lean-account/blob/4fdc0a23d776d8e518ccdca2dcae3d6e8b21e686/src/libraries/SignerValidation.sol) for the framing and verifier return value.

This ethers v6 example starts with two ECDSA signers. The first is retained. The successor proves possession at index 1. Both original signers approve the rotation, then the new pair approves migration. Run inside an async function with the relayer-connected factory, compiled interfaces, deployed verifier and implementation addresses, chain ID and three local test wallets.

```js
const { AbiCoder, Contract, concat, dataLength, keccak256, toBeHex, zeroPadBytes } = require("ethers");
const abi = AbiCoder.defaultAbiCoder();
const mode = zeroPadBytes("0x01000000000078210001", 32);
const encode = (calls, route, updates, authorization) => abi.encode(
  ["tuple(address target,uint256 value,bytes data)[]", "bytes"],
  [calls, abi.encode(["address", "bytes[]", "bytes"], [route, updates, authorization])]
);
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
const rotate = bootInterface.encodeFunctionData("setSigners((address,bytes)[],bytes[])", [next, ["0x", proof]]);
const signed = await approval([owner, coOwner], before, [rotate]);
await (await factory.createAccount(initial, 0, [rotate], signed)).wait();

const init = modularInterface.encodeFunctionData("activate", [nextHash, []]);
const migrate = bootInterface.encodeFunctionData("migrate(address,bytes)", [implementation, init]);
const current = state(await boot.signers(), await boot.updateNonce());
const sig = await approval([owner, successor], current, [migrate]);
await (await boot.execute(mode, encode([], route, [migrate], sig))).wait();
```

For a single transaction, use `approval([owner, coOwner], before, [rotate, migrate])` and supply both calls to `createAccount` with the same deployment nonce. To deploy without any approvals, call `factory.create(initial, nonce)` and submit the signed rotation directly on the proxy at update nonce zero. For ERC-4337, sign the installation first with the adapter route, then build and independently sign the UserOp as in the [hybrid test](test/OrderedSigners.t.sol).

## Relayed initial migration

A wallet can authorize a single installation with [lean-account PR #8](https://github.com/kassandraoftroy/lean-account/pull/8) typed data. This permission can only be used at update nonce zero on an initialized original proxy. Both delivery methods use `migrationHash(account, target, initData, deadline)` and consume the same first-use opportunity.

```text
domain  = Bootloader, version 1, chainId, verifyingContract = predicted proxy
type    = Migrate(address bootloader,address implementation,bytes initData,uint256 deadline)
message = original Bootloader, destination, exact setup bytes, inclusive deadline
```

* **Packed signatures.** Supply one framed ERC-7913 signature per initial signer in order. For fresh deployment call `createAndMigrateWithSig(initial, deploymentNonce, target, initData, deadline, signatures)`. After predeployment call `migrateSigned(target, initData, deadline, signatures)` directly.
* **Explicit native claims.** Every initial credential must resolve to a distinct claim over this same migration digest. A claim over the relay transaction's signing hash alone fails. Use `createAndMigrateWithClaim(initial, deploymentNonce, target, initData, deadline)` or `migrateWithClaim(target, initData, deadline)` on the initialized proxy.

Any relayer may submit this approval. A different chain, account, Bootloader, target, setup byte or deadline changes the digest. Rotation and migration close both methods permanently, including after a return to Bootloader. The permission cannot replace signers. The ERC-4337 adapter still uses `createAccount` with its signed route and never enters this deadline check.

This independent ethers v6 example installs AccountModular directly on a fresh single-key proxy. Use the same inputs as the previous example in a separate scope.

```js
const { AbiCoder, concat, dataLength, keccak256, toBeHex } = require("ethers");
const initial = [[verifier, owner.address]];
const deploymentNonce = 7n;
const account = await factory["getAddress((address,bytes)[],uint256)"](initial, deploymentNonce);
const hash = keccak256(AbiCoder.defaultAbiCoder().encode(["tuple(address,bytes)[]"], [initial]));
const initData = modularInterface.encodeFunctionData("activate", [hash, []]);
const deadline = BigInt((await factory.runner.provider.getBlock("latest")).timestamp) + 3600n;
const raw = await owner.signTypedData(
  { name: "Bootloader", version: "1", chainId, verifyingContract: account },
  { Migrate: [
    { name: "bootloader", type: "address" }, { name: "implementation", type: "address" },
    { name: "initData", type: "bytes" }, { name: "deadline", type: "uint256" }
  ] },
  { bootloader: await factory.bootloader(), implementation, initData, deadline }
);
const signatures = concat([toBeHex(dataLength(raw), 2), raw]);
await (await factory.createAndMigrateWithSig(
  initial, deploymentNonce, implementation, initData, deadline, signatures
)).wait();
```

## Runtime changes

Once AccountModular is active, sign the following EIP-712 type under the same proxy domain. The current authority approves both arrays in order, including each target, value and calldata. The deadline is inclusive. The `signedUpdateHash` getter computes the digest for the current state. The [ethers example](script/deployment-vectors.cjs) computes the same digest for two calls in the `updateDigest` fixture.

```text
SignedUpdate(bytes32 state,address route,bytes[] updates,Call[] calls,uint256 deadline)Call(address target,uint256 value,bytes data)
```

To install Frames with a named relayer, build a standalone update and collect all current approvals.

```solidity
bytes[] memory updates = new bytes[](1);
AccountModular.Transport memory config = TransportConfigs.frames(moduleFrames);
updates[0] = abi.encodeCall(AccountModular.installTransport, config);
Call[] memory calls = new Call[](0);
bytes32 digest = account.signedUpdateHash(route, updates, calls, deadline);
// Concatenate one framed signature per current signer over digest.
bytes memory authorization = abi.encodePacked(uint256(deadline), framedSignatures);
account.execute(BATCH_OPDATA_MODE, abi.encode(calls, abi.encode(route, updates, authorization)));
```

An optional application batch runs after the signed update. Zero and proxy targets are disallowed. A failed call reverts the whole request, including the update. A migration must end the request. [The execution tests](test/UpdateExecution.t.sol) cover this distinction, replay, route binding and rollback. The ERC-4337 validation path below has separate failure semantics.

To remove a module, set `updates[0] = abi.encodeCall(AccountModular.removeTransport, module)` and sign the new change. An authenticated self-call may invoke management functions directly. Removal clears the stored routes without calling the module. It works even if the module has disappeared. Signed updates and native self-execution remain available after removal of the last module.

To change a module's trusted contract without reinstalling its selectors, sign `updates[0] = abi.encodeCall(AccountModular.setTransportExecutor, (module, nextExecutor))` as a standalone update. Use `address(0)` to clear the binding. An executor-only module with no selectors must be removed instead. Each change advances the account update nonce and invalidates previous authority-bound signatures, even if the old address is restored.

Read `transport(module)`, `transportFor(selector)`, `transportExecutor(module)` and `executorFor(caller)` on the proxy. Discover changes through `TransportInstalled`, `TransportExecutorChanged` and `TransportRemoved`.

The installed authority uses `keccak256(abi.encode(implementation, updateNonce, signers))`. The account accepts `setSigners` and `migrate` as well as their installed aliases `updateSigners` and `updateImplementation`. Each fresh pair signs `keyProofHash(keccak256(abi.encode(next)), i)`. Retained pairs use empty entries. A paired update uses the pre-update authority and advances the nonce twice. Authenticated transports can still use `executeUpdates(nonce, updates)` as a self-call. Pass the raw update array directly in signed `opData`.

## Implementation changes

[AccountAuth](src/auth/AccountAuth.sol) applies the [portable migration draft](https://github.com/leekt/lean-account/blob/5a075c803cb479296aaf826f9a7129573bbbf9d9/docs/portable-account-erc.md) compatibility and rollback rules to every switch. This includes Bootloader, installed aliases, paired updates and ERC-4337 validation.

1. After any authorized rotation, snapshot the exact ordered signer bytes from shared storage. Reject missing code, the proxy itself, the active implementation and delegation indicators.
2. Before switching or invoking setup, directly STATICCALL `checkSigners((address,bytes)[])` on the candidate with that effective list. Require exactly one 32-byte word equal to `SIGNER_STORAGE`. Reverts, malformed responses, incompatible keys and different namespaces fail. ERC-165 and initializer bytes cannot override this check.
3. Advance the migration nonce once, switch the ERC-1967 slot and, for nonempty setup, call the **proxy**. The initializer sees the proxy as caller, the new implementation, the checked list and the incremented nonce. It must revert on failure.
4. Read back the implementation, ordered signer bytes and nonce from storage. Any mismatch unwinds the whole operation, including a paired rotation and fresh deployment.

A ready destination can inherit state with empty setup. AccountModular advertises `requiredActivationSlot()` as an additional condition. First installation must populate that slot with `activate(keccak256(abi.encode(effectiveSigners)), transports)`. Later compatible upgrades can inherit activation. The optional [IAccountSigner](src/examples/IAccountSigner.sol) profile remains available for discovery. Review destination code and dormant permissions before signing. A namespace response alone cannot guarantee how the destination will use the inherited keys.

[Destination tests](test/Destinations.t.sol) cover a wallet accepting only the replacement policy, an empty initializer, nested updates, malformed replies and setup mutations. Unmodified [Yoav Bunker](https://github.com/yoavw/bunker_mode_account/blob/5a74bbea54e0e26a94560944faceb63568421fc3/contracts/src/SimpleBunkerModeAccount.sol) and [leekt Bunker](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/BunkerAccount.sol) lack the required preflight and are rejected before setup. Use an update-only UserOp with empty `callData` to leave the modular account. A nonempty follow-up requires the same ERC-4337 module and executor.

**Reference differences.** The behavioral reference is [lean-account at `4fdc0a23`](https://github.com/kassandraoftroy/lean-account/blob/4fdc0a23d776d8e518ccdca2dcae3d6e8b21e686/src/PortableAccountCore.sol). The vendored dependency stays at [`9b9fda7`](https://github.com/ethereum/lean-account/tree/9b9fda777ffcbdd70bfe8a6920f2debe82c12895). Bootloader retains ERC-7821 signed updates, optional claim resolution and removable transports. It uses a post-switch proxy self-call for setup. The reference uses a pre-switch delegatecall. Initializer ordering remains open, and a shared layout establishes no two-way setup compatibility.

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

### EIP-7702 onboarding

[Account7702](src/examples/Account7702.sol) is a separate [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegate. [Deploy7702.s.sol](script/Deploy7702.s.sol) deploys its transport and implementation on a chain with the configured EntryPoint v0.9 and SenderCreator. The original EOA address remains the account. A separate delegation authorization designates this implementation. Both initializers are native functions available before routing. They check the actual `0xef0100 || delegate` designation, an empty ERC-1967 slot and unused signer, activation and update state.

* **Self setup.** The delegated EOA calls `initialize4337(initial)` on itself once.
* **Sponsored setup.** The EOA signs `sponsoredSetupHash(eoa, initial)` separately from the delegation authorization. Use the `LeanAccount` EIP-712 domain, version `1`, the chain ID and the EOA as verifying contract. The type is `Initialize4337(address implementation,Signer[] signers)Signer(address verifier,bytes key)`. It binds the delegate and every initial signer in order. The delegate fixes the ERC-4337 module, selectors and executor.
* **First UserOp.** Set `sender = eoa`. Encode `initCode = bytes20(hex"7702") || abi.encodeCall(Account7702.initializeSponsored4337, (initial, eoaSignature))`. Only the configured SenderCreator may deliver it. Before delegation, compute the [EntryPoint hash](https://eips.ethereum.org/EIPS/eip-4337#support-for-eip-7702-authorizations) with the delegate address in place of the marker. Every incoming signer separately signs the usual `Bootloader` transport `Execution` digest over that hash and `keccak256(abi.encode(delegate, uint256(0), initial))`. Submit the operation with the marker and include the EOA delegation authorization in the type-4 transaction.

Setup and route activation are atomic. The first route uses its stored list of four selectors directly to avoid four redundant writes during validation. It supports normal removal and replacement. The account update nonce starts at zero. The delegate is the effective implementation for getters, authority hashes and pending execution checks. Proxy migrations are unavailable. Legacy ECDSA authority remains. EIP-7851 and ECDSA retirement are outside this example.

[SponsoredSetup](test/SponsoredSetup.t.sol) selects Prague at runtime and uses real delegations, the pinned EntryPoint, a test paymaster and independent ECDSA or hybrid incoming keys. The [ethers example](script/check-7702.cjs) signs both types of setup and sends type-4 transactions to a disposable Prague Anvil node. The sponsored EOA starts and ends with zero ETH. The test paymaster accepts all operations and is for local testing only.

### Frames

The [optional helper](src/examples/transports/frames/FrameHelper.yul) implements the draft instructions. [DeployFrames.s.sol](script/DeployFrames.s.sol) deploys the pinned helper and leanSPHINCS proof verifier separately. Native Bootloader methods check the helper address `0xA2fcEc790FF370fa2F9B1725c64aAAc57174615c` and runtime hash `0x28968a946939bcc943dde0eb44223e26183ba8a58f4ba3ad1aa1d56bf5cb0131` before use. Deploying the bytecode alone cannot provide the draft instructions on Cancun or Prague.

On Bootloader, `verifyFrame()` checks every current claim over the transaction signing hash. For bare proxies, [deferred VERIFY](#first-use) uses the committed preimage. Each credential must resolve through [frameClaim(bytes)](src/frames/IFrameVerifier.sol) to a distinct nonzero verifier/key pair in its policy. The example secp256k1 mapping uses `0x81a1` and the address padded to a word. The leanSPHINCS mapping uses the pinned proof verifier and `keccak256(P || root)`. Custom credentials without this extension can still use packed signatures.

| Bootloader operation | Native approval | Update nonce from zero |
| --- | --- | --- |
| SENDER self-call `setSigners(B)` | All A and B claims over the same transaction signing hash. | 0 → 1, still on Bootloader |
| Later SENDER self-call `migrate(target, initData)` | Verify a fresh transaction with B. B can also use a fresh route-bound signed migration. | 1 → 2 |
| SENDER self-call `setSignersAndMigrate(B, target, initData)` | All A and B claims over one transaction. The destination must accept B. | 0 → 2, atomic |
| Relayed `migrateWithClaim` | All A claims over the explicit [migration digest](#relayed-initial-migration). | 0 → 1, initial installation only |

The separate signed `setSigners(next, proofs)` overload on Bootloader is available only through an authenticated `execute` request. A native self-call cannot substitute possession proofs for proposed-policy claims.

For the installed route, deploy `FrameClaims(helper, proof, secpVerifier, sphincsVerifier)` with deployed dependencies, then `TransportFrames(frameClaims)`. During static VERIFY, [FrameClaims](src/examples/transports/frames/FrameClaims.sol) checks the active policy, with explicit mappings for the configured verifiers and the shared resolver for other credentials. The installed route permits one final SENDER self-call.

**Modeled behavior.** [Native tests](test/NativeFrames.t.sol) redirect the pinned helper instructions to a model and supply a transaction-specific test digest. [Transport tests](test/helpers/FrameSetup.sol) also exercise the [EIP-8141 draft at 7dbd3287](https://github.com/ethereum/EIPs/blob/7dbd3287/EIPS/eip-8141.md) signing encoding, checked against ethers. Both run static VERIFY and apply observed APPROVE effects in the driver. A failed VERIFY unwinds DEFAULT deployment. A failed SENDER consumes the protocol nonce and reverts that call. These tests do not establish client acceptance, fees or state-gas accounting. The [helper fixtures](test/fixtures/FrameCode.sol) come from [9b9fda7](https://github.com/ethereum/lean-account/tree/9b9fda777ffcbdd70bfe8a6920f2debe82c12895).

### ERC-7710 with MetaMask Delegation Framework

Use the [published v1.3.0 singleton](https://github.com/MetaMask/delegation-framework/blob/v1.3.0/documents/Deployments.md) at `0xdb9B1e94B5b69Df7e401DDbedE43491141047dB3` on supported chains. No account-local manager deployment is needed. **Choosing a manager grants execution authority.** Verify its code on the intended chain. For a contract delegator, install both routes:

```solidity
AccountModular.Transport[] memory routes = new AccountModular.Transport[](2);
routes[0] = TransportConfigs.erc1271(module1271);
routes[1] = TransportConfigs.erc7710(module7710); // or erc7710(module7710, trustedManager)
```

The [transport](src/examples/transports/Transport7710.sol) has two entry points:

- **Redeemer:** an authenticated self-call to `redeemDelegations(bytes[],bytes32[],bytes[])` forwards the three arrays to the configured manager. The manager sees the **proxy** as delegate, not its signing key. Only the proxy may forward: MetaMask treats an ABI-encoded empty `Delegation[]` as self-authorization. An EOA delegate calls the manager directly.
- **Delegator:** only the configured manager can call `executeFromExecutor(bytes32,bytes)`. The application sees the delegator proxy as caller. This transport does not expose `execute` or allow delegated account updates.

A Frames SENDER self-call can use the forwarder. An ERC-4337 UserOp can put the manager call directly in its signed batch to redeem **another** wallet's grant. A pending UserOp prevents a manager callback into the same account. See the [two-wallet tests](test/Transport7710.t.sol).

Use `setTransportExecutor(module7710, nextManager)` via a [signed update or self-call](#runtime-changes). Setting it to zero disables forwarding and callbacks while keeping the selectors installed. Removing the module clears all three routes. To revoke one grant instead, the delegator calls `disableDelegation` on the manager.

#### Permissions and signatures

[ERC-7710](https://eips.ethereum.org/EIPS/eip-7710) standardizes redemption, not the permission format. Each `permissionContexts[i]` is `abi.encode(Delegation[])`, ordered leaf to root. Use the [Framework types](https://github.com/MetaMask/delegation-framework/blob/v1.3.0/src/utils/Types.sol) and matching ERC-7579 mode and execution for each tuple.

For contract delegators, the [manager](https://github.com/MetaMask/delegation-framework/blob/v1.3.0/src/DelegationManager.sol) calls ERC-1271 `isValidSignature` with its EIP-712 delegation digest. Sign `AccountSignature(bytes32 state,address caller,bytes32 hash)` in the Bootloader domain of the **delegator proxy**, with its current authority hash, the **manager** as caller and that digest as `hash`. Put the concatenated length-prefixed signatures in current signer order in `delegation.signature`. See the [signature example](test/Transport1271.t.sol) and [hybrid signer test](test/OrderedSigners.t.sol).

**Grants are not single-use by default.** Use signed caveats such as `ExactExecutionEnforcer` (or `ExactExecutionBatchEnforcer`) and `LimitedCallsEnforcer` for one exact action. The old packed contexts, per-account manager nonce, signed gas budget and update suffix are not supported. Existing wallets must remove the old module, upgrade to the executor-aware `AccountModular`, install the new routes and issue new grants.

The callback supports default and TRY modes for packed singles (`target[20] || value[32] || calldata`) and canonical nonempty batches (`abi.encode(calls)`). Zero and self targets are forbidden. Default failures revert atomically. TRY returns per-call results and emits `TryExecuteUnsuccessful` on failure; caveats can further restrict modes. Account self-execution and ERC-4337 remain atomic-only.

## Local checks

Use Foundry 1.9.0 and Solidity 0.8.28 with the pinned libraries.

```sh
git submodule update --init
git -C lib/lean-account submodule update --init
git -C lib/bunker submodule update --init contracts/lib/openzeppelin-contracts
forge fmt --check
forge build --sizes
forge test -vv
forge test --isolate
./script/check-boundaries.sh
./script/check-destinations.sh
./script/measure-first-use.sh
```

The [destination checks](script/check-destinations.sh) exercise portable compatibility, verify the `lib/delegation-framework` pin and replay MetaMask's published CREATE2 inputs for the singleton and three enforcers on a local EVM. The release pins solc 0.8.23, so the 0.8.28 project uses its ABI and deployment bytecode directly. No nested Framework submodules, RPC, or browser extension are needed.

To reproduce the [deployment vectors](script/deployment-vectors.cjs) and run the optional Anvil RPC comparison, install ethers in a temporary directory after building.

```sh
deps=$(mktemp -d)
npm install --prefix "$deps" --no-save ethers@6.16.0
NODE_PATH="$deps/node_modules" node script/deployment-vectors.cjs | diff - src/examples/vectors.json
NODE_PATH="$deps/node_modules" ./script/measure-first-use.sh --estimate
NODE_PATH="$deps/node_modules" node script/check-7702.cjs
```

The [RPC check](script/check-estimation.cjs) observed these `preOpGas` values on a deployed account using a pre-verification gas field of 60,000. The dummy signature produced zero new marker calls. Both other runs executed the marker once. No RPC simulation persisted a write.

| Request | Dummy | Scoped estimate | Signed |
| --- | ---: | ---: | ---: |
| Ordinary | 122,019 | 132,111 | 127,552 |
| Signer rotation and execution | 123,498 | 172,583 | 167,603 |

The [benchmark](script/measure-first-use.sh) replays signed first-use transactions through [EntryPoint v0.9](https://github.com/eth-infinitism/account-abstraction/tree/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410) on a disposable Cancun Anvil node. Receipt gas covers the full local transaction and can vary with the signed bytes. Each case installs the ERC-4337 module and runs one marker call with no paymaster. Public bundler acceptance is unverified.

| Proxy first use | initCode bytes | ABI UserOp bytes | handleOps bytes | Receipt gas | Event gas | Receipt change from `cb1e0bd` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ECDSA | 1,112 | 2,048 | 2,148 | 657,913 | 675,616 | +23,443 |
| leanSPHINCS | 6,712 | 13,216 | 13,316 | 1,098,408 | 1,127,999 | +36,388 |

Each proxy first use includes an installation approval and a separate UserOp signature. Each framed signature is 67 bytes for ECDSA or 5,648 bytes for leanSPHINCS. The local proxy benchmark sets `verificationGasLimit` to 1,200,000 for ECDSA and 2,000,000 for leanSPHINCS. Both exceed the [ERC-4337 bundler limit](https://eips.ethereum.org/EIPS/eip-4337#bundler-behavior-upon-receiving-a-useroperation). The leanSPHINCS proxy UserOp also exceeds the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) 8,192-byte limit. These are direct EntryPoint measurements.

The Prague type-4 ECDSA transactions used 431,186 receipt gas for sponsored setup with the first action (827,206 event gas) and 252,303 receipt gas for self-funded setup alone. The sponsored tests use 499,999 verification gas and 450,000 pre-verification gas. Event gas includes the configured pre-verification amount and is distinct from transaction receipt gas.

| Contract | Runtime bytes | Change from `cb1e0bd` |
| --- | ---: | ---: |
| Bootloader | 10,052 | +4,097 |
| BootloaderFactory | 4,072 | +1,120 |
| AccountModular | 18,200 | +2,663 |
| Account7702 | 19,374 | New |
| Transport4337 | 5,399 | +67 |
| Transport1271 | 1,642 | 0 |
| Transport7710 | 2,985 | 0 |
| TransportFrames | 854 | +20 |
| FrameClaims | 2,313 | -9 |
| Each factory adapter | 1,006 | 0 |
