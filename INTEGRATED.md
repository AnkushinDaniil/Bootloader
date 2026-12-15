# Bootloader · a portable Ethereum account address

**ERC discussion draft · 15 December 2026 · unaudited prototype**

A wallet can derive one address from an ordered list of initial signers before choosing its final implementation or account abstraction transport. A single leanSPHINCS key is enough. Each chain tracks its own current authority.

[Bootloader](src/Bootloader.sol) verifies every current signer using [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913). It can replace the signers, upgrade the implementation or do both under one approval. [ERC-7821](https://eips.ethereum.org/EIPS/eip-7821) carries application calls.

**If an application fails after a validation-time update and the transaction settles, the update and consumed authorization persist.** A failed mandatory update prevents application execution. Reverting the outer transaction unwinds both.

[Derivation](#address-derivation) · [Signers](#native-erc-7913-signers) · [Updates](#independent-updates) · [Wallet examples](#wallet-examples) · [Handoffs](#implementation-handoffs) · [Rollback](#bundles-and-rollback) · [Frames](#first-use-with-frames) · [Tests](#reproduce)

## Address derivation

[Deploy.s.sol](script/Deploy.s.sol) deploys the zero-argument [factory](src/BootloaderFactory.sol) via the deterministic deployer with salt zero. The factory creates the native verifiers, Frames helpers and Bootloader in a fixed order. The manager and [optional wallet destinations](script/DeployHandoffs.s.sol) deploy separately. New implementations need no factory change or registry entry.

For an ordered array `S0` of `(address verifier, bytes key)` tuples, the factory computes the proxy address as follows.

```text
init     = abi.encodeCall(Bootloader.initialize, (S0))
creation = ERC1967Proxy.creationCode || abi.encode(bootloader, init)
account  = last20(keccak256(0xff || factory || bytes32(0) || keccak256(creation)))
```

`getAddress(S0)` makes no verifier calls. The chain ID, transport, destination and future signer lists are absent from these inputs. Changing the tuple order, verifier addresses or key bytes changes the identity. Equal addresses across chains require the same deployment recipe. Verify that code and verifier semantics also match on each chain.

`createAccount(S0)` is the single idempotent deployment method for the v0.9 SenderCreator and the draft Frames protocol caller `0xaa`. Repeating it returns the same address without resetting the proxy. For signed first use, any relayer can call `createAndMigrate(initial, execution, deadline, signature)` once. It deploys the predicted proxy and immediately calls the three-argument signed update method. A bad approval, expired deadline or failed update reverts the deployment. An already deployed proxy rejects this route.

### Prototype vector

The formula is unchanged. Rebuilding the factory with the new account and verifier code changes the deterministic addresses. These are local values, with no public deployment implied. [Independent ethers derivation](examples/vectors.mjs) reads the compiled bytecode and generates the [complete vectors](examples/vectors.json), including the optional handoffs. [Identity.t.sol](test/Identity.t.sol) checks chain IDs 1 and 424242, including deployment without EntryPoint and a rotation that preserves the proxy.

| Input or result | Value |
| --- | --- |
| Deterministic deployer | `0x4e59b44847b379578588920cA78FbF26c0B4956C` |
| Factory init code hash | `0xe419430feef30b68c10f5dd12bb5840f1940819d908ce828e2101a4d7a758eb2` |
| Factory | `0x5cEbd9b2a0f0888b571962D09cF69933dDaB509F` |
| Bootloader | `0x076B1Dc02551340BdA88C9F39a8e40EC8aEB8Fa0` |
| Reusable ECDSA | `0xe9C88Dc3A0A4867a2c554fD887222935EaE32F90` |
| One-time ECDSA | `0x2e9cbd29abe91553B722f1419E9105EB07C61C98` |
| Single leanSPHINCS verifier | `0x6b2d75503CE9eFFD23ae138264ae6432FAB0EA75` |
| Key for address calculation only | 36 repetitions of byte `0x11` |
| Proxy init code hash | `0x38d4b8b1d5cb192a14976de2885659c0b7b4e8143e96393e2ac020bbe99ffc4f` |
| Expected account | `0x2C44ba90F2392eb08400f91A05E4eC36E5BfCBE4` |

### What rotation means on another chain

After Alice deploys with key A and rotates to B on chain X, only B controls that account on X. Retain the **public** list containing A for address discovery. Computing the address from B identifies a different account.

On an undeployed chain Y, A still controls first use and any assets already at the predicted address. B gains no rights there. Someone who obtains A can take control on Y. Losing A can strand the funds. Wallets need per-chain deployment and rotation records, and must protect the original authority while any chain still relies on it. This prototype has no global revocation mechanism.

## Native ERC-7913 signers

[Signer.sol](src/Signer.sol) isolates the ordered `Signer[]` at the existing ERC-7201 namespace `leanaccount.storage.LeanAccount`. Its verifier field uses OpenZeppelin’s `IERC7913SignatureVerifier`. An SDK credential is `verifier[20] || rawKey`. Identity, signer commitments and authorization state always use ordered ABI tuples.

[Signers.verify](src/Signer.sol) uses the pinned [OpenZeppelin SignatureChecker](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/fcbae5394ae8ad52d8e580a3477db99814b9d565/contracts/utils/cryptography/SignatureChecker.sol) for both approvals and proofs of possession. It passes the raw key, exact digest and raw signature to a static `verify(bytes,bytes32,bytes)` call. The first full return word must be `0x024ad318` right-padded with zeros. A revert, short result, boolean `true`, other magic or dirty padding fails. No response-based ABI detection is used. Invalid approvals return signature failure to EntryPoint or revert a direct request. A bad mandatory proof reverts the transition.

| [Native verifier](src/Verifiers.sol) | Raw key | Signed message and signature |
| --- | --- | --- |
| `ecdsaVerifier()` | Nonzero 20-byte address | Exact 32-byte digest, low-s `r \|\| s \|\| v`, 65 bytes, v 27 or 28 |
| `oneTime()` | Same address format, separate deployed identity | Same secp256k1 rules. The account enforces retirement. |
| `leanSphincsVerifier()` | 18-byte P followed by a nonzero 18-byte root | `digest \|\| 0x00000000`, 5,646-byte leanSPHINCS signature |
| Other ERC-7913 verifier | Nonempty scheme-specific bytes | That verifier’s raw signature over the supplied digest |

Initial registration requires at least one signer, deployed verifier code, nonempty keys, valid built-in formats and no exact duplicates. No initial signature is required by the constructor. ERC-7913 has no `isKey`. The wallet must check custom verifier code, key validity and possession before funding. Deployment alone cannot establish that a custom verifier can authenticate its key.

[LeanAuth](src/LeanAuth.sol) enforces ordered **N-of-N**. Concatenate `uint16_be(length) || rawSignature` for each current signer, in order, without trailing bytes. A verifier checks one signature. Bootloader’s read-only ERC-1271 always returns `0xffffffff`.

The two native ECDSA identities share duplicate and spent-address checks. Other 20-byte keys are independent. The account cannot infer the semantics of a third-party alias. A current reusable ECDSA key cannot be relabeled as a fresh one-time key. Replacing the signer set retires all outgoing one-time addresses in the proxy’s `bootloader.storage.RetiredECDSA` namespace. Neither built-in variant can reinstall a retired address. Reusable keys can be retained or restored. Compatible upgrades preserve the history.

**Treat every exposed one-time key as spent off-chain.** The on-chain record only captures committed transitions on this proxy and chain. It gives no protection against exposure through dropped transactions, orphaned blocks, off-chain signatures or use on another chain. Derive separate key streams per chain and track exposures before submission.

## Independent updates

| Self-only selector | Effect |
| --- | --- |
| `updateSigners((address,bytes)[])` · `0xfa5726a1` | Replace the ordered signer array. |
| `updateImplementation(address,bytes)` · `0xb69cbd4c` | Switch to the signed implementation and run its exact mandatory initializer. |

An authenticated self-call can invoke either directly. [BootloaderCalls](src/BootloaderCalls.sol) encodes `executeUpdates(uint256 nonce,bytes[] calls)` for a single update or an atomic pair. The pair always replaces signers first and changes code last. The entire sequence is signed once by the **pre-update authority**. Each successful selector increments `updateNonce`, so a pair advances it twice.

```solidity
uint256 epoch = account.updateNonce();
bytes memory keys = BootloaderCalls.signers(next, proofs);
bytes memory code = abi.encodeCall(Bootloader.updateImplementation, (destination, init));
bytes memory signersOnly = BootloaderCalls.single(epoch, keys);
bytes memory implementationOnly = BootloaderCalls.single(epoch, code);
bytes memory both = BootloaderCalls.pair(epoch, keys, destination, init);
```

For each fresh reusable key, provide a raw signature over `keyProofHash(keccak256(abi.encode(next)), index)`. The helper appends `abi.encode(bytes[] proofs)` to the ordinary `updateSigners` calldata. Each retained key and each new one-time key has an empty entry. Omit the suffix if no proof is required. Never ask an undisclosed one-time successor to sign. The wallet must verify its derivation independently. An implementation-only update is rejected while a one-time credential is active.

### ERC-4337

First use sets `initCode = factoryAddress || abi.encodeCall(factory.createAccount, (S0))`. For a validation-time update, `op.callData` is the optional application encoded for the **resulting implementation**. Set it to exactly `0x` for update-only operations. An encoded empty batch still requests execution.

```text
state        = keccak256(abi.encode(currentImplementation, updateNonce, currentSigners))
execution    = abi.encodeCall(executeUpdates, (updateNonce, orderedUpdates))
op.signature = "BL01" || uint32_be(execution.length) || execution || currentSignerBundle
```

[EntryPoint v0.9](https://github.com/eth-infinitism/account-abstraction/tree/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410) omits the account signature from `userOpHash`. Every current signer signs `validationUpdateHash(entryPoint.getUserOpHash(op), execution)`, binding the complete operation and the exact update bytes. Use [BootloaderCalls.validationSignature](src/BootloaderCalls.sol) for the envelope. Each Bootloader digest uses EIP-712 name `Bootloader`, version `1`, the chain ID and the proxy address. The [type strings](src/Bootloader.sol) and [key-proof type](src/LeanAuth.sol) distinguish the routes. The persistent epoch prevents stale approvals from reviving after a previous configuration is restored.

Only the trusted EntryPoint can call `validateUserOp`. Bootloader checks the current authority, applies mandatory changes and returns without dispatching the application. EntryPoint consumes its independent nonce. After the full validation loop it sends the original application bytes to the proxy. Bootloader reserves the two update selectors, `executeUpdates` and [`executeUserOp`](https://eips.ethereum.org/EIPS/eip-4337), which would cause EntryPoint to rewrite the calldata.

The execution-phase alternative places `executeUpdates` or a Bootloader batch in `op.callData` and uses framed signatures over `executionHash(userOpHash)`. This route is for reusable keys only. **Consuming or introducing a one-time key under ERC-4337 requires validation.** A self-call inside a reverting batch cannot provide persistence.

### ERC-7821 and signed execution

`execute(bytes32 mode,bytes executionData)` (selector `0xe9ae5c53`) requires the trusted EntryPoint and the pending operation’s exact calldata. `supportsExecutionMode` reports only the first mode below.

| Mode prefix with all remaining bytes zero | Bootloader support |
| --- | --- |
| `0x01` | Atomic `abi.encode(Call[])` with `Call = (address target,uint256 value,bytes data)` |
| `0x01000000000078210001` | Unsupported optional opData |
| `0x01000000000078210002` | Unsupported nested batches |

A batch must be nonempty and canonically encoded. Zero and proxy targets are forbidden. The first failed call bubbles its revert data and rolls back all earlier calls in the batch. Mandatory updates always stay outside it.

[ISignedERC7821](src/Bootloader.sol) is a local extension. `executeWithSignature(bytes32 mode,bytes executionData,uint256 deadline,bytes signature)` (selector `0x40fab294`) uses exactly the same basic mode and payload. A relayer supplies the N-of-N bundle over `signedExecutionHash(mode, executionData, deadline)`. This binds the current authority, mode, payload, persistent `executionNonce()` and deadline. Only reusable signers may authorize this standalone batch. The nonce advances before the calls and rolls back with a failed batch. It is independent of `updateNonce()`.

## Wallet examples

Run `./script/check-wallet.sh` for the complete [ethers demo](examples/local.mjs). It builds the contracts, checks the vectors, deploys on a disposable local Anvil instance and runs the following sequence. It uses the pinned EntryPoint constructor and local RPC setup at the canonical address. No external bundler or funded account is needed.

[`rotation` in wallet.mjs](examples/wallet.mjs) implements the full wire format for a single reusable secp256k1 signer. It checks the initial address or live authority, signs the successor proof, builds the update and optional batch, obtains `userOpHash`, signs the typed approval, and returns a `PackedUserOperation`. It signs digests directly with no personal-message prefix. It checks its local typed hashes against the proxy getters once deployed. The gas and fee fields are test inputs.

### First-use rotation with a payment

The [local setup](examples/local.mjs) provides ethers contracts `factory`, `boot` and `ep` connected to the funded local `relay`, plus fresh wallets `alice`, `bob`, `carol` and `recipient`.

```js
import { rotation, signedBatch } from "./examples/wallet.mjs";
import { parseEther } from "ethers";

const initial = [[await boot.ecdsaVerifier(), alice.address]];
const sender = await factory["getAddress((address,bytes)[])"](initial);
const account = boot.attach(sender);
await (await relay.sendTransaction({ to: sender, value: parseEther("1") })).wait();

const calls = [{ target: recipient.address, value: 1n, data: "0x" }];
const first = await rotation(account, factory, ep, alice, bob, calls);
await (await ep.handleOps([first], relay.address, { gasLimit: 4_000_000 })).wait();
```

The factory creates the proxy, Alice authorizes rotation to Bob, and EntryPoint dispatches the payment. Read `UserOperationEvent.success` and the current signers before building the next operation. A successful outer receipt alone does not establish payment success.

### Update only, then a separately signed batch

```js
const second = await rotation(account, factory, ep, bob, carol);
if (second.callData !== "0x") throw Error("Expected no execution");
await (await ep.handleOps([second], relay.address, { gasLimit: 4_000_000 })).wait();

// After checking the new signer, Carol authorizes a separate ERC-7821 payment.
const deadline = BigInt((await ep.runner.provider.getBlock("latest")).timestamp) + 300n;
await (await signedBatch(account, carol, calls, deadline)).wait();
```

The demo checks both EntryPoint events, signer changes, recipient balance, the unchanged address and all three nonces. [Execution.t.sol](test/Execution.t.sol) independently constructs the mode words, selector and signed digest.

## Implementation handoffs

A generic destination must have code and return the [ERC-1967 implementation slot](https://eips.ethereum.org/EIPS/eip-1967#logic-contract-address) from [ERC-1822](https://eips.ethereum.org/EIPS/eip-1822) `proxiableUUID()`. It must differ from the proxy and current implementation. Bootloader writes the slot, delegatecalls the exact signed initializer when present, then checks the final implementation, epoch and signer commitment. By default the target must stay installed and preserve the list. [GenericUpgrade.t.sol](test/GenericUpgrade.t.sol) exercises a destination with a custom ABI and no signer getters.

A destination can opt into [`IBootloaderHandoff`](src/Signer.sol) via ERC-165. Its read-only `previewHandoff(active, paired, initData)` can impose stricter setup and specify the expected final implementation and signer hash. This lets the wallet select a fixed compatibility installer without putting wallet-specific rules in Bootloader.

**Approving an implementation grants it full access to the proxy.** Check its deployed code, authority policy, required proofs and signed application calldata. A matching UUID alone establishes no policy guarantee. Empty setup is safe only if the destination can already operate. The initializer must revert on invalid configuration. Setup requiring optional application calls is unsupported during ERC-4337 validation. A generic UUPS upgrade cannot identify every incompatible destination or enforce future behavior.

### Lean

The [pinned Lean interface](https://github.com/ethereum/lean-account/blob/9b9fda777ffcbdd70bfe8a6920f2debe82c12895/src/IVerifier.sol) has the same `verify` selector but returns `bool` and requires `isKey`. The reviewed upstream heads also use this ABI. The factory and Bootloader never import LeanAccount or deploy its boolean adapters. The pinned implementation is compiled separately as a [reproducible creation-code fixture](test/fixtures/LeanAccount.json).

**Use [LeanHandoff](src/handoffs/LeanHandoff.sol) as the signed target.** A direct upgrade to the raw boolean-only implementation with native signer addresses is unsupported and can make the account unusable. Bootloader cannot distinguish that raw address from another ordinary UUPS contract.

```solidity
address finalCode = installer.implementation();
bytes memory init = abi.encodeCall(LeanHandoff.acceptSigners, finalCode);
bytes memory change = abi.encodeCall(Bootloader.updateImplementation, (address(installer), init));
LeanHandoff.LegacySigner[] memory expected = installer.mappedSigners(activeAfterRotation);
```

The signed installer and final address bind an immutable mapping from the native reusable ECDSA and leanSPHINCS verifiers to their pinned boolean equivalents. The installer checks the destination EntryPoint, asks Lean to check the mapped list, rewrites only verifier addresses in the shared array and installs the unmodified destination. Keys, order and N-of-N policy are preserved. Unsupported or remaining one-time credentials revert the transition. A one-time authority can first rotate to supported reusable keys in the same pair. Read `signers()` on the proxy after the switch and compare it to `mappedSigners`.

Encode the migration application as Lean’s `execute(address,uint256,bytes)` or `executeBatch(Call[])`. **Subsequent Lean operations** use each effective signer’s framed raw signature over `entryPoint.getUserOpHash(op)` without a Bootloader wrapper. [EndToEnd.t.sol](test/EndToEnd.t.sol) proves that a fresh hybrid operation needs both signatures after a failed migration application. Future Lean key additions follow its own `addSignerHash` and `isKey` rules. A native upstream revision with compatible storage and policy could remove the installer dependency.

### Bunker

Both [Bunker handoffs](src/handoffs/BunkerHandoffs.sol) inherit their pinned implementations. They require a pair with fresh one-time ECDSA keys and an exact matching initializer. Every old signer authorizes the switch. **With multiple new keys the policy changes from N-of-N to any-of, dropping any previous PQ requirement.** Wallets should display this change explicitly.

| Destination | Signed setup and migration application | Next independently signed operation |
| --- | --- | --- |
| [LeektBunkerHandoff](https://github.com/leekt/BunkerAccount/tree/9d0fc019f67894c7b1d5c9f72e83bbba17116665) | `initialize(key0,key1)` with one or two keys in order. Use zero in the second slot when unused. Send a basic ERC-7821 batch or empty calldata. | Set `nonce = uint256(uint160(signingKey)) << 64`. Sign `userOpHash` directly with that key, raw 65 bytes. Use its legacy `execute(BATCH_OPDATA_MODE, abi.encode(calls, nextKey20))` for rotation. |
| [YoavBunkerHandoff](https://github.com/yoavw/bunker_mode_account/tree/5a74bbea54e0e26a94560944faceb63568421fc3) | `initialize(address[])` with the nonempty ordered keys. Send `rotateAndExecute(installedKey,calls)` or empty calldata. This first execution ignores the key argument. | Use `rotateAndExecute(freshKey,calls)` and a raw 65-byte signature over `userOpHash` from one active key. Its own validation performs the rotation. |

The migration application runs on approval by the old authority. It skips destination validation. Only later leekt operations use the pinned legacy value `0x01000000000078210002…` for rotation. This conflicts with the standard nested-batch meaning. Bootloader advertises neither optional mode. [Persistence.t.sol](test/Persistence.t.sol) covers both destinations’ next rotations. [Handoffs.t.sol](test/Handoffs.t.sol) covers failed mappings and initializer mismatches.

For leekt, check every incoming key’s EntryPoint sequence is zero and that the migration uses a different nonce lane [before signing](test/UpdateAuthorization.t.sol). Another operation can consume the sequence before inclusion. Bootloader avoids calling `EntryPoint.getNonce` in validation because of [ERC-7562 OP-054](https://eips.ethereum.org/EIPS/eip-7562). The pinned destinations do not enforce Bootloader’s retired-key map. Their own rules apply after handoff. Subsequent Bunker rotations leave the Lean-format array stale.

## Bundles and rollback

| Situation | Result |
| --- | --- |
| Validation update, then application revert or application out of gas with adequate outer gas | EntryPoint reports failed execution. If the transaction settles, the requested writes, retirement, update epoch and EntryPoint nonce persist. |
| Invalid approval, failed key proof or failed mandatory initializer | No partial writes or optional action. Validation failure aborts the bundle. A direct caller can catch a reverted account call. |
| Reusable execution-phase update fails | Account writes roll back. EntryPoint can still consume its nonce and charge fees. |
| Standalone signed ERC-7821 batch fails | All batch calls and the signed execution nonce roll back. |
| Bounded optional action fails | `ApplicationResult(...,false)` records failure and the account returns false. The mandatory update survives if the caller settles. |
| Later validation, manager after-hook or outer transaction reverts | All state changes in the reverted transaction unwind, including consumed authorizations. |

EntryPoint validates the whole bundle first. Bootloader allows one pending nonempty dispatch per account. A pending call blocks further validations and updates under Bootloader. Empty calldata leaves no pending call, allowing a later operation to validate against the new policy. A reverting dispatch can restore the transient marker until transaction end. The epoch and retirement map provide durable replay protection.

For cooperating implementations, `keccak256("bootloader.storage.PendingExecution")` holds `keccak256(abi.encode(intendedImplementation, userOpHash, keccak256(callData)))` in transient storage. Bootloader checks its own code address, EntryPoint’s current operation hash, a per-operation authorization marker and the exact calldata. It rechecks its batch rules on receipt from another implementation. The pinned destination accounts do not switch code during validation. Any future account that can do so must honor pending operations and check its execution context. [Boundary.t.sol](test/Boundary.t.sol) tests both validation orders.

## Direct updates and ERC-7710

- `executeWithSignature(bytes execution,uint256 deadline,bytes signatures)` (selector `0xcef7a081`) uses `signedUpdateHash(execution,deadline)`. The counterfactual `createAndMigrate` route signs for the predicted proxy with `state = keccak256(abi.encode(bootloader, uint256(0), S0))`. See [Bootloader.t.sol](test/Bootloader.t.sol).
- `executeWithAction` uses `tryHash` to bind the mandatory update, executor, redeemer, target, value, gas limit, data and deadline. For a direct request bind the relayer as executor and redeemer. The account forwards bounded gas without copying return data. Insufficient outer gas, invalid authorization and failed setup remain fatal. An authenticated self-call can use `updateAndTry`.
- The [ERC-7710 manager](src/UpdateManager.sol) accepts `redeemDelegations` with ERC-7579 single TRY mode. A context encodes one `Permission` and the associated execution is `target[20] || value[32] || data`. Sign for the manager and actual redeemer. Use **one redemption** for the update and isolated action. A second failed redemption or an after-hook can revert the entire transaction. This is a narrow stateful example. Third-party delegation managers are unverified.

## First use with Frames

The [pinned EIP-8141 draft](https://github.com/ethereum/EIPs/blob/7dbd3287/EIPS/eip-8141.md#example-1b-simple-account-deployment) allows deployment before verification. The same factory and verification helpers exist on every supported chain. Frames use requires draft protocol support.

1. Set the sender to `getAddress(S0)`. Provide a PROOF frame for every initial signer over the transaction signature hash.
2. A DEFAULT frame from `0xaa` calls `factory.createAccount(S0)`. Omit this for a deployed account.
3. A static VERIFY frame calls `verifyFrame()`. [FrameLogic](src/FrameLogic.sol) requires all current claims and approves the allowed scope. Both native ECDSA identities use `0x81a1` with the address in a word. leanSPHINCS uses the pinned proof contract and `keccak256(rawKey)`. Other verifiers may expose `frameClaim(bytes)`. An unresolved or missing claim rejects verification. Claim resolution is separate from ERC-7913 verification.
4. One final SENDER frame targets the account itself. Use either update selector, `executeUpdates` or `updateAndTry` with a bounded action. A failed mandatory update prevents the application. A failed SENDER call rolls back that call, while deployment and verification may survive. Failed VERIFY invalidates the transaction.

[First use](test/Frames.t.sol) and [failure handling](test/FrameUpdates.t.sol) use real proofs with modeled draft instructions and protocol callers, without EntryPoint or a bundler. Live client support, transaction encoding, fee handling and network admission remain unverified.

## Reproduce

Use Foundry, Solidity 0.8.28, the Cancun EVM and the checked-in [compiler settings](foundry.toml). The standalone review archive includes the source files needed for these commands. Skip the three Git commands in that archive.

```sh
git submodule update --init lib/lean-account lib/bunker lib/leekt-bunker lib/oz-bunker
git -C lib/lean-account submodule update --init
git -C lib/bunker submodule update --init contracts/lib/openzeppelin-contracts
forge fmt --check
forge test -vv
forge build --sizes
./script/check-lean.sh
./script/check-wallet.sh
```

[check-lean.sh](script/check-lean.sh) uses jq, Forge and Cast to compile the untouched pinned source separately with this project’s profile and compare its creation bytecode with the fixture. The expected hash is `0xbb5d8976cd27cc7d51051654062c1a5b60bdb6505747b5725f7822aed93fcf6b`. Regenerate intentionally with `--write`. [check-wallet.sh](script/check-wallet.sh) installs ethers 6.16.0 into a temporary directory using npm. It needs Node.js, a cached Solidity compiler and Foundry including Anvil. It compares the JSON vectors before exercising the wallet.

## Source reuse and verification

The reference pin is [leekt/BunkerAccount at 9d0fc01](https://github.com/leekt/BunkerAccount/tree/9d0fc019f67894c7b1d5c9f72e83bbba17116665). The submodule pins the source used for this prototype.

| Upstream functions | Reuse |
| --- | --- |
| [`BunkerAccount._validatePrimaryUserOp`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/BunkerAccount.sol#L114) | Adapted parse, authenticate, verify and commit sequence in `Bootloader._validate`. Bootloader writes the actual proxy slot and uses all current signers. |
| [`MigrationValidator.validateUserOp`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/modules/MigrationValidator.sol#L176), `setSigner`, `isSignerUsed` | Adapted persistent used-signer checks in `LeanAuth._replace` and `isRetired`. The proxy scopes the mapping. |
| [`AccountBase._validateUserOp`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/AccountBase.sol#L128), `updatePostBunkerSigner`, `execute` | Adapted per-operation validation and dispatch guard in `_validate`, `_consumeExecution` and `execute`. |
| [`BatchExecutionLib.hasExecuteSelector`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/lib/BatchExecutionLib.sol#L10), `executeBatchCalldata` | Imported directly by Bootloader. Only the inherited leekt Bunker logic uses `parseBatchOpData` and `executeBatchOpDataCalldata` for its legacy payload. |
| [`TransientAuthLib.mark`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/lib/TransientAuthLib.sol#L20), `isAuthorized`, `currentUserOpHash` | Imported directly. |
| [`BunkerAccountEntryPointTest._handleTwo`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/test/BunkerAccountEntryPoint.t.sol#L241), `test_executionRevertRetainsRotation_andBundleRevertRollsBack`, `test_modifiedNextAuthOrCallDataInvalidatesSignature`, `test_bundleRollbackUndoesTerminalMigration`, `test_updatePostBunkerSignerBlockedForBundledBunkerRotation`, `test_postBunkerUpdateAllowedInSubsequentOpAfterDedicatedMigration` | Ported scenarios in [Persistence](test/Persistence.t.sol), [Boundary](test/Boundary.t.sol) and [Authorization](test/UpdateAuthorization.t.sol). Bootloader rejects unsafe mixed bundles during validation. |

The native [secp256k1 verifier](src/Verifiers.sol) uses OpenZeppelin’s `ECDSA.tryRecoverCalldata`. The PQ verifier calls the pinned [`LeanSphincs.verify`](https://github.com/ethereum/lean-sphincs/blob/79f5ff35279a9925965e460dd00649b293465926/evm/src/LeanSphincs.sol). [FrameLogic](src/FrameLogic.sol) adapts `LeanFrameAccount.frameClaim`, `_requireClaims` and `verifyFrame` with the pinned [FrameCode](https://github.com/ethereum/lean-account/blob/9b9fda777ffcbdd70bfe8a6920f2debe82c12895/src/frame/FrameCode.sol) helpers. The [test model](test/FrameModel.sol) adapts the upstream protocol and secp256k1 verifier models without importing its account harness.

[BootSetup](test/BootSetup.sol) deploys the real [EntryPoint v0.9.0](https://github.com/eth-infinitism/account-abstraction/tree/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410) using its constructor at the canonical address. Tests run local `handleOps` and decode `UserOperationEvent`. The isolated marker unit tests substitute the current-hash getter. No public bundler, ERC-7562 trace checker or live network was used. The test fixture uses generous verification gas, especially for PQ signatures. On each chain, verify the code at the fixed EntryPoint address and the deployed verifier contracts before use. Test success does not establish public mempool eligibility, production gas limits or deployed bytecode equivalence.
