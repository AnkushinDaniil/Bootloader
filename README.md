# Bootloader · a portable account address for Ethereum

**ERC discussion draft · 15 December 2026 · unaudited research code**

Given the same ordered initial signer configuration, a wallet should derive the same address on every supported chain **before choosing a wallet implementation or an AA transport**. A user can start with a post-quantum key alone. Neither an EOA key nor a bundler is required for the modeled Frames path.

The address is shared. Authority evolves independently on each chain.

The [Bootloader](src/Bootloader.sol) commits authorized signer and code changes before dispatching optional application calls. **If the application fails and the outer transaction settles, the updates and consumed authorization persist.** A failed mandatory update prevents application execution. Reverting the enclosing transaction unwinds everything.

[Derivation](#address-derivation) · [Updates](#separate-updates-and-credential-rules) · [ERC-4337](#erc-4337) · [Failure semantics](#bundles-and-rollback) · [Frames](#first-use-with-frames) · [Tests](#reproduce) · [Source reuse](#source-reuse-and-verification)

## Address derivation

[Deploy.s.sol](script/Deploy.s.sol) deploys the same [destination registry](src/Destinations.sol) and [factory](src/BootloaderFactory.sol) with the deterministic deployer and zero salt on every chain. The registry address is the sole factory constructor argument. The factory creates the common verifiers and Bootloader in a fixed order. Each user gets an ERC-1967 proxy pointing directly at Bootloader, starting at update nonce zero.

Let `S0` be a nonempty ordered array of `(address verifier, bytes key)`. Identity includes verifier addresses, exact key bytes and order. A different order or verifier creates a different identity. The factory has no owner or per-user implementation setting.

```text
init       = abi.encodeCall(Bootloader.initialize, (S0))
creation   = ERC1967Proxy.creationCode || abi.encode(bootloader, init)
account    = last20(keccak256(0xff || factory || bytes32(0) || keccak256(creation)))
```

`getAddress(S0)` computes this even if a verifier is unavailable. Deployment checks key formats and uniqueness. The chosen destination, transport, chain ID and subsequent signer list are absent from the per-account inputs. Chain ID **does** enter authorization. Cross-chain equality assumes the same deployment recipe and verifier semantics. Compiling a different registry, factory or proxy can change the address. The derivation formula is unchanged, but this build has new bytecode and a new test vector. A future ERC should publish frozen creation bytecode and test vectors.

### Prototype vector

These are local test values for this build, with no claim of public deployment. [Identity.t.sol](test/Identity.t.sol) checks the address on two chain IDs, one without EntryPoint.

| Input or result | Value |
| --- | --- |
| Deterministic deployer | `0x4e59b44847b379578588920cA78FbF26c0B4956C` |
| Destination registry | `0x9883E3200DC78d5fe8697545d12d096805D8e9b7` |
| Factory init code hash including constructor argument | `0xf014375a9bcde057dcf91f954c7386717848a3d771ac1929996c521548201626` |
| Factory | `0xe8dAd1666271B6AB05b92Ee058546a99BF79ff80` |
| Bootloader | `0x4E40940BB2f4c42BBA195fc984C30A259AE41BB9` |
| Single leanSPHINCS verifier | `0x14ad29cBd069A752b878AD6596c30B7e05A1c22c` |
| Key for address calculation only | 36 repetitions of byte `0x11` |
| Expected account | `0x9b074b2a7DEB46bF7d35FD97B99e8Fc98aC4f319` |

### What rotation means on another chain

Suppose Alice derives an address from key A, deploys on chain X and replaces A with B. On X, B authorizes further Bootloader updates. The wallet must retain the **public** configuration A to rediscover the address. Recomputing from B yields a different account.

On chain Y, where this address remains undeployed, A still controls first use. B has no authority there. Anyone who obtains A can initialize and control the address on Y, including assets sent there before deployment. Losing A can strand those assets. Signatures bound to X cannot rotate Y. The same issue applies to chains where A remains active. A wallet should track deployment and rotation per chain, protect initial keys while still needed, and avoid funding addresses whose local authority is uncertain. Global revocation would require an additional trust or synchronization mechanism.

## Separate updates and credential rules

```solidity
function updateSigners(LeanAccount.Signer[] calldata next) external;
function updateImplementation(address next, bytes calldata initData) external;
```

Both selectors are self-only. An authenticated self-call can invoke either selector directly. [BootloaderCalls](src/BootloaderCalls.sol) encodes the same calls for the other routes.

- `updateSigners((address,bytes)[])` replaces the ordered Lean list. All current signers must authorize the transition. The bundle uses one big-endian uint16 length and raw signature per signer. The pinned Lean checks reject empty lists, duplicate entries and malformed keys. Identical 20-byte keys cannot appear twice under different verifiers.
- `updateImplementation(address,bytes)` takes the exact target and mandatory initializer bytes.
- `executeUpdates(uint256 nonce,bytes[] calls)` accepts one selector, or **signers first, implementation last**. It cannot contain application calls. One authorization covers both calls. Each successful transition increments the account epoch once, so a pair increments twice. Any failure, including an initializer revert after writing the implementation slot, unwinds both.
- A newly added reusable key proves possession by signing `keyProofHash(keccak256(abi.encode(next)), index)`. Use [BootloaderCalls.signers](src/BootloaderCalls.sol) to append `abi.encode(bytes[] proofs)` to the ordinary signer calldata without changing its selector. Proofs are raw verifier signatures in list order. Use empty entries for retained and one-time keys. Omit the suffix when no proof is required. Pass these exact bytes to `BootloaderCalls.single` or `BootloaderCalls.pair`.
- A one-time credential uses the deployment's specific `OneTimeVerifier` address and a Lean 20-byte ECDSA key. Each old one-time address is retired on replacement. Bootloader rejects reinstalling it, including through the reusable 20-byte verifier. An implementation-only change with an active one-time key is rejected. A new one-time key must stay undisclosed, so it supplies no proof. Wallets must verify fresh-key derivation and availability before signing.
- The permanent spent-address mapping is scoped by proxy at `bootloader.storage.RetiredECDSA`. Only the explicitly designated keys are marked. Reusable keys can be retained or restored. The monotonic epoch prevents an older signed request from becoming valid when the list returns to an earlier value.

An account nonce or spent-key registry only records committed state on this chain. It cannot detect key exposure through dropped operations, orphaned blocks, a different chain or off-chain signing. Use distinct one-time key streams and track exposures independently. The [initial authority on undeployed chains](README.md#what-rotation-means-on-another-chain) is unchanged.

### Encoding example

```solidity
// One authorization from all current signers, with the application kept separate.
uint256 epoch = account.updateNonce();
bytes memory keys = BootloaderCalls.signers(next, proofs);
bytes memory code = abi.encodeCall(Bootloader.updateImplementation, (destination, init));
bytes memory signersOnly = BootloaderCalls.single(epoch, keys);
bytes memory implementationOnly = BootloaderCalls.single(epoch, code);
bytes memory both = BootloaderCalls.pair(epoch, keys, destination, init);
```

## ERC-4337

For first use, set `initCode = factoryAddress || abi.encodeCall(factory.createAccount, (initialSigners))`. [EndToEnd.t.sol](test/EndToEnd.t.sol) exercises deployment, rotation of an initial one-time key and a failed application in a single UserOperation. [BootSetup.sol](test/BootSetup.sol) constructs the first digest independently, before the account exists.

For persistence, put the optional application in `userOp.callData` using the **destination** ABI. Use zero bytes for no application. Even an encoded empty batch causes dispatch, so Bootloader rejects it. The account parses the following versioned bytes in `userOp.signature`.

```text
"BL01" || uint32_be(execution.length) || execution || currentSignerBundle
execution = abi.encodeCall(executeUpdates, (epoch, orderedUpdates))
state = keccak256(abi.encode(currentImplementation, epoch, currentSigners))
```

Use `validationUpdateHash(entryPoint.getUserOpHash(op), execution)` and [BootloaderCalls.validationSignature](src/BootloaderCalls.sol). The EntryPoint hash excludes the signature envelope. Every current signer signs a digest covering that hash and the exact execution bytes. EIP-712 uses name `Bootloader`, version `1`, current chain ID and proxy address. See the [exact type strings](src/Bootloader.sol) and [key-proof type](src/LeanAuth.sol).

During validation the trusted v0.9 EntryPoint calls the proxy. Bootloader checks the current signatures, applies the signed updates, checks the destination and follow-up ABI, and returns validation data. No application executes in validation. A failure reverts the complete update. During execution EntryPoint sends only the original application calldata. The update cannot run a second time.

For a standalone execution-phase update, place the encoded `executeUpdates` in `callData` and use Lean-framed signatures over `executionHash(userOpHash)` with reusable authorities. An application batch can also be the entire payload. Never rely on a self-call inside a reverting application batch to preserve an update. One-time authority and introducing one-time keys require the validation route in ERC-4337. A failed execution-phase update can consume EntryPoint's nonce and fees while leaving the account epoch unchanged.

### Destination contract

[Destinations.sol](src/Destinations.sol) creates an immutable set of reviewed contracts. The prototype rejects other implementation targets and setup calls. This deliberately restricts upgrades on every Bootloader route. A UUID alone cannot make arbitrary delegatecalled code safe in validation.

| Destination | Required setup | Follow-up in the same operation |
| --- | --- | --- |
| Bootloader or identical runtime including immutable dependencies | No initializer. Shares retirement and counter storage. | ERC-7821 `execute` in batch mode, or batch with opData equal to ASCII `APP1` |
| [LeanAccount](https://github.com/ethereum/lean-account/tree/9b9fda777ffcbdd70bfe8a6920f2debe82c12895) | No initializer. Only reusable keys may remain. | `execute(address,uint256,bytes)` or `executeBatch(Call[])` |
| [leekt/BunkerAccount](https://github.com/leekt/BunkerAccount/tree/9d0fc019f67894c7b1d5c9f72e83bbba17116665) | Pair with a fresh one-time list and `initialize(address,address)`. One or two keys, unused second slot zero. | Same ERC-7821 batch as Bootloader |
| [Yoav's SimpleBunkerModeAccount](https://github.com/yoavw/bunker_mode_account/tree/5a74bbea54e0e26a94560944faceb63568421fc3) | Pair with a fresh one-time list and `initialize(address[])`. | `rotateAndExecute(address,Call[])` with an installed key in the ignored first argument |

Both Bunker initializers must match the exact new list. **Choosing either Bunker intentionally changes the destination to independent rotating ECDSA authority.** The pre-switch N-of-N policy still authorizes the full transition. The first follow-up runs under that authorization. It does not run destination validation or rotate the new keys. Subsequent operations use the real destination's nonce, signature and rotation rules. Both destinations are tested through their next rotation. Multiple new keys enable any one key to act and discard any previous PQ requirement. There is no generic return migration. Unmodified Lean and Bunker code cannot enforce Bootloader's spent registry, and Bunker rotations leave the Lean list stale.

**leekt nonce constraint.** That account accepts a primary signer only at sequence zero on the EntryPoint nonce key derived from its address. Bootloader checks each incoming lane with `getNonce` and rejects a migration that would consume an incoming lane itself. EntryPoint updates the operation nonce after account validation. This check needs a deployed v0.9 EntryPoint. It also means the leekt handoff during validation requires direct bundle submission or a permissive mempool. [ERC-7562 OP-054](https://eips.ethereum.org/EIPS/eip-7562#contract-creation) forbids this `getNonce` call in standard public validation. Signed and SENDER handoffs can perform it outside ERC-4337 validation.

### Bundles and rollback

| Situation | Result |
| --- | --- |
| Signed validation update followed by a reverting or gas-exhausting application | EntryPoint reports unsuccessful execution. If the bundle settles, the requested changes, retirement, account epoch and EntryPoint nonce persist. |
| Mandatory update fails | No partial update or optional action. A validation revert aborts the bundle. A standalone caller may catch a reverted account call. |
| Later operation fails validation, manager hook reverts or outer transaction otherwise reverts | All changes in the reverted transaction roll back, including consumed authorizations. |
| Direct signed or SENDER action reverts within its gas budget | The account emits `ApplicationResult(...,false)` and returns false. A caller that subsequently reverts undoes the update. |

EntryPoint validates the entire bundle before execution. Bootloader permits at most one pending nonempty dispatch per account. It binds calldata to the active UserOp hash in transient storage and verifies `getCurrentUserOpHash()` when Bootloader executes. A pending call blocks another validation or update under Bootloader. An update with empty calldata leaves no pending call, so the next operation can validate against the new policy. If a reverting execution restores a marker, it expires at transaction end. The transient marker never replaces the durable epoch or spent keys.

The new implementation receives the original calldata. The two pinned Bunkers and Lean do not switch implementations during validation. A future destination supporting validation-time switching must honor the pending guard before switching and check the intended execution context. Bootloader cannot force arbitrary replacement code to cooperate. Signers must review calldata against the destination's real ABI. Self-targeting application calls are rejected.

## Other routes

- For signed first use without a bundler, call `factory.deployWithSignature(initial, execution, deadline, signatures)`. The predicted proxy is the verifying contract. An invalid signature or update rolls back deployment.
- `executeWithSignature(execution, deadline, signatures)` keeps the standalone route. Use `signedUpdateHash`. For a bounded action use `executeWithAction` with signatures over `tryHash`. The `UpdateAndTry` type binds failure isolation, executor, redeemer, target, value, gas limit, data and deadline. The account forwards bounded gas without copying returndata. Insufficient outer gas, authorization errors and failed initializers remain fatal.
- The [ERC-7710 manager](src/UpdateManager.sol) accepts `redeemDelegations` with ERC-7579 single TRY mode. A context encodes one `Permission` and the corresponding execution is `target(20) || value(32) || data`. Sign for this manager and the actual redeemer. The update and its optional action belong to **one** permission. Another failed redemption or a reverting after-hook can unwind the entire transaction. Raw ERC-1271 requests return invalid and consume nothing. Tests cover this narrow manager. Interoperability with third-party managers is unverified.

## First use with Frames

The [pinned EIP-8141 draft](https://github.com/ethereum/EIPs/blob/7dbd3287/EIPS/eip-8141.md#example-1b-simple-account-deployment) allows deployment before verification. The same Bootloader contains a dormant verification path on every chain. Using it requires draft protocol support. The factory and verifiers must already exist.

1. Set the transaction sender to `getAddress(S0)`. Provide a PROOF frame for each initial key over the transaction signature hash.
2. A DEFAULT frame from the draft protocol address `0xaa` calls `factory.deployForFrame(S0)`. This only installs the fixed proxy and initial keys. Omit it for an existing account.
3. A VERIFY frame calls `verifyFrame()` on the proxy. The pinned Lean logic checks all current claims and approves the allowed scope. It writes no signer or implementation state.
4. A single final SENDER frame targets the proxy. Call an update or `executeUpdates` for mandatory changes alone. Use `updateAndTry(execution,action)` to isolate an optional action in the same frame. A failed update cannot then be followed by an unguarded SENDER call. Failure here rolls back that call. Deployment and successful verification can survive. A failed VERIFY invalidates the transaction.

No 4337 operation or bundler participates. [First-use tests](test/Frames.t.sol) and [failure tests](test/FrameUpdates.t.sol) use real ECDSA and leanSPHINCS proofs with an instruction model and simulated protocol callers. The model supplies the hash and approval context. It does not test network admission, transaction encoding, fee accounting or a live client.

## Reproduce

Use Foundry, Solidity 0.8.28 and Cancun. The standalone review archive includes the required source files. In that archive skip the three Git commands. From a Git checkout, fetch the pinned dependencies first.

```sh
git submodule update --init lib/lean-account lib/bunker lib/leekt-bunker lib/oz-bunker
git -C lib/lean-account submodule update --init
git -C lib/bunker submodule update --init contracts/lib/openzeppelin-contracts
forge fmt --check
forge test -vv
forge build --sizes
```

[Deploy.s.sol](script/Deploy.s.sol) reproduces the factory via the deterministic deployer. The script deploys shared code only. The high test gas limit accommodates the in-EVM test signer. It is unrelated to the on-chain verification cost.

## Source reuse and verification

The reference pin is [leekt/BunkerAccount at 9d0fc01](https://github.com/leekt/BunkerAccount/tree/9d0fc019f67894c7b1d5c9f72e83bbba17116665). The submodule pins the upstream main commit used for this prototype.

| Upstream functions | Reuse |
| --- | --- |
| [`BunkerAccount._validatePrimaryUserOp`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/BunkerAccount.sol#L114) | Adapted parse, authenticate, verify and commit sequence in `Bootloader._validate`. Bootloader writes the actual proxy slot and uses all current signers. |
| [`MigrationValidator.validateUserOp`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/modules/MigrationValidator.sol#L176), `setSigner`, `isSignerUsed` | Adapted persistent used-signer checks in `LeanAuth._replace` and `isRetired`. The proxy scopes the mapping. |
| [`AccountBase._validateUserOp`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/AccountBase.sol#L128), `updatePostBunkerSigner`, `execute` | Adapted per-operation validation and dispatch guard in `_validate`, `_consumeExecution` and `execute`. |
| [`BatchExecutionLib.hasExecuteSelector`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/lib/BatchExecutionLib.sol#L10), `parseBatchOpData`, `executeBatchCalldata`, `executeBatchOpDataCalldata` | Imported directly. Bootloader also checks canonical nested ABI and keeps updates outside the calls. |
| [`TransientAuthLib.mark`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/lib/TransientAuthLib.sol#L20), `isAuthorized`, `currentUserOpHash` | Imported directly. |
| [`BunkerAccountEntryPointTest._handleTwo`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/test/BunkerAccountEntryPoint.t.sol#L241), `test_executionRevertRetainsRotation_andBundleRevertRollsBack`, `test_modifiedNextAuthOrCallDataInvalidatesSignature`, `test_bundleRollbackUndoesTerminalMigration`, `test_updatePostBunkerSignerBlockedForBundledBunkerRotation`, `test_postBunkerUpdateAllowedInSubsequentOpAfterDedicatedMigration` | Ported scenarios in [Persistence](test/Persistence.t.sol), [Boundary](test/Boundary.t.sol) and [Authorization](test/UpdateAuthorization.t.sol). Bootloader rejects unsafe mixed bundles during validation. |

[BootSetup](test/BootSetup.sol) deploys the real [EntryPoint v0.9.0](https://github.com/eth-infinitism/account-abstraction/tree/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410) using its constructor at the canonical address. Tests run local `handleOps` and decode `UserOperationEvent`. The isolated marker unit tests substitute the current-hash getter. No public bundler, ERC-7562 trace checker or live network was used. The test fixture uses generous verification gas, especially for PQ signatures. On each chain, verify the code at the fixed EntryPoint address and the deployed verifier contracts before use. Test success does not establish public mempool eligibility, production gas limits or deployed bytecode equivalence.
