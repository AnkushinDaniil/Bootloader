# Bootloader · a portable account address for Ethereum

**ERC discussion draft · 15 December 2026 · unaudited research code**

Given the same ordered initial signer configuration, a wallet should derive the same address on every supported chain **before choosing a wallet implementation or an AA transport**. A user can start with a post-quantum key alone. Neither an EOA key nor a bundler is required for the modeled Frames path.

The address is shared. Authority evolves independently on each chain.

The [Bootloader](src/Bootloader.sol) accepts an authorized UUPS implementation address and exact setup bytes. **Adding another wallet requires no Bootloader code change, registration or factory deployment.** The wallet can be written after the user has received funds.

For ERC-4337 validation updates and isolated actions, **if the application fails and the outer transaction settles, the update and consumed authorization persist.** A failed mandatory update prevents application execution. Reverting the enclosing transaction unwinds everything.

[Derivation](#address-derivation) · [Updates](#separate-updates-and-credential-rules) · [ERC-4337](#erc-4337) · [Failure semantics](#bundles-and-rollback) · [Frames](#first-use-with-frames) · [Tests](#reproduce) · [Source reuse](#source-reuse-and-verification)

## Address derivation

[Deploy.s.sol](script/Deploy.s.sol) deploys the [factory](src/BootloaderFactory.sol) with the deterministic deployer and zero salt on every chain. The factory takes no constructor arguments. It creates the common verification helpers and Bootloader in a fixed order. Each user gets an ERC-1967 proxy pointing directly at Bootloader, starting at update nonce zero. The optional ERC-7710 manager is deployed separately.

Let `S0` be a nonempty ordered array of `(address verifier, bytes key)`. Identity includes verifier addresses, exact key bytes and order. A different order or verifier creates a different identity. The factory has no owner or per-user implementation setting.

```text
init       = abi.encodeCall(Bootloader.initialize, (S0))
creation   = ERC1967Proxy.creationCode || abi.encode(bootloader, init)
account    = last20(keccak256(0xff || factory || bytes32(0) || keccak256(creation)))
```

`getAddress(S0)` computes this even if a verifier is unavailable. Deployment checks key formats and uniqueness. The chosen destination, transport, chain ID and subsequent signer list are absent from the per-account inputs. Chain ID **does** enter authorization. Cross-chain equality assumes the same deployment recipe and verifier semantics. The factory creation bytecode includes Bootloader and the verification helpers. Changing that bytecode changes the deterministic factory address. This build keeps the derivation formula and updates the prototype vector. A future ERC should publish frozen creation bytecode and test vectors.

### Prototype vector

These are local test values for this build, with no claim of public deployment. [Identity.t.sol](test/Identity.t.sol) checks the address on two chain IDs, one without EntryPoint.

| Input or result | Value |
| --- | --- |
| Deterministic deployer | `0x4e59b44847b379578588920cA78FbF26c0B4956C` |
| Factory init code hash | `0x3833af6ec2c78511e4b84e46827b7e45ff2b6e59c4c3eb02699d2e6f00148cb1` |
| Factory | `0x27C37cCd71B618cc3865f85bE355e84691dDA595` |
| Bootloader | `0x7d6b9a6CFEB94E23a73cf609801DE8D722Ad99Df` |
| Single leanSPHINCS verifier | `0xa2e7B9E4d9340d71a87815F9aBB23E9C66CEe546` |
| Key for address calculation only | 36 repetitions of byte `0x11` |
| Expected account | `0xCE1084C800Cd98c2362ba5c25652E92AD98b6575` |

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

For persistence, put only the optional application in `userOp.callData` using the **destination** ABI. Use zero bytes for no application. An encoded empty batch causes dispatch. Bootloader rejects empty batches in its own executor. The account parses the following versioned bytes in `userOp.signature`.

```text
"BL01" || uint32_be(execution.length) || execution || currentSignerBundle
execution = abi.encodeCall(executeUpdates, (epoch, orderedUpdates))
state = keccak256(abi.encode(currentImplementation, epoch, currentSigners))
```

Use `validationUpdateHash(entryPoint.getUserOpHash(op), execution)` and [BootloaderCalls.validationSignature](src/BootloaderCalls.sol). The EntryPoint hash excludes the signature envelope. Every current signer signs a digest covering that hash and the exact execution bytes. EIP-712 uses name `Bootloader`, version `1`, current chain ID and proxy address. See the [exact type strings](src/Bootloader.sol) and [key-proof type](src/LeanAuth.sol).

During validation the trusted v0.9 EntryPoint calls the proxy. Bootloader checks the current signatures and applies the signed changes. It never dispatches the optional application during validation. If Bootloader stays active, it checks its own ERC-7821 batch. After a switch, it leaves the application bytes opaque and reserves four top-level selectors. The two updates and `executeUpdates` cannot repeat the transition. [ERC-4337’s `executeUserOp`](https://eips.ethereum.org/EIPS/eip-4337) would cause EntryPoint to rewrite the calldata. After validating the bundle, EntryPoint dispatches the original application bytes to the proxy, which now runs the selected code.

For a standalone execution-phase update, place the encoded `executeUpdates` in `callData` and use Lean-framed signatures over `executionHash(userOpHash)` with reusable authorities. An application batch can also be the entire payload. Never rely on a self-call inside a reverting application batch to preserve an update. One-time authority and introducing one-time keys require the validation route in ERC-4337. A failed execution-phase update can consume EntryPoint's nonce and fees while leaving the account epoch unchanged.

### What an implementation needs

The only target interface Bootloader queries is [ERC-1822](https://eips.ethereum.org/EIPS/eip-1822) `proxiableUUID()`. The returned value must be the [ERC-1967 implementation slot](https://eips.ethereum.org/EIPS/eip-1967#logic-contract-address), as in OpenZeppelin UUPS. The target must have code and differ from the proxy and current implementation. Bootloader writes that slot, delegatecalls the exact signed initializer if supplied, then checks the implementation, epoch and ordered Lean signer storage. A revert or mismatch cancels the whole transition.

**Signers are authorizing code with full access to the proxy.** A matching slot cannot establish initialization safety, signer policy or future upgradeability. Before signing, the wallet must check the code at the destination, its authorization policy, the complete setup and the follow-up. Empty setup means the destination can already use the account. Omitting required setup can leave an account uninitialized. The initializer must check its own proofs and reject invalid configuration by reverting. Only mandatory, validation-compatible setup is supported during ERC-4337 validation. Code that needs to run application calls during setup is unsupported on this path. Bootloader has no way to classify arbitrary delegatecall effects.

### Integration examples

These are [integration tests](test/Persistence.t.sol), with no on-chain list of destinations. [GenericUpgrade.t.sol](test/GenericUpgrade.t.sol) also demonstrates an independent UUPS contract with no signer getters and a custom application ABI.

| Account | Setup chosen by the signing wallet | Follow-up in the same operation |
| --- | --- | --- |
| Bootloader | Retain current code or switch to compatible code sharing the epoch and retirement storage. | ERC-7821 `execute` with a nonempty batch, optionally encoded with empty opData |
| [LeanAccount](https://github.com/ethereum/lean-account/tree/9b9fda777ffcbdd70bfe8a6920f2debe82c12895) | No initializer. The existing Lean list must contain only reusable keys. | `execute(address,uint256,bytes)` or `executeBatch(Call[])` |
| [leekt/BunkerAccount](https://github.com/leekt/BunkerAccount/tree/9d0fc019f67894c7b1d5c9f72e83bbba17116665) | Pair fresh one-time keys with `initialize(address,address)`. Use zero for an unused second key. | ERC-7821 `execute` in batch mode |
| [Yoav’s SimpleBunkerModeAccount](https://github.com/yoavw/bunker_mode_account/tree/5a74bbea54e0e26a94560944faceb63568421fc3) | Pair fresh one-time keys with `initialize(address[])`. | `rotateAndExecute(address,Call[])` with an installed key in the ignored first argument |

The wallet must match the Bunker initializer to the exact new signer list. **Choosing either Bunker explicitly changes authority to independently rotating ECDSA keys.** Multiple keys allow any one to act and drop any prior PQ requirement. Every pre-switch signer still approves the pair. The first follow-up uses that approval and skips destination validation. Both Bunkers are tested through their next rotation. The pinned Lean and Bunker implementations do not enforce Bootloader’s spent-key history. Bunker rotations leave the Lean list stale. Future code must cooperate to retain epoch and retirement semantics.

**The leekt account requires a fresh nonce key.** Before signing, the [wallet example](test/UpdateAuthorization.t.sol) checks that each incoming key has sequence zero and the switch itself uses a different nonce key. Another operation can consume that sequence before inclusion. Bootloader never queries `EntryPoint.getNonce` during validation, avoiding that particular [ERC-7562 OP-054](https://eips.ethereum.org/EIPS/eip-7562) restriction. A destination that needs an atomic freshness check must provide one compatible with its transport. Public mempool acceptance remains unverified.

### Bundles and rollback

| Situation | Result |
| --- | --- |
| Signed validation update followed by a reverting or gas-exhausting application | EntryPoint reports unsuccessful execution. If the bundle settles, the requested changes, retirement, account epoch and EntryPoint nonce persist. |
| Mandatory update fails | No partial update or optional action. A validation revert aborts the bundle. A standalone caller may catch a reverted account call. |
| Later operation fails validation, manager hook reverts or outer transaction otherwise reverts | All changes in the reverted transaction roll back, including consumed authorizations. |
| Direct signed or SENDER action reverts within its gas budget | The account emits `ApplicationResult(...,false)` and returns false. A caller that subsequently reverts undoes the update. |

EntryPoint validates the entire bundle before execution. Bootloader permits at most one pending nonempty dispatch per account. A pending call blocks another validation or update under Bootloader. An update with empty calldata leaves no pending call, so the next operation can validate against the new policy. If a reverting execution restores a marker, it expires at transaction end. The transient marker never replaces the durable epoch or spent keys.

For implementations that cooperate with this guard, the proxy’s transient slot `keccak256("bootloader.storage.PendingExecution")` holds `keccak256(abi.encode(intendedImplementation, userOpHash, keccak256(callData)))`. Bootloader checks its own code address, EntryPoint’s `getCurrentUserOpHash()` and the exact calldata before consuming the marker. As the receiving implementation it checks its own batch rules again, since the preceding implementation treated the application bytes as opaque.

The new implementation receives the original calldata. The two pinned Bunkers and Lean do not switch implementations during validation. A future destination supporting validation-time switching must honor the pending guard before switching and check the intended execution context. Bootloader cannot force arbitrary replacement code to cooperate. Bootloader rejects self-targets in its own batches and isolated actions. The destination enforces its own application rules.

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

The reference pin is [leekt/BunkerAccount at 9d0fc01](https://github.com/leekt/BunkerAccount/tree/9d0fc019f67894c7b1d5c9f72e83bbba17116665). The submodule pins the source used for this prototype.

| Upstream functions | Reuse |
| --- | --- |
| [`BunkerAccount._validatePrimaryUserOp`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/BunkerAccount.sol#L114) | Adapted parse, authenticate, verify and commit sequence in `Bootloader._validate`. Bootloader writes the actual proxy slot and uses all current signers. |
| [`MigrationValidator.validateUserOp`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/modules/MigrationValidator.sol#L176), `setSigner`, `isSignerUsed` | Adapted persistent used-signer checks in `LeanAuth._replace` and `isRetired`. The proxy scopes the mapping. |
| [`AccountBase._validateUserOp`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/AccountBase.sol#L128), `updatePostBunkerSigner`, `execute` | Adapted per-operation validation and dispatch guard in `_validate`, `_consumeExecution` and `execute`. |
| [`BatchExecutionLib.hasExecuteSelector`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/lib/BatchExecutionLib.sol#L10), `parseBatchOpData`, `executeBatchCalldata`, `executeBatchOpDataCalldata` | Imported directly. Bootloader also checks canonical nested ABI and keeps updates outside the calls. |
| [`TransientAuthLib.mark`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/lib/TransientAuthLib.sol#L20), `isAuthorized`, `currentUserOpHash` | Imported directly. |
| [`BunkerAccountEntryPointTest._handleTwo`](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/test/BunkerAccountEntryPoint.t.sol#L241), `test_executionRevertRetainsRotation_andBundleRevertRollsBack`, `test_modifiedNextAuthOrCallDataInvalidatesSignature`, `test_bundleRollbackUndoesTerminalMigration`, `test_updatePostBunkerSignerBlockedForBundledBunkerRotation`, `test_postBunkerUpdateAllowedInSubsequentOpAfterDedicatedMigration` | Ported scenarios in [Persistence](test/Persistence.t.sol), [Boundary](test/Boundary.t.sol) and [Authorization](test/UpdateAuthorization.t.sol). Bootloader rejects unsafe mixed bundles during validation. |

[BootSetup](test/BootSetup.sol) deploys the real [EntryPoint v0.9.0](https://github.com/eth-infinitism/account-abstraction/tree/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410) using its constructor at the canonical address. Tests run local `handleOps` and decode `UserOperationEvent`. The isolated marker unit tests substitute the current-hash getter. No public bundler, ERC-7562 trace checker or live network was used. The test fixture uses generous verification gas, especially for PQ signatures. On each chain, verify the code at the fixed EntryPoint address and the deployed verifier contracts before use. Test success does not establish public mempool eligibility, production gas limits or deployed bytecode equivalence.
