# Bootloader · a portable account address for Ethereum

**ERC discussion draft · 15 December 2026 · unaudited research code**

Given the same ordered initial signer configuration, a wallet should derive the same address on every supported chain **before choosing a wallet implementation or an AA transport**. A user can start with a post-quantum key alone. Neither an EOA key nor a bundler is required for the modeled Frames path.

The address is shared. Authority evolves independently on each chain.

[Address derivation](#address-derivation) · [Updates](#two-independent-updates) · [Authorization](#authorization-and-failure-semantics) · [Frames](#first-use-with-frames) · [Interoperability](#interoperability) · [Tests](#reproduce)

## Address derivation

The [factory](src/BootloaderFactory.sol) has no constructor arguments. The same deterministic deployer, zero salt and fixed factory creation code yield the same factory. Its constructor creates the [Bootloader](src/Bootloader.sol), which installs the shared verifiers and Frames helper in a fixed order. These are one-time infrastructure deployments. Each user gets an ERC-1967 proxy.

Let `S0` be a nonempty ordered array of `(address verifier, bytes key)`. Identity includes verifier addresses, exact key bytes and order. A different order or verifier creates a different identity. The factory has no registry, owner or configurable default implementation.

```text
init       = abi.encodeCall(Bootloader.initialize, (S0))
creation   = ERC1967Proxy.creationCode || abi.encode(bootloader, init)
account    = last20(keccak256(0xff || factory || bytes32(0) || keccak256(creation)))
```

`getAddress(S0)` computes this even if a verifier is unavailable. Deployment checks key formats and uniqueness. No transport flag, chain ID, current signer list or destination code enters the formula. Chain ID **does** enter authorization. Cross-chain equality assumes the same deployment recipe and verifier semantics. Compiling a different factory or proxy can change the address. A future ERC should publish frozen creation bytecode and test vectors.

### Prototype vector

These are local test values for this build, with no claim of public deployment. [Identity.t.sol](test/Identity.t.sol) checks the address on two chain IDs, one without EntryPoint.

| Input or result | Value |
| --- | --- |
| Deterministic deployer | `0x4e59b44847b379578588920cA78FbF26c0B4956C` |
| Factory init code hash | `0xc896f2446eddcb63d18dcb037ea07d243f99e314af0698d643a16ca5d5d4878c` |
| Factory | `0xF36C392a077Ad02DF8Dc1869177b69769FD41042` |
| Bootloader | `0xc5576576921c279C47431724f1F7D1E02c5A932f` |
| Single leanSPHINCS verifier | `0x0F65431c46a29c4c17A367a7Cfb0E7122D49AD58` |
| Key for address calculation only | 36 repetitions of byte `0x11` |
| Expected account | `0xED04d87F8fcEF36C0d197930b250E6368984913d` |

### What rotation means on another chain

Suppose Alice derives an address from key A, deploys on chain X and replaces A with B. On X, only B authorizes further Bootloader updates. The wallet must retain the **public** configuration A to rediscover the address. Recomputing from B yields a different account.

On chain Y, where this address remains undeployed, A still controls first use. B has no authority there. Anyone who obtains A can initialize and control the address on Y, including assets sent there before deployment. Losing A can strand those assets. Signatures bound to X cannot rotate Y. The same issue applies to chains where A remains active. A wallet should track deployment and rotation per chain, protect initial keys while still needed, and avoid funding addresses whose local authority is uncertain. Global revocation would require an additional trust or synchronization mechanism.

## Two independent updates

```solidity
function updateSigners(LeanAccount.Signer[] calldata next) external;
function updateImplementation(address next, bytes calldata initData) external;
```

Both are callable only by the account itself. The former replaces the complete ordered list. The latter checks the destination's ERC-1822 UUID, installs code, and optionally delegatecalls the supplied initializer. With empty initializer data, the destination must expose the same signer list through `signers()`. A UUID and matching getter cannot prove that the new code enforces the same policy. An upgrade grants full control of the account to that code.

For one authorization covering both, encode **two calls**, signer replacement first, code update last. `executeUpdates(uint256 nonce, bytes[] calls)` accepts either individual call or exactly this pair. It cannot send arbitrary calls. All routes reuse the same two self-call functions. A failure of either call reverts the entire pair. Two separate transactions or SENDER frames do not give that guarantee.

```solidity
bytes memory keys = abi.encodeCall(Bootloader.updateSigners, nextSigners);
bytes memory code = abi.encodeCall(Bootloader.updateImplementation, (nextCode, ""));
bytes memory keysOnly = BootloaderCalls.single(nonce, keys);
bytes memory codeOnly = BootloaderCalls.single(nonce, code);
bytes memory together = BootloaderCalls.both(nonce, nextSigners, nextCode, "");
```

The initial `updateNonce()` is zero. Each successful individual transition increments it once, including direct self-calls. The pair consumes two increments. This nonce is independent of EntryPoint's nonce. Once the proxy leaves Bootloader, the destination defines further upgrades and authority.

## Authorization and failure semantics

In the table, `execution` means the full ABI encoding of `executeUpdates(nonce, calls)`. The [encoding helpers](src/BootloaderCalls.sol) and [tests](test/Bootloader.t.sol) show the exact bytes. Signers authorize the complete batch under the current policy before either update runs.

| Route | What authorizes the call | What happens on failure |
| --- | --- | --- |
| ERC-4337 execution | `callData = execution`. Sign EntryPoint's `userOpHash`. Validation records the exact calldata hash in transient storage. | EntryPoint can catch a failed execution. The updates roll back. Deployment, the EntryPoint nonce and gas charges can remain. |
| ERC-4337 validation | Empty `callData`. Sign `ValidationUpdate(userOpHash, execution)`. Put the execution and signatures in the envelope below. | A failed update reverts validation. **A successful validation update persists if a later execution reverts and EntryPoint catches it.** Reverting the whole bundle rolls it back. |
| Authenticated self-call | The account calls an update directly or calls `executeUpdates` once for the pair. | The failing call reverts. The outer caller determines whether to propagate the failure. |
| Explicit signature | Any relayer calls `executeWithSignature(execution, deadline, signatures)` with valid `SignedUpdate` authorization. | Reverts on expiration, invalid authorization, stale nonce or failed transition. No update nonce is consumed. `deployWithSignature` also rolls back creation. |

EntryPoint v0.9 skips an empty execution payload. The validation route deliberately has no second call into the new implementation. Later operations in that bundle can already see the new authority. A pending Bootloader execution blocks another validation on that account until execution runs or the transaction ends. [Bundle tests](test/Bundle.t.sol) exercise each rollback boundary. Public mempool acceptance and arbitrary destination initializers remain subject to [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562).

### Wire format

- The ordered Lean signature bundle is `uint16_be(length) || signature` per signer, with no trailing bytes. Every signer is required. ECDSA signs the digest directly. leanSPHINCS signs the digest followed by four zero bytes.
- For validation only, set `userOp.signature = uint32_be(execution.length) || execution || signatureBundle`. EntryPoint excludes the signature field from its hash, so the typed authorization explicitly commits to both the hash and the execution.
- EIP-712 uses name `Bootloader`, version `1`, chain ID and the proxy as verifying contract. Exact types are `ValidationUpdate(bytes32 userOpHash,bytes execution)` and `SignedUpdate(bytes execution,uint256 deadline)`. The nonce is inside `execution`. The deadline is an inclusive Unix timestamp. Use `validationUpdateHash` or `signedUpdateHash` on deployed accounts.
- For first use through [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337), set `initCode = factory(20 bytes) || abi.encodeCall(factory.createAccount, (S0))`. Only v0.9 SenderCreator can call that function. For signed first use, a relayer calls `factory.deployWithSignature(S0, execution, deadline, signatures)` using the predicted proxy in the domain.

## First use with Frames

The [pinned EIP-8141 draft](https://github.com/ethereum/EIPs/blob/7dbd3287/EIPS/eip-8141.md#example-1b-simple-account-deployment) allows deployment before verification. The same Bootloader contains a dormant verification path on every chain. Using it requires draft protocol support. The factory and verifiers must already exist.

1. Set the transaction sender to `getAddress(S0)`. Provide a PROOF frame for each initial key over the transaction signature hash.
2. A DEFAULT frame from the draft protocol address `0xaa` calls `factory.deployForFrame(S0)`. This only installs the fixed proxy and initial keys. Omit it for an existing account.
3. A VERIFY frame calls `verifyFrame()` on the proxy. The pinned Lean logic checks all current claims and approves the allowed scope. It writes no signer or implementation state.
4. A SENDER frame can call either update or the atomic pair at the proxy. Failure here rolls back that call. Deployment and successful verification can survive. A failed VERIFY invalidates the transaction.

No 4337 operation or bundler participates. [Frames tests](test/Frames.t.sol) use real ECDSA and leanSPHINCS proofs with an instruction model and simulated protocol callers. The model supplies the hash and approval context. It does not test network admission, transaction encoding, fee accounting or a live client.

## Interoperability

- [LeanAccount](https://github.com/ethereum/lean-account/tree/9b9fda777ffcbdd70bfe8a6920f2debe82c12895) shares the ERC-7201 signer layout and all-of signature policy. An implementation-only switch uses empty initializer data. [LeanAuth.sol](src/LeanAuth.sol) isolates storage, signature parsing and draft frame verification. The initial ABI remains part of the address commitment.
- [Yoav's SimpleBunkerModeAccount](https://github.com/yoavw/bunker_mode_account/tree/5a74bbea54e0e26a94560944faceb63568421fc3) uses independent, rotating ECDSA keys. **Moving from all-of to any-of changes policy and drops PQ protection.** The explicit `bunkerAnyOf` helper requires a fresh list of Lean ECDSA keys. It encodes the signer update and Bunker's `initialize(address[])` in the same batch. It rejects other verifier types. Every old signer must approve the change. Afterwards any one active Bunker key can authorize and rotate. Freshness is the wallet's responsibility.
- Bunker uses separate storage. Its rotations leave the Lean list stale. Reinstalling Lean or Bootloader without reconciling that storage could reactivate retired keys. This prototype demonstrates a one-way transition. Only sign an audited destination and exact initializer. Arbitrary nonempty initializer data can change authority or leave an account uninitialized.

## Reproduce

Use Foundry, Solidity 0.8.28 and Cancun. The standalone review archive includes the required source files. In that archive skip the three Git commands. From a Git checkout, fetch the pinned dependencies first.

```sh
git submodule update --init lib/lean-account lib/bunker
git -C lib/lean-account submodule update --init
git -C lib/bunker submodule update --init contracts/lib/openzeppelin-contracts
forge fmt --check
forge test -vv
forge build --sizes
```

[Deploy.s.sol](script/Deploy.s.sol) reproduces the factory via the deterministic deployer. The high test gas limit accommodates the in-EVM test signer. It is unrelated to the on-chain verification cost.

## Questions for ERC review

1. Should the address commit to verifier addresses or standardized scheme identifiers? How should a chain establish equivalent verifier semantics?
2. Should an initial key remain authoritative on undeployed chains indefinitely? What additional trust is acceptable for revocation?
3. Should a destination declare a policy identifier and prove signer continuity? How should wallets present a deliberate change from all-of to any-of?

This prototype trusts canonical EntryPoint v0.9 at its fixed address wherever code is present, the pinned draft instructions on Frames chains, the selected verifiers and the destination code. Verify those assumptions on each chain. Signer updates check key format and do not require proof of possession. An unusable key can lock an all-of account. There is no universal recovery, remote key synchronization or security audit.
