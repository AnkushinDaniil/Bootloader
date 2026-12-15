# Bootloader with replaceable account abstraction transports

**Local experiment against `22cc120f` · unaudited**

A wallet can keep its address, ordered signer set and update rules while changing which transaction types it accepts. One fixed deployer creates the proxy. The proxy verifies an installation signed by its initial signers. Subsequent transport changes use the account's existing `updateImplementation` selector.

The [integrated baseline](INTEGRATED.md) remains available in this checkout. The split preserves its Bootloader and factory bytecode. The prototype has a **different deployment vector**.

## Run the example

From this worktree with Foundry and the pinned submodules installed, run one command.

```sh
forge test --match-contract TransportLifecycle -vv
```

[TransportLifecycle](test/prototype/TransportLifecycle.t.sol) runs one ERC-1967 proxy with one reusable secp256k1 signer. Its only application work is a marker and a read of the signer hash. Each step prints the address, implementation, ordered signer hash, update nonce and observed transports.

| Step | Active implementation | Update nonce | Requests checked |
| --- | --- | ---: | --- |
| First use | [ERC-4337](src/transports/Account4337.sol) | 1 | EntryPoint deploys and executes UserOp 0. A signed Frames request reaches a missing VERIFY selector. |
| Add Frames | [ERC-4337 + Frames](src/transports/AccountDual.sol) | 2 | UserOp 1 upgrades in validation with empty application calldata. UserOp 2 and Frames nonce 1 both succeed. |
| Remove ERC-4337 | [Frames](src/transports/AccountFrames.sol) | 3 | Frames nonce 2 upgrades by SENDER self-call. Frames nonce 3 succeeds. Fresh UserOp 3 fails at the missing validation selector. |

The proxy stays at `0xe8017a0d81939c174FfC7793F79e4a05B63Ffa55`. The ordered signer hash stays at `0x443bf0e2c72c65fd9ae52c15575ca7623a0672dabdb9e4776f236442cb6ba409`. The test reads the ERC-1967 slot and stored signer list at every step. It independently verifies the last UserOp signature against the **current** authority, checks the EntryPoint nonce and observes `AA23 reverted` with empty revert data. Neither the marker nor the EntryPoint nonce advances on that rejection.

## What stays fixed

[CanonicalDeployer](src/core/CanonicalDeployer.sol) is the only contract issuing CREATE2 for accounts. Its constructor deploys three native verifiers and the [CanonicalBootloader](src/core/CanonicalBootloader.sol). [DeployCanonical](script/DeployCanonical.s.sol) deploys only this infrastructure. No transaction-specific code is needed to compute an address.

```text
S0       = ordered (address verifier, bytes key)[]
init     = abi.encodeCall(CanonicalBootloader.initialize, (S0))
creation = ERC1967Proxy.creationCode || abi.encode(core, init)
proxy    = last20(keccak256(0xff || issuer || bytes32(0) || keccak256(creation)))
```

The adapter, chain, transport, installed implementation, initializer and approvals are absent from these inputs. Verifier addresses are part of S0. Cross-chain reproducibility assumes identical infrastructure, salts, proxy creation code and initial tuple bytes. The [cross-chain test](test/prototype/FrameRoutes.t.sol) rebuilds from clean snapshots on chain IDs 1, 424242 and 10. The Frames and direct snapshots have no EntryPoint. The ERC-4337 snapshot has no Frames helper.

The frozen [authorization code](src/LeanAuth.sol) uses the Lean ERC-7201 signer layout and native [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) verification. Every signer approves in order. Each signature is prefixed by its two-byte big-endian length. Each fresh reusable signer proves possession over the next ordered list hash and its index. Retained and fresh one-time keys need no proof. The two ECDSA verifier identities share duplicate and spent-address checks. The one-time identity alone triggers retirement.

[AccountUpdates](src/core/AccountUpdates.sol) keeps `updateSigners` and `updateImplementation` independent. `executeUpdates(epoch, calls)` accepts one update or exactly those two in that order. The old authority approves all bytes together. Each write advances the persistent epoch, so a pair advances it twice. A one-time authority must rotate before changing code. Reinstalling an earlier implementation cannot revive an earlier signature.

[TransportAccount](src/transports/TransportAccount.sol) forwards only the four update entry points to the fixed core via delegatecall. There is no generic fallback or registry. Every receiver uses the same proxy storage, verifier identities and update code. A receiver must expose the ERC-1967 UUPS slot and matching verifier set hash. The outgoing code checks the resulting slot, epoch and list. **The signed receiver is trusted code.** A malicious implementation can lie about these interfaces or write arbitrary storage. Wallets must check the chosen code and its initializer.

## First use and approval boundaries

The [factory adapters](src/transports/FactoryAdapters.sol) restrict their callers. A new adapter can be deployed independently and call `issuer.createAndMigrate(S0, execution, approval)`. A relayer can call that method directly. The issuer passes its actual caller as `route`. It creates the proxy, calls the proxy's `install` and returns only after setup succeeds.

The account uses the EIP-712 domain `Bootloader`, version `1`, the current chain ID and the predicted proxy. For the example, the wallet builds the following inputs in order.

```text
state0    = keccak256(abi.encode(core, uint256(0), S0))
initData  = activate(keccak256(abi.encode(S0)))
execution = executeUpdates(0, [updateImplementation(destination, initData)])
approval  = signTyped(Install(bytes32 state,address route,bytes execution), state0, route, execution)
```

The calls above denote their complete ABI calldata. EIP-712 hashes the dynamic execution bytes. The nonce, implementation, initialization bytes and signer order are bound. Only the issuer can deliver the installation, and it has no signing authority. Activation checks the effective list and records the installed authority exactly once. Missing activation, invalid proofs, invalid signatures or a failed initializer unwind creation. Repeating first use on an existing proxy reverts at the issuer.

The installation has no clock dependency. An unused signed approval stays live for that chain, route and counterfactual authority. Existing accounts can use the expiring, update-only `executeWithSignature` path. The account epoch, EntryPoint nonce and protocol sender nonce are separate. A rotation on one chain leaves S0 in control of undeployed addresses on other chains. Dropped transactions, orphaned blocks and signatures exposed elsewhere can reveal one-time credentials without producing a local retirement record.

### ERC-4337

[EntryPoint v0.9](https://github.com/eth-infinitism/account-abstraction/tree/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410) calls SenderCreator, which calls the configured factory adapter with only factory calldata. The adapter invokes the issuer. After installation the EntryPoint calls the new implementation's `validateUserOp` through the proxy. The adapter accepts only its configured SenderCreator, as required by [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337).

Sign installation first. Put that signature in `initCode`, then sign `Execution(bytes32 state,bytes32 userOpHash)` using the installed authority at epoch 1. This avoids a circular hash. The example uses one reusable key twice. **Never use a one-time credential for both approvals.** The [one-time genesis test](test/prototype/Authority.t.sol) pairs replacement and installation, then uses the successor for the UserOp.

The `BL01` envelope adapts [Bunker's validation sequence](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/BunkerAccount.sol#L114) to ordered N-of-N. It signs the UserOp hash and exact updates. Mandatory writes happen in validation. Update-only operations have zero-length `callData`. A follow-up must be a canonical, nonempty [ERC-7821](https://eips.ethereum.org/EIPS/eip-7821) atomic batch in mode `0x01` followed by 31 zero bytes, addressed to an execution-capable receiver. The installed code receives the original application calldata. The Frames-only receiver requires an update-only switch.

A transient authorization binds the post-update implementation, UserOp hash and exact calldata. Each receiver admitting UserOps rejects another validation or update while a dispatch is pending. The tests cover both validation orders and a valid signed update attempted from inside an application. A reverted dispatch can leave this conservative lock until the transaction ends. Persistent replay protection lives in the proxy and EntryPoint. Other implementations would have to preserve these checks to provide the same isolation.

### Frames model

The [test driver](test/prototype/FrameSetup.sol) follows the [pinned EIP-8141 draft](https://github.com/ethereum/EIPs/blob/7dbd3287/EIPS/eip-8141.md). It signs the typed RLP payload with proof bytes elided, runs the existing secp256k1 PROOF model and optionally deploys in DEFAULT through the `0xaa` adapter. The installed receiver checks the signed authority hash and the required claims under a real EVM `STATICCALL`. Signing the authority in VERIFY prevents reuse after another transport changes the epoch without consuming the Frames nonce.

Foundry replaces the draft instructions, observes a successful APPROVE, applies the modeled protocol approval and sender nonce increment, then permits one final SENDER self-call. A failed VERIFY invalidates the modeled prefix including deployment. A failing SENDER consumes the protocol nonce and reverts that call's writes. Static VERIFY rejects active one-time keys because a failed SENDER cannot guarantee retirement.

This models authorization on Cancun. It does not implement client transaction processing, fee collection, two-dimensional gas accounting or mempool admission. In particular, the modeled deployment prefix declares more than the draft public limits of 100,000 execution gas and 500,000 state gas. Only ECDSA Frames proofs are exercised here.

## Failure semantics

| Outcome | Proxy and nonces |
| --- | --- |
| Invalid installation or first UserOp validation | Creation rolls back. The predicted address remains available. |
| Mandatory update, possession proof or initializer fails | The transition reverts together. No follow-up runs. |
| Optional application reverts or exhausts its own call gas | A settled bundle reports failed execution. The update, retirement and consumed nonces survive. Earlier calls in that batch roll back. |
| A later validation fails or the outer transaction reverts | All changes in that transaction unwind, including creation, signer history and nonces. |

## Measurements

[FirstUseCosts](test/prototype/FirstUseCosts.t.sol) signs four independent first uses. [The measurement script](script/measure-first-use.sh) replays those exact transactions on disposable Cancun Anvil snapshots and checks the marker, transaction receipt and EntryPoint event. Run `./script/measure-first-use.sh` with Foundry and jq.

| Profile | Account signatures | initCode B | ABI UserOp B | handleOps calldata B | Receipt gas | EntryPoint actualGasUsed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Integrated ECDSA | 1 | 248 | 1,184 | 1,284 | 361,625 | 385,399 |
| Prototype ECDSA | 2 | 856 | 1,792 | 1,892 | 454,699 | 474,356 |
| Integrated leanSPHINCS | 1 | 280 | 6,784 | 6,884 | 590,870 | 715,356 |
| Prototype leanSPHINCS | 2 | 6,456 | 12,960 | 13,060 | 877,492 | 909,085 |

These are measurements with Foundry 1.9.0, Solidity 0.8.28 and the checked-in profile. Each pair uses the same key material, each build's native verifier, one cold first-use marker call, equal prefunding and no paymaster. Gas limits for validation, execution and pre-verification are 480,000 / 180,000 / 60,000 for ECDSA and 2,000,000 / 180,000 / 250,000 for leanSPHINCS. The integrated version executes directly at epoch 0. The prototype additionally installs the first receiver. EntryPoint accounting includes the declared pre-verification charge and applicable penalties. The outer receipt measures actual transaction gas.

Each framed ECDSA signature costs 67 bytes. The pinned test signer produces a real 5,646-byte leanSPHINCS signature accepted by the on-chain verifier, or 5,648 bytes framed. It uses a test-only key generator. The prototype adds 608 calldata bytes and 93,074 gas for ECDSA, or 6,176 bytes and 286,622 gas for leanSPHINCS.

**Public bundler acceptance is unverified.** The prototype's leanSPHINCS operation exceeds the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) 8,192-byte maximum. Both leanSPHINCS measurements use a validation gas limit above the public ceiling. The ECDSA trace checks that deployment performs one CREATE2 and the children of EntryPoint avoid TIMESTAMP. Other verifiers and initializers need their own validation review.

| Contract | Runtime B | Initcode B |
| --- | ---: | ---: |
| Integrated Bootloader | 16,179 | 16,608 |
| Integrated factory | 2,299 | 35,835 |
| CanonicalBootloader | 11,093 | 11,583 |
| CanonicalDeployer | 2,048 | 21,115 |
| Account4337 | 8,642 | 9,333 |
| AccountDual | 8,896 | 9,722 |
| AccountFrames | 3,627 | 4,425 |
| FrameClaims | 2,232 | 9,675 |
| Factory4337 / FactoryFrames | 901 each | 1,092 / 1,048 |

Sizes come from `forge build --sizes` and exclude constructor arguments. Transport implementations and adapters are shared deployments. Each account deploys one proxy.

## Deployment vectors

Both builds use the deterministic deployment proxy at `0x4e59b44847b379578588920cA78FbF26c0B4956C` with salt zero. The [frozen regression vectors](test/prototype/Deployment.t.sol) check the canonical issuer creation hash `0x4ac035d58e660c26120af6d618f623f874bae851b36cb05664351721d7bbc590`.

| Address | [Integrated vector](examples/vectors.json) | Prototype |
| --- | --- | --- |
| CREATE2 issuer | `0x5cEbd9b2a0f0888b571962D09cF69933dDaB509F` | `0xf575d47b0E39b97379d8d325542bE410B06254Cf` |
| Initial implementation | `0x076B1Dc02551340BdA88C9F39a8e40EC8aEB8Fa0` | `0xC5bA6daDB45e66C1B26A8fF79fec0570A5B3753D` |
| Reusable ECDSA | `0xe9C88Dc3A0A4867a2c554fD887222935EaE32F90` | `0x633237E1442f77324572b5fF210659334Bf99f27` |
| One-time ECDSA | `0x2e9cbd29abe91553B722f1419E9105EB07C61C98` | `0xa5C459AEff18b33096054094ff5fEb61eD87d377` |
| leanSPHINCS | `0x6b2d75503CE9eFFD23ae138264ae6432FAB0EA75` | `0x48d535FFDB8fF9d1Bb45b1283F3528483CeB3516` |
| Same original 36-byte fixture and **original verifier** | `0x2C44ba90F2392eb08400f91A05E4eC36E5BfCBE4` | `0x3511B26166FBBc58cB8E49F2ee8899147CC52971` |

The old tuple is a prediction check. Using the same 36 bytes with the prototype's **native** verifier gives `0x5429C416C4130516FF37b325518af49BBD7Fa7a6`. A wallet must pin the intended deployment recipe.

## Verification

Use the pinned submodule setup in [the baseline guide](INTEGRATED.md#reproduce) for a fresh checkout.

```sh
forge fmt --check
forge test -vv
forge build --sizes
./script/check-boundaries.sh
./script/measure-first-use.sh
```

The [boundary check](script/check-boundaries.sh) inspects the compiled source closure and selectors of the core, issuer, deployment script and single-transport receivers. The original Lean, Bunker, standalone signed execution and ERC-7710 suites continue to test the integrated account. The prototype carries only the common update paths and its selected transports.

**Recommendation** — Keep the split for an address standard that must outlive today's transports. The frozen runtime is 31.4% smaller. The extra signature and receiver deployments matter, especially for post-quantum first use. Resolve the oversized leanSPHINCS path before recommending this flow for public ERC-4337 submission.
