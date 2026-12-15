// ethers 6.16.0. One reusable secp256k1 signer, no paymaster. Gas values are local test inputs.
import { AbiCoder, TypedDataEncoder, concat, dataLength, getAddress, keccak256, solidityPacked } from "ethers";

export const BASIC = "0x01" + "00".repeat(31);
const abi = AbiCoder.defaultAbiCoder();
const signerList = "tuple(address verifier,bytes key)[]";
const pair = (high, low) => solidityPacked(["uint128", "uint128"], [high, low]);
const raw = (wallet, digest) => wallet.signingKey.sign(digest).serialized;
const frame = sig => solidityPacked(["uint16", "bytes"], [dataLength(sig), sig]);
const batch = calls => abi.encode(["tuple(address target,uint256 value,bytes data)[]"], [calls]);

// Pass ethers Contracts for the proxy, factory and v0.9 EntryPoint. The proxy may be undeployed.
export async function rotation(account, factory, entryPoint, current, successor, calls = []) {
  const provider = entryPoint.runner.provider;
  const sender = await account.getAddress();
  const boot = account.attach(await factory.implementation());
  if (await boot.entryPoint() !== await entryPoint.getAddress()) throw Error("Wrong EntryPoint");
  const verifier = await boot.ecdsaVerifier();
  const active = [[verifier, current.address]];
  const next = [[verifier, successor.address]];
  if (current.address === successor.address) throw Error("Expected a fresh key");
  const deploying = (await provider.getCode(sender)) === "0x";
  const epoch = deploying ? 0n : await account.updateNonce();
  const state = keccak256(abi.encode(["address", "uint256", signerList], [boot.target, epoch, active]));
  let initCode = "0x";
  if (deploying) {
    // The factory's Solidity getAddress overloads ethers' own getAddress.
    if (sender !== await factory["getAddress((address,bytes)[])"](active)) throw Error("Wrong initial list");
    initCode = concat([factory.target, factory.interface.encodeFunctionData("createAccount", [active])]);
  } else if (state !== await account.authorityHash()) {
    throw Error("Unexpected code, nonce or signer list");
  }
  const { chainId } = await provider.getNetwork();
  const domain = { name: "Bootloader", version: "1", chainId, verifyingContract: sender };
  const nextSigners = keccak256(abi.encode([signerList], [next]));
  const proofDigest = TypedDataEncoder.hash(domain, {
    AcceptKey: [
      { name: "state", type: "bytes32" }, { name: "nextSigners", type: "bytes32" },
      { name: "index", type: "uint256" }
    ]
  }, { state, nextSigners, index: 0 });
  if (!deploying && proofDigest !== await account.keyProofHash(nextSigners, 0)) throw Error("Wrong proof hash");
  const change = concat([
    account.interface.encodeFunctionData("updateSigners", [next]),
    abi.encode(["bytes[]"], [[raw(successor, proofDigest)]])
  ]);
  const execution = account.interface.encodeFunctionData("executeUpdates", [epoch, [change]]);
  const op = {
    sender, nonce: await entryPoint.getNonce(sender, 0), initCode,
    callData: calls.length ? account.interface.encodeFunctionData("execute", [BASIC, batch(calls)]) : "0x",
    accountGasLimits: pair(1_500_000n, 1_000_000n), preVerificationGas: 150_000n,
    gasFees: pair(1_000_000_000n, 2_000_000_000n), paymasterAndData: "0x", signature: "0x"
  };
  const version = "0x424c3031"; // BL01
  const userOpHash = await entryPoint.getUserOpHash(op);
  const digest = TypedDataEncoder.hash(domain, {
    ValidationUpdate: [
      { name: "version", type: "bytes4" }, { name: "state", type: "bytes32" },
      { name: "userOpHash", type: "bytes32" }, { name: "execution", type: "bytes" }
    ]
  }, { version, state, userOpHash, execution });
  if (!deploying && digest !== await account.validationUpdateHash(userOpHash, execution)) throw Error("Wrong update hash");
  op.signature = solidityPacked(["bytes4", "uint32", "bytes", "bytes"],
    [version, dataLength(execution), execution, frame(raw(current, digest))]);
  return op;
}

// Standalone application only. The connected relayer submits the signed default-mode batch.
export async function signedBatch(account, current, calls, deadline) {
  const active = await account.signers();
  if (active.length !== 1 || active[0].verifier !== await account.ecdsaVerifier() ||
      getAddress(active[0].key) !== current.address) throw Error("Expected one reusable signer");
  const data = batch(calls);
  const digest = await account.signedExecutionHash(BASIC, data, deadline);
  return account["executeWithSignature(bytes32,bytes,uint256,bytes)"](BASIC, data, deadline, frame(raw(current, digest)));
}
