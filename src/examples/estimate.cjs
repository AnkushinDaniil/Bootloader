// Off-chain only. Build the pinned EntryPointSimulations and test fixture with forge build.
const { AbiCoder, Interface, Wallet, ZeroAddress, ZeroHash, concat, dataLength, getAddress, keccak256, toBeHex, zeroPadValue } = require("ethers");
const { entryPoint, ecdsa } = require("./vectors.json");
const artifacts = (name) => require(`../../out/${name}.sol/${name}.json`);
const simulation = artifacts("EntryPointSimulations");
const ep = new Interface(simulation.abi);
const transport = new Interface(artifacts("Transport4337").abi);
const account = new Interface(artifacts("AccountModular").abi);
const abi = AbiCoder.defaultAbiCoder();

function frameSignature(change, raw) {
  const framed = concat([toBeHex(dataLength(raw), 2), raw]);
  return change === "0x" ? framed : concat(["0x424c3031", toBeHex(dataLength(change), 4), change, framed]);
}

// A target is an optional state observation after execution. Its success bit describes that read only.
async function simulate(provider, op, observation = {}, block = "latest", overlay = {}) {
  const data = ep.encodeFunctionData("simulateHandleOp", [op, observation.target ?? ZeroAddress, observation.data ?? "0x"]);
  const overrides = { ...overlay, [entryPoint]: { code: simulation.deployedBytecode.object } };
  const raw = await provider.send("eth_call", [{ to: entryPoint, data }, block, overrides]);
  return ep.decodeFunctionResult("simulateHandleOp", raw)[0];
}

// Existing modular accounts with the example secp256k1 verifier. No wallet key or live approval needed.
// Supply real update calldata, including the successor's proof. Only the outer approval is simulated.
async function estimate(provider, operation, change = "0x", observation = {}) {
  if (operation.initCode !== "0x" || operation.paymasterAndData !== "0x") {
    throw Error("This example supports deployed accounts without paymasters");
  }
  const op = { ...operation, signature: "0x" };
  const block = await provider.send("eth_blockNumber", []);
  const read = async (to, iface, method, args = []) => {
    const data = iface.encodeFunctionData(method, args);
    const raw = await provider.send("eth_call", [{ to, data }, block]);
    return iface.decodeFunctionResult(method, raw)[0];
  };
  const signers = await read(op.sender, account, "signers");
  if (signers.length !== 1) throw Error("This estimator requires one ECDSA credential");
  const [[verifier, key]] = signers;
  if (getAddress(verifier) !== ecdsa || dataLength(key) !== 20) throw Error("Unsupported credential");
  const userOpHash = await read(entryPoint, ep, "getUserOpHash", [op]);
  const digest = change === "0x"
    ? await read(op.sender, transport, "executionHash", [userOpHash])
    : await read(op.sender, transport, "validationUpdateHash", [userOpHash, change]);
  const disposable = Wallet.createRandom();
  const request = keccak256(abi.encode(["address", "bytes", "bytes32"], [op.sender, key, digest]));
  const stateDiff = { [ZeroHash]: request, [toBeHex(1, 32)]: zeroPadValue(disposable.address, 32) };
  const overlay = { [verifier]: { code: artifacts("EstimateVerifier").deployedBytecode.object, stateDiff } };
  op.signature = frameSignature(change, disposable.signingKey.sign(digest).serialized);
  const result = await simulate(provider, op, observation, block, overlay);
  if (result.accountValidationData !== 0n) throw Error("Simulation did not authenticate the scoped request");
  return result;
}

module.exports = { estimate, simulate, frameSignature };
