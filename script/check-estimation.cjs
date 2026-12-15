// Used by measure-first-use.sh on its disposable Anvil instance after an ECDSA first use.
const assert = require("node:assert/strict");
const { AbiCoder, Contract, Interface, JsonRpcProvider, Wallet, concat, keccak256, toBeHex } = require("ethers");
const { estimate, simulate, frameSignature } = require("../src/examples/estimate.cjs");
const { proxy, ecdsa, entryPoint } = require("../src/examples/vectors.json");
const abi = AbiCoder.defaultAbiCoder();
const provider = new JsonRpcProvider(process.argv[2]);
const contract = (address, name) => new Contract(address, require(`../out/${name}.sol/${name}.json`).abi, provider);
const wallet = contract(proxy, "AccountModular");
const module4337 = contract(proxy, "Transport4337");
const ep = contract(entryPoint, "EntryPoint");
const marker = new Interface(["function mark()", "function hits() view returns (uint256)"]);

// Local test keys from AccountSetup.sol. This script never submits a transaction.
async function check() {
  const owner = new Wallet(toBeHex(0xa11ce, 32));
  const successor = new Wallet(toBeHex(0xb0b, 32));
  const other = Wallet.createRandom();
  const key = [ecdsa, successor.address];
  const nextHash = keccak256(abi.encode(["tuple(address,bytes)"], [key]));
  const proof = successor.signingKey.sign(await wallet.keyProofHash(nextHash, 0)).serialized;
  const replace = concat([wallet.interface.encodeFunctionData("updateSigners", [[key]]), abi.encode(["bytes[]"], [[proof]])]);
  const nonce = await wallet.updateNonce();
  const rotation = wallet.interface.encodeFunctionData("executeUpdates", [nonce, [replace]]);
  const observation = { target: process.argv[3], data: marker.encodeFunctionData("hits") };
  const batch = abi.encode(["tuple(address,uint256,bytes)[]"], [[[observation.target, 0, marker.encodeFunctionData("mark")]]]);
  const call = wallet.interface.encodeFunctionData("execute", [toBeHex(1n << 248n, 32), batch]);
  const op = {
    sender: proxy, nonce: await ep.getNonce(proxy, 0), initCode: "0x", callData: call,
    accountGasLimits: concat([toBeHex(480000, 16), toBeHex(180000, 16)]), preVerificationGas: 60000,
    gasFees: concat([toBeHex(1000000000, 16), toBeHex(2000000000, 16)]),
    paymasterAndData: "0x", signature: "0x"
  };
  const state = await wallet.authorityHash();
  for (const [label, change] of [["ordinary", "0x"], ["rotation", rotation]]) {
    const hash = await ep.getUserOpHash(op);
    const digest = change === "0x" ? await module4337.executionHash(hash) : await module4337.validationUpdateHash(hash, change);
    const signed = (key) => ({ ...op, signature: frameSignature(change, key.signingKey.sign(digest).serialized) });
    const dummy = await simulate(provider, signed(other), observation);
    const probe = await estimate(provider, op, change, observation);
    const actual = await simulate(provider, signed(owner), observation);
    assert.equal(dummy.accountValidationData, 1n);
    assert.equal(actual.accountValidationData, 0n);
    for (const [result, hits] of [[dummy, 1n], [probe, 2n], [actual, 2n]]) {
      assert(result.targetSuccess);
      assert.equal(BigInt(result.targetResult), hits);
    }
    assert(Math.abs(Number(probe.preOpGas - actual.preOpGas)) <= 8000);
    console.log(label, "preOpGas", "dummy", String(dummy.preOpGas), "estimate", String(probe.preOpGas), "signed", String(actual.preOpGas));
    assert.equal(await wallet.authorityHash(), state);
    assert.equal(await ep.getNonce(proxy, 0), op.nonce);
    assert.equal(BigInt(await provider.call({ to: observation.target, data: observation.data })), 1n);
  }
}
check().catch((error) => { console.error(error.shortMessage ?? error); process.exitCode = 1; }).finally(() => provider.destroy());
