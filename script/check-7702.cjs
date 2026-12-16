// Run a signed type-4 transaction on a private, disposable Prague Anvil node.
// The EOA starts with zero ETH. A different key approves its first UserOp.
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createInterface } = require("node:readline");
const {
  AbiCoder, Contract, ContractFactory, Interface, JsonRpcProvider, Wallet, ZeroHash,
  concat, keccak256, parseEther, toBeHex, toQuantity, zeroPadBytes
} = require("ethers");
const v = require("../src/examples/vectors.json");
const artifact = (name, file = name) => require(`../out/${file}.sol/${name}.json`);
const abi = AbiCoder.defaultAbiCoder();
const chainId = 31337;
const pair = (a, b) => concat([toBeHex(a, 16), toBeHex(b, 16)]);

async function check(provider) {
  const relay = await provider.getSigner();
  const ep = new Contract(v.entryPoint, artifact("EntryPoint").abi, provider);
  const paymasterArtifact = artifact("TestPaymasterAcceptAll");
  const markerArtifact = artifact("Marker", "AccountSetup");
  const deploy = async (init, address) => {
    await (await relay.sendTransaction({ to: v.deployer, data: concat([ZeroHash, init]) })).wait();
    assert.notEqual(await provider.getCode(address), "0x");
  };
  // Run the actual v0.9 constructor at its configured address, including its SenderCreator.
  await provider.send("anvil_setNonce", [v.entryPoint, "0x1"]);
  await provider.send("anvil_setCode", [v.entryPoint, artifact("EntryPoint").bytecode.object]);
  const install = { to: v.entryPoint, gasLimit: 14000000 };
  const runtime = await relay.call(install);
  await (await relay.sendTransaction(install)).wait();
  await provider.send("anvil_setCode", [v.entryPoint, runtime]);
  assert.equal(await ep.senderCreator(), v.senderCreator);
  await deploy(artifact("Secp256k1Verifier", "Verifiers").bytecode.object, v.ecdsa);
  await deploy(artifact("Transport4337").bytecode.object, v.transport4337);
  await deploy(concat([artifact("Account7702").bytecode.object, abi.encode(["address"], [v.transport4337])]), v.delegate7702);
  const marker = await new ContractFactory(markerArtifact.abi, markerArtifact.bytecode.object, relay).deploy();
  const paymaster = await new ContractFactory(paymasterArtifact.abi, paymasterArtifact.bytecode.object, relay).deploy(v.entryPoint);
  const deposit = parseEther("1");
  await (await paymaster.deposit({ value: deposit })).wait();

  // Public local fixtures from AccountSetup and FirstUseCosts keep the signed calldata reproducible.
  const eoa = new Wallet(toBeHex(0xa11ce, 32));
  const incoming = new Wallet(toBeHex(0xb0b, 32));
  const sender = eoa.address;
  const contract = new Interface(artifact("Account7702").abi);
  const list = [{ verifier: v.ecdsa, key: incoming.address }];
  const setup = await eoa.signTypedData(
    { name: "LeanAccount", version: "1", chainId, verifyingContract: sender },
    {
      Initialize4337: [{ name: "implementation", type: "address" }, { name: "signers", type: "Signer[]" }],
      Signer: [{ name: "verifier", type: "address" }, { name: "key", type: "bytes" }]
    },
    { implementation: v.delegate7702, signers: list }
  );
  const init = contract.encodeFunctionData("initializeSponsored4337", [list, setup]);
  const batch = abi.encode(["tuple(address,uint256,bytes)[]"], [[[marker.target, 0, marker.interface.encodeFunctionData("mark")]]]);
  const op = {
    sender, nonce: 0, initCode: concat([v.delegate7702, init]),
    callData: contract.encodeFunctionData("execute", [zeroPadBytes("0x01", 32), batch]),
    accountGasLimits: pair(499999, 250000), preVerificationGas: 450000, gasFees: pair(1000000000, 2000000000),
    paymasterAndData: concat([paymaster.target, pair(100000, 0)]), signature: "0x"
  };
  const state = keccak256(abi.encode(
    ["address", "uint256", "tuple(address verifier,bytes key)[]"], [v.delegate7702, 0, list]
  ));
  // EntryPoint substitutes the delegate for the marker when hashing the submitted operation.
  const userOpHash = await ep.getUserOpHash(op);
  const signature = await incoming.signTypedData(
    { name: "Bootloader", version: "1", chainId, verifyingContract: sender },
    { Execution: [{ name: "state", type: "bytes32" }, { name: "userOpHash", type: "bytes32" }] },
    { state, userOpHash }
  );
  op.signature = concat(["0x0041", signature]);
  op.initCode = concat([zeroPadBytes("0x7702", 20), init]);
  const sponsor = new Wallet(toBeHex(0xb00d, 32), provider);
  await provider.send("anvil_setBalance", [sponsor.address, toQuantity(deposit)]);
  assert.equal(await provider.getBalance(sender), 0n);
  assert.equal(await provider.getCode(sender), "0x");
  const authorization = await eoa.authorize({ chainId, address: v.delegate7702, nonce: 0 });
  const tx = await sponsor.sendTransaction({
    type: 4, to: v.entryPoint, authorizationList: [authorization], gasLimit: 2000000,
    data: ep.interface.encodeFunctionData("handleOps", [[op], sponsor.address])
  });
  const receipt = await tx.wait();
  assert.equal(receipt.type, 4);
  const result = receipt.logs.map(log => ep.interface.parseLog(log)).find(log => log?.name === "UserOperationEvent");
  assert.equal(result.args.success, true);
  assert.equal(result.args.userOpHash, userOpHash);
  assert.equal(await ep.getUserOpHash(op), userOpHash);
  assert.equal(await provider.getCode(sender), concat(["0xef0100", v.delegate7702]));
  assert.equal(await provider.getBalance(sender), 0n);
  assert.equal(await marker.lastCaller(), sender);
  assert.equal(await marker.hits(), 1n);
  assert(await paymaster.getDeposit() < deposit);
  const wallet = new Contract(sender, contract, provider);
  assert.equal(await wallet.implementation(), v.delegate7702);
  assert.equal(await wallet.authorityHash(), state);
  assert.equal(await wallet.updateNonce(), 0n);
  assert.equal(await ep.getNonce(sender, 0), 1n);
  console.log("Prague type-4 sponsored setup passed. Receipt gas", String(receipt.gasUsed),
    "UserOperationEvent gas", String(result.args.actualGasUsed));

  // A self-funded EOA can also authorize and call its own delegate in a single transaction.
  const self = new Wallet(toBeHex(0x777, 32), provider);
  await provider.send("anvil_setBalance", [self.address, toQuantity(deposit)]);
  // The sender's transaction nonce increments before its authorization is processed.
  const selfAuth = await self.authorize({ chainId, address: v.delegate7702, nonce: 1 });
  const selfTx = await self.sendTransaction({
    type: 4, to: self.address, authorizationList: [selfAuth], gasLimit: 1000000,
    data: contract.encodeFunctionData("initialize4337", [list])
  });
  const selfReceipt = await selfTx.wait();
  assert.equal(selfReceipt.type, 4);
  assert.equal(await provider.getCode(self.address), concat(["0xef0100", v.delegate7702]));
  const initialized = new Contract(self.address, contract, provider);
  assert.equal(await initialized.authorityHash(), state);
  assert.equal(await initialized.initialAuthority(), state);
  assert.equal(await initialized.executorFor(v.entryPoint), v.transport4337);
  assert.equal(await initialized.updateNonce(), 0n);
  console.log("Prague type-4 self setup passed. Receipt gas", String(selfReceipt.gasUsed));
}

async function main() {
  const node = spawn("anvil", ["--host", "127.0.0.1", "--port", "0", "--hardfork", "prague", "--chain-id", String(chainId)],
    { stdio: ["ignore", "pipe", "inherit"] });
  node.once("error", error => node.stdout.destroy(error));
  let provider;
  try {
    for await (const line of createInterface({ input: node.stdout })) {
      const match = line.match(/Listening on (127\.0\.0\.1:\d+)/);
      if (!match) continue;
      provider = new JsonRpcProvider("http://" + match[1], chainId, { cacheTimeout: -1, pollingInterval: 50 });
      return await check(provider);
    }
    throw new Error("Anvil did not start");
  } finally {
    provider?.destroy();
    node.kill();
  }
}
main().catch(error => { console.error(error.shortMessage ?? error); process.exitCode = 1; });
