// Run only through script/check-wallet.sh on a disposable local Anvil instance.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Contract, JsonRpcProvider, Wallet, getAddress, parseEther } from "ethers";
import { rotation, signedBatch } from "./wallet.mjs";

const read = path => JSON.parse(readFileSync(path));
const artifact = name => read(`out/${name}.sol/${name}.json`);
const v = read("examples/vectors.json");
const rpc = process.argv[2];
assert.match(rpc, /^http:\/\/127\.0\.0\.1:\d+$/);
const provider = new JsonRpcProvider(rpc, undefined, { cacheTimeout: -1 });
assert.equal((await provider.getNetwork()).chainId, 31337n);
assert.match(await provider.send("web3_clientVersion", []), /anvil/i);
const relay = await provider.getSigner(0);
const ep = new Contract(v.entryPoint, artifact("EntryPoint").abi, relay);
const factory = new Contract(v.factory, artifact("BootloaderFactory").abi, relay);
const boot = new Contract(v.bootloader, artifact("Bootloader").abi, relay);
const predict = factory["getAddress((address,bytes)[])"];
assert.equal(await factory.implementation(), v.bootloader);
assert.equal(await predict(v.initial), v.account);
assert.equal(await boot.ecdsaVerifier(), v.ecdsa);
assert.equal(await boot.oneTime(), v.oneTime);
assert.equal(await boot.leanSphincsVerifier(), v.leanSphincs);
for (const a of [v.frames, v.frameHelper, v.frameProof, v.primitive, v.manager, ...Object.values(v.optional)]) {
  assert.notEqual(await provider.getCode(a), "0x", a);
}

// Run the pinned constructor at the canonical address. eth_call captures the returned runtime.
// The transaction persists constructor effects, including its actual SenderCreator child.
assert.equal(await provider.getCode(v.entryPoint), "0x");
await provider.send("anvil_setNonce", [v.entryPoint, "0x1"]);
await provider.send("anvil_setCode", [v.entryPoint, artifact("EntryPoint").bytecode.object]);
const runtime = await provider.call({ from: relay.address, to: v.entryPoint });
await (await relay.sendTransaction({ to: v.entryPoint, gasLimit: 3_000_000 })).wait();
await provider.send("anvil_setCode", [v.entryPoint, runtime]);
assert.equal(await ep.senderCreator(), v.senderCreator);
assert.equal(await factory.senderCreator(), v.senderCreator);

const [alice, bob, carol, recipient] = Array.from({ length: 4 }, () => Wallet.createRandom());
const initial = [[v.ecdsa, alice.address]];
const sender = await predict(initial);
const account = boot.attach(sender);
await (await relay.sendTransaction({ to: sender, value: parseEther("1") })).wait();
const calls = [{ target: recipient.address, value: 1n, data: "0x" }];
async function submit(op, expectedOwner, expectedNonce) {
  const receipt = await (await ep.handleOps([op], relay.address, { gasLimit: 4_000_000 })).wait();
  const events = await ep.queryFilter(ep.filters.UserOperationEvent(null, sender), receipt.blockNumber, receipt.blockNumber);
  assert.equal(events.length, 1);
  assert.equal(events[0].args.success, true);
  assert.equal(events[0].args.userOpHash, await ep.getUserOpHash(op));
  assert.equal(await ep.getNonce(sender, 0), expectedNonce);
  assert.equal(await account.updateNonce(), expectedNonce);
  assert.equal(getAddress((await account.signers())[0].key), expectedOwner.address);
  assert.equal(await predict(initial), sender);
}
const first = await rotation(account, factory, ep, alice, bob, calls);
assert.notEqual(first.initCode, "0x");
await submit(first, bob, 1n);
assert.equal(await provider.getBalance(recipient.address), 1n);
const second = await rotation(account, factory, ep, bob, carol);
assert.equal(second.initCode, "0x");
assert.equal(second.callData, "0x");
await submit(second, carol, 2n);
assert.equal(await provider.getBalance(recipient.address), 1n);
const deadline = BigInt((await provider.getBlock("latest")).timestamp) + 300n;
await (await signedBatch(account, carol, calls, deadline)).wait();
assert.equal(await account.executionNonce(), 1n);
assert.equal(await account.updateNonce(), 2n);
assert.equal(await provider.getBalance(recipient.address), 2n);
console.log("Passed deployment vectors, first-use rotation + payment, update-only rotation and signed ERC-7821.");
provider.destroy();
