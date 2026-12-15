// Derive the deployment addresses independently from the Foundry build, without RPC.
import { readFileSync } from "node:fs";
import { AbiCoder, Interface, ZeroHash, concat, getCreateAddress, getCreate2Address, keccak256 } from "ethers";

const abi = AbiCoder.defaultAbiCoder();
const artifact = (name, file = name) => JSON.parse(readFileSync(`out/${file}.sol/${name}.json`));
const code = (name, file) => artifact(name, file).bytecode.object;
const deployer = "0x4e59b44847b379578588920cA78FbF26c0B4956C";
const deterministic = init => getCreate2Address(deployer, ZeroHash, keccak256(init));
const child = (from, nonce) => getCreateAddress({ from, nonce });
const factoryCode = code("BootloaderFactory");
const factory = deterministic(factoryCode);
const bootloader = child(factory, 5);
const leanSphincs = child(factory, 3);
const frames = child(factory, 4);
const initial = [[leanSphincs, "0x" + "11".repeat(36)]];
const init = new Interface(artifact("Bootloader").abi).encodeFunctionData("initialize", [initial]);
const creation = concat([code("ERC1967Proxy"), abi.encode(["address", "bytes"], [bootloader, init])]);
const entryPoint = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";
const leanCode = JSON.parse(readFileSync("test/fixtures/LeanAccount.json")).bytecode.object;
const lean = deterministic(concat([leanCode, abi.encode(["address"], [entryPoint])]));
const installer = deterministic(concat([code("LeanHandoff"), abi.encode(["address", "address"], [bootloader, lean])]));
const bunker = name => deterministic(concat([code(name, "BunkerHandoffs"), abi.encode(["address"], [bootloader])]));

console.log(JSON.stringify({
  deployer, salt: ZeroHash, factoryInitCodeHash: keccak256(factoryCode), factory, bootloader,
  ecdsa: child(factory, 1), oneTime: child(factory, 2), leanSphincs, primitive: child(leanSphincs, 1),
  frames, frameHelper: child(frames, 1), frameProof: child(frames, 2),
  initial, proxyInitCodeHash: keccak256(creation), account: getCreate2Address(factory, ZeroHash, keccak256(creation)),
  entryPoint, senderCreator: child(entryPoint, 1), manager: deterministic(code("UpdateManager")),
  optional: {
    lean, installer, leanEcdsa: child(installer, 1), leanSphincs: child(installer, 2),
    leekt: bunker("LeektBunkerHandoff"), yoav: bunker("YoavBunkerHandoff")
  }
}, null, 2));
