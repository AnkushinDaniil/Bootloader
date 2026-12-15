// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {RLP} from "@openzeppelin/contracts/utils/RLP.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanSphincsSigner} from "lean/test/utils/LeanSphincsSigner.sol";
import {BootloaderFactory} from "../../src/BootloaderFactory.sol";
import {LeanAuth} from "../../src/LeanAuth.sol";
import {Signer} from "../../src/Signer.sol";
import {FactoryAdapter} from "../../src/transports/FactoryAdapters.sol";
import {PrototypeSetup} from "./PrototypeSetup.sol";

/// @dev Four independent cold first uses. Measure the outer transaction separately from EntryPoint's accounting.
contract FirstUseCosts is PrototypeSetup {
    using RLP for RLP.Encoder;

    uint256 private constant SUBMITTER = 0xb00d;
    BootloaderFactory private integrated;

    function setUp() public override {
        _base();
        _setup4337();
        integrated = BootloaderFactory(_deploy("BootloaderFactory.sol:BootloaderFactory", ""));
        vm.fee(1 gwei);
        vm.deal(vm.addr(SUBMITTER), 1 ether);
        vm.deal(BUNDLER, 1 ether); // Already-existing beneficiary, separate from transaction payer.
    }

    function testIntegratedECDSA() public {
        _measure(false, false);
    }

    function testPrototypeECDSA() public {
        _measure(true, false);
    }

    function testIntegratedLeanSphincs() public {
        _measure(false, true);
    }

    function testPrototypeLeanSphincs() public {
        _measure(true, true);
    }

    function _sign(LeanSphincsSigner.Key memory key, bytes32 digest) private pure returns (bytes memory) {
        if (key.b == 0) return _sig(OWNER_KEY, digest);
        return _pack(LeanSphincsSigner.sign(key, digest, 0));
    }

    function _measure(bool prototype, bool pq) private {
        LeanAuth initialCode = prototype ? LeanAuth(address(core)) : LeanAuth(address(integrated.implementation()));
        LeanSphincsSigner.Key memory key;
        Signer[] memory list = new Signer[](1);
        if (pq) {
            key = LeanSphincsSigner.keygen(keccak256("bootloader measurement"), 5);
            list[0] = Signer(initialCode.leanSphincsVerifier(), abi.encodePacked(key.pkSeed, key.pkRoot));
        } else {
            list[0] = Signer(initialCode.ecdsaVerifier(), abi.encodePacked(owner));
        }

        bytes memory init;
        address sender;
        if (prototype) {
            sender = issuer.getAddress(list);
            bytes memory setup = _single(0, _code(address(only4337), _activate(list)));
            bytes memory signature = _sign(key, _installationHash(address(adapter4337), list, setup));
            assertEq(signature.length, pq ? 5648 : 67);
            init = abi.encodePacked(
                address(adapter4337), abi.encodeCall(FactoryAdapter.createAccount, (list, setup, signature))
            );
        } else {
            sender = integrated.getAddress(list);
            init = abi.encodePacked(address(integrated), abi.encodeCall(integrated.createAccount, list));
        }
        vm.deal(sender, 5 ether);
        PackedUserOperation memory op = _op(sender, init, _mark());
        if (pq) {
            op.accountGasLimits = bytes32((uint256(2_000_000) << 128) | 180_000);
            op.preVerificationGas = 250_000;
        }
        address receiver = prototype ? address(only4337) : address(initialCode);
        uint256 epoch = prototype ? 1 : 0;
        bytes32 state = keccak256(abi.encode(receiver, epoch, list));
        op.signature = _sign(key, _executionHash(op, state));
        assertEq(op.signature.length, pq ? 5648 : 67);
        assertEq(sender.code.length, 0);
        _submit(op);
        assertEq(LeanAuth(sender).authorityHash(), state);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), sender);
        assertEq(abi.encode(op).length > 8192, prototype && pq);
    }

    function _transaction(bytes memory payload) private pure returns (RLP.Encoder memory) {
        return RLP.encoder()
            .push(uint256(0))
            .push(uint256(1 gwei))
            .push(uint256(4_000_000))
            .push(EP)
            .push(uint256(0))
            .push(payload);
    }

    function _submit(PackedUserOperation memory op) private {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        bytes memory payload = abi.encodeCall(ep.handleOps, (ops, payable(BUNDLER)));
        // EIP-155, fixed gas price. Use the same separate transaction payer and beneficiary on Anvil.
        bytes32 hash = keccak256(_transaction(payload).push(block.chainid).push(uint256(0)).push(uint256(0)).encode());
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SUBMITTER, hash);
        bytes memory raw = _transaction(payload).push(2 * block.chainid + 8 + v).push(r).push(s).encode();
        address payer = vm.addr(SUBMITTER);
        // Optional local Anvil cross-check uses these exact transactions and contract addresses.
        if (vm.envOr("BOOTLOADER_EXPORT_COSTS", false)) {
            console2.log("tx", vm.toString(raw));
            console2.log("payer", payer);
            console2.log("proxy", op.sender);
            console2.log("marker", address(marker));
        }
        vm.recordLogs();
        vm.executeTransaction(raw);
        uint256 charged = _readEvent(op, true);
        assertEq(vm.getNonce(payer), 1);
        console2.log("initCode bytes", op.initCode.length);
        console2.log("abi.encode(op) bytes", abi.encode(op).length);
        console2.log("handleOps calldata bytes", payload.length);
        console2.log("UserOperationEvent actualGasUsed", charged);
    }
}
