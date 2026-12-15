// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Signer} from "../src/Signer.sol";
import {FrameModel, Secp256k1VerifierModel} from "./FrameModel.sol";
import {LeanSphincsSigner} from "lean/test/utils/LeanSphincsSigner.sol";
import {FrameLogic} from "../src/FrameLogic.sol";
import {BootSetup} from "./BootSetup.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {StandardOnly} from "./StandardOnly.sol";

contract WithFrameClaim is StandardOnly {
    function frameClaim(bytes calldata key) external pure returns (address, bytes32) {
        return (address(0x81a1), bytes32(uint256(uint160(bytes20(key)))));
    }
}

/// Substitute the draft instructions only. The account, proxy, claim mapping,
/// approval checks, and delegation to the helper run through their normal code.
contract ModelInstructions {
    FrameModel private immutable MODEL;

    constructor(FrameModel model) {
        MODEL = model;
    }

    fallback(bytes calldata data) external returns (bytes memory) {
        uint256 arg = uint256(bytes32(data[1:33]));
        if (data[0] == 0x01 && arg == 8) return abi.encode(MODEL.sigHash());
        if (data[0] == 0x01 && arg == 9) return abi.encode(uint256(3));
        if (data[0] == 0x01 && arg == 10) return abi.encode(uint256(1));
        if (data[0] == 0x02 && arg == 0) return abi.encode(MODEL.sender());
        if (data[0] == 0x02 && arg == 2) return abi.encode(uint256(2));
        if (data[0] == 0x02 && arg == 6) return abi.encode(MODEL.allowedScope());
        if (data[0] == 0x03) {
            return abi.encode(MODEL.hasClaim(address(uint160(arg)), bytes32(data[33:65]), bytes32(data[65:97])));
        }
        if (data[0] == 0x04) {
            MODEL.approve(arg);
            return "";
        }
        revert();
    }
}

contract FramesTest is BootSetup {
    function testAllClaimsRequiredAndExtensionIndependentOfSignatureABI() public {
        FrameModel model = new FrameModel();
        vm.etch(boot.frameLogic().frameHelper(), address(new ModelInstructions(model)).code);
        vm.etch(SECP256K1_VERIFIER, address(new Secp256k1VerifierModel()).code);
        Signer[] memory initial = new Signer[](2);
        initial[0] = _list(alice)[0];
        for (uint256 i; i < 2; ++i) {
            StandardOnly verifier = i == 0 ? new StandardOnly() : new WithFrameClaim();
            initial[1] = Signer(verifier, abi.encodePacked(bob));
            account = Bootloader(payable(_deployBoot(initial)));
            bytes32 hash = keccak256(abi.encode("frame", address(account)));
            model.begin(address(account), hash);
            _prove(model, alice, aliceKey, hash);
            _prove(model, bob, bobKey, hash);
            model.verifyFrame(3);
            vm.expectCall(address(verifier), abi.encodePacked(verifier.verify.selector), 0);
            if (i == 0) vm.expectRevert(abi.encodeWithSelector(FrameLogic.NoFrameVerifier.selector, 1));
            vm.prank(address(0xaa));
            account.verifyFrame();
            assertEq(model.senderApproved(), i == 1);
            assertEq(account.updateNonce(), 0);
        }
    }

    function _prove(FrameModel model, address who, uint256 key, bytes32 hash) private {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        model.proofFrame(SECP256K1_VERIFIER, bytes32(uint256(uint160(who))), 0, abi.encodePacked(v - 27, r, s));
    }

    function testPqOnlyFrameBootstrap() public {
        vm.etch(address(entryPoint), "");
        LeanSphincsSigner.Key memory key = _key("native");
        Signer[] memory initial = new Signer[](1);
        initial[0] = Signer(boot.leanSphincsVerifier(), _publicKey(key));
        address predicted = deployer.getAddress(initial);
        FrameModel model = new FrameModel();
        vm.etch(boot.frameLogic().frameHelper(), address(new ModelInstructions(model)).code);
        bytes32 hash = keccak256(abi.encode("first PQ frame transaction", predicted));
        model.begin(predicted, hash);
        (address proof, bytes32 frameKey) = boot.frameLogic().frameClaim(boot.leanSphincsVerifier(), initial[0].key);
        model.proofFrame(proof, frameKey, 0, bytes.concat(initial[0].key, LeanSphincsSigner.sign(key, hash, 0)));
        vm.prank(address(0xaa));
        assertEq(deployer.createAccount(initial), predicted);
        model.verifyFrame(3);
        vm.prank(address(0xaa));
        Bootloader(payable(predicted)).verifyFrame();
        assertTrue(model.senderApproved());
        _assertNative(predicted, initial);
    }

    function testFirstFrameDeploymentWithoutEntryPoint() public {
        vm.etch(address(entryPoint), "");
        address predicted = deployer.getAddress(_list(bob));
        assertEq(predicted.code.length, 0);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        deployer.createAccount(_list(bob));
        FrameModel model = new FrameModel();
        vm.etch(boot.frameLogic().frameHelper(), address(new ModelInstructions(model)).code);
        vm.etch(SECP256K1_VERIFIER, address(new Secp256k1VerifierModel()).code);
        // A Frames-capable destination on the chain with no EntryPoint.
        Bootloader destination = _compatible();
        bytes memory execution = BootloaderCalls.both(0, _once(alice), address(destination), "");
        bytes32 hash = keccak256(abi.encode(predicted, execution));
        model.begin(predicted, hash);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(bobKey, hash);
        model.proofFrame(SECP256K1_VERIFIER, bytes32(uint256(uint160(bob))), 0, abi.encodePacked(v - 27, r, s));
        vm.prank(address(0xaa));
        account = Bootloader(payable(deployer.createAccount(_list(bob))));
        assertEq(address(account), predicted);
        model.verifyFrame(3);
        vm.prank(address(0xaa));
        account.verifyFrame();
        assertTrue(model.senderApproved());
        assertEq(model.payer(), predicted);
        assertEq(account.updateNonce(), 0);
        assertEq(_target(), address(boot));

        // The protocol supplies msg.sender in the subsequent SENDER frame.
        vm.prank(predicted);
        (bool success,) = predicted.call(execution);
        assertTrue(success);
        assertEq(_target(), address(destination));
        assertEq(account.signers()[0].key, abi.encodePacked(alice));
        assertEq(deployer.getAddress(_list(bob)), predicted);

        hash = keccak256("next frame transaction");
        model.begin(predicted, hash);
        (v, r, s) = vm.sign(aliceKey, hash);
        model.proofFrame(SECP256K1_VERIFIER, bytes32(uint256(uint160(alice))), 0, abi.encodePacked(v - 27, r, s));
        model.verifyFrame(3);
        vm.prank(address(0xaa));
        account.verifyFrame();
        assertTrue(model.senderApproved());
    }

    function testVerifyRequiresFrameContextAndCurrentClaims() public {
        vm.expectRevert(Bootloader.Unauthorized.selector);
        account.verifyFrame();
        vm.prank(address(0xaa));
        vm.expectRevert();
        account.verifyFrame{gas: 200000}();
        FrameModel model = new FrameModel();
        vm.etch(boot.frameLogic().frameHelper(), address(new ModelInstructions(model)).code);
        model.begin(address(account), keccak256("test"));
        model.verifyFrame(3);
        vm.expectPartialRevert(FrameLogic.MissingClaim.selector);
        vm.prank(address(0xaa));
        account.verifyFrame();
        assertEq(account.updateNonce(), 0);
    }
}
