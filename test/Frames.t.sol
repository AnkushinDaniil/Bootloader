// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {FrameModel, Secp256k1VerifierModel} from "lean/test/frame/FrameModel.sol";
import {LeanAccount} from "lean/src/LeanAccount.sol";
import {LeanSphincsSigner} from "lean/test/utils/LeanSphincsSigner.sol";
import {LeanFrameAccount} from "lean/src/frame/LeanFrameAccount.sol";
import {BootSetup} from "./BootSetup.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {Bootloader} from "../src/Bootloader.sol";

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
    function testPqOnlyFrameBootstrap() public {
        vm.etch(address(entryPoint), "");
        LeanSphincsSigner.Key memory key = _key("native");
        LeanAccount.Signer[] memory initial = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        address predicted = deployer.getAddress(initial);
        FrameModel model = new FrameModel();
        vm.etch(boot.frameLogic().frameHelper(), address(new ModelInstructions(model)).code);
        bytes32 hash = keccak256(abi.encode("first PQ frame transaction", predicted));
        model.begin(predicted, hash);
        (address proof, bytes32 frameKey) = boot.frameLogic().frameClaim(leanSphincsVerifier, initial[0].key);
        model.proofFrame(proof, frameKey, 0, bytes.concat(initial[0].key, LeanSphincsSigner.sign(key, hash, 0)));
        vm.prank(address(0xaa));
        assertEq(deployer.deployForFrame(initial), predicted);
        model.verifyFrame(3);
        vm.prank(address(0xaa));
        Bootloader(payable(predicted)).verifyFrame();
        assertTrue(model.senderApproved());
        _assertSigners(LeanAccount(payable(predicted)), initial);
    }

    function testFirstFrameDeploymentWithoutEntryPoint() public {
        vm.etch(address(entryPoint), "");
        address predicted = deployer.getAddress(_list(bob));
        assertEq(predicted.code.length, 0);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        deployer.deployForFrame(_list(bob));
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
        account = Bootloader(payable(deployer.deployForFrame(_list(bob))));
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
        vm.expectPartialRevert(LeanFrameAccount.MissingClaim.selector);
        vm.prank(address(0xaa));
        account.verifyFrame();
        assertEq(account.updateNonce(), 0);
    }
}
