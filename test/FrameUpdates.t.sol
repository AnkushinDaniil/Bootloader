// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {FrameLogic} from "../src/FrameLogic.sol";

import {FrameModel, Secp256k1VerifierModel} from "./FrameModel.sol";
import {ModelInstructions} from "./Frames.t.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {LeanAuth} from "../src/LeanAuth.sol";
import {BootSetup} from "./BootSetup.sol";

contract FrameUpdatesTest is BootSetup {
    FrameModel internal model;
    address internal helper;

    function setUp() public override {
        super.setUp();
        _installOnce();
        vm.etch(address(entryPoint), "");
        model = new FrameModel();
        helper = boot.frameLogic().frameHelper();
        vm.etch(helper, address(new ModelInstructions(model)).code);
        vm.etch(SECP256K1_VERIFIER, address(new Secp256k1VerifierModel()).code);
    }

    function _prove(bytes memory change, Bootloader.Action memory action) private {
        bytes32 digest = keccak256(abi.encodeCall(Bootloader.updateAndTry, (change, action)));
        model.begin(address(account), digest);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(bobKey, digest);
        model.proofFrame(SECP256K1_VERIFIER, bytes32(uint256(uint160(bob))), 0, abi.encodePacked(v - 27, r, s));
        model.verifyFrame(3);
    }

    function testOnlySenderPerformsUpdateBeforeIsolatedFailure() public {
        bytes memory change = _single(_fresh(makeAddr("next")));
        Bootloader.Action memory action = Bootloader.Action(address(app), 0, 60000, abi.encodeCall(app.fail, ()));
        _prove(change, action);
        vm.prank(address(0xaa));
        account.verifyFrame();
        assertTrue(model.senderApproved());
        assertEq(_epoch(), 1);
        assertFalse(account.isRetired(bob));
        vm.prank(address(account));
        assertFalse(account.updateAndTry(change, action));
        assertTrue(account.isRetired(bob));
        assertEq(_epoch(), 2);
    }

    function testRejectedUpdateNeverCallsApplication() public {
        bytes memory change = _single(_proven(alice, bobKey));
        Bootloader.Action memory action = Bootloader.Action(address(app), 0, 60000, abi.encodeCall(app.run, ()));
        _prove(change, action);
        vm.prank(address(0xaa));
        account.verifyFrame();
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        vm.prank(address(account));
        vm.expectRevert(abi.encodeWithSelector(LeanAuth.InvalidProof.selector, 0));
        account.updateAndTry(change, action);
        assertEq(_epoch(), 1);
        assertFalse(account.isRetired(bob));
    }

    function testAdditionalFrameOrExternalSenderTargetRejected() public {
        bytes memory change = _single(_fresh(makeAddr("next")));
        Bootloader.Action memory action = Bootloader.Action(address(app), 0, 60000, abi.encodeCall(app.run, ()));
        _prove(change, action);
        vm.mockCall(helper, abi.encodePacked(uint8(1), uint256(9)), abi.encode(uint256(4)));
        vm.expectRevert(FrameLogic.InvalidFrame.selector);
        vm.prank(address(0xaa));
        account.verifyFrame();
        vm.clearMockedCalls();
        vm.mockCall(helper, abi.encodePacked(uint8(2), uint256(0), uint256(2)), abi.encode(address(app)));
        vm.expectRevert(FrameLogic.InvalidFrame.selector);
        vm.prank(address(0xaa));
        account.verifyFrame();
        assertFalse(model.senderApproved());
        assertEq(app.hits(), 0);
    }
}
