// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanAccount} from "lean/src/LeanAccount.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {UpdateManager} from "../src/UpdateManager.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {LeanAuth} from "../src/LeanAuth.sol";
import {BootSetup} from "./BootSetup.sol";

contract RevertingManager is UpdateManager {
    error HookFailure();

    function _afterRedemption() internal pure override {
        revert HookFailure();
    }
}

contract ActionsTest is BootSetup {
    function _action(bytes memory data) internal view returns (Bootloader.Action memory) {
        return Bootloader.Action(address(app), 0, 75000, data);
    }

    function _permit(bytes memory change, Bootloader.Action memory action, address executor, uint256 key)
        internal
        view
        returns (bytes memory)
    {
        return _sig(key, account.tryHash(change, executor, address(this), action, DEADLINE));
    }

    function testSignedActionRevertAndReplay() public {
        _installOnce();
        bytes memory change = _single(_fresh(makeAddr("unused")));
        Bootloader.Action memory action = _action(abi.encodeCall(app.fail, ()));
        bytes memory sig = _permit(change, action, address(this), bobKey);
        vm.expectEmit(true, true, false, true, address(account));
        emit Bootloader.ApplicationResult(keccak256(change), address(app), false);
        assertFalse(account.executeWithAction(change, address(this), action, DEADLINE, sig));
        assertEq(_epoch(), 2);
        assertTrue(account.isRetired(bob));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithAction(change, address(this), action, DEADLINE, sig);
    }

    function testDirectSignedActionGasExhaustionAfterUpgrade() public {
        bytes memory change = BootloaderCalls.pair(0, _proven(bob, bobKey), address(implementation), "");
        Bootloader.Action memory action = _action(abi.encodeCall(app.exhaust, ()));
        bytes memory sig = _permit(change, action, address(this), aliceKey);
        vm.expectCall(address(app), abi.encodeCall(app.exhaust, ()), 1);
        assertFalse(account.executeWithAction{gas: 600000}(change, address(this), action, DEADLINE, sig));
        assertEq(_target(), address(implementation));
        assertEq(_epoch(), 2);
        _assertSigners(LeanAccount(payable(address(account))), _list(bob));
    }

    function testOnlySignedActionAuthorizedIncludingGasAndDeadline() public {
        bytes memory change = _single(_fresh(bob));
        Bootloader.Action memory action = _action(abi.encodeCall(app.run, ()));
        bytes memory sig = _permit(change, action, address(this), aliceKey);
        action.gasLimit++;
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithAction(change, address(this), action, DEADLINE, sig);
        action.gasLimit--;
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithAction(change, address(this), action, DEADLINE - 1, sig);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithAction(change, bob, action, DEADLINE, sig);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(change, DEADLINE, sig);
        assertEq(_epoch(), 0);
        assertEq(app.hits(), 0);
        assertTrue(account.executeWithAction(change, address(this), action, DEADLINE, sig));
        assertEq(app.hits(), 1);
        assertEq(_epoch(), 1);
    }

    function testActionCannotRunWhenMandatoryTransitionFails() public {
        bytes memory change = _single(_proven(bob, aliceKey));
        Bootloader.Action memory action = _action(abi.encodeCall(app.run, ()));
        bytes memory sig = _permit(change, action, address(this), aliceKey);
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        vm.expectRevert(abi.encodeWithSelector(LeanAuth.InvalidProof.selector, 0));
        account.executeWithAction(change, address(this), action, DEADLINE, sig);
        assertEq(_epoch(), 0);
        assertEq(app.hits(), 0);
    }

    function testSelfCallIsolatesActionAndSpendsOneTime() public {
        _installOnce();
        bytes memory change = _single(_fresh(makeAddr("next")));
        Bootloader.Action memory action = _action(abi.encodeCall(app.fail, ()));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        account.updateAndTry(change, action);
        vm.prank(address(account));
        assertFalse(account.updateAndTry(change, action));
        assertEq(_epoch(), 2);
        assertTrue(account.isRetired(bob));
    }

    function _redemption(UpdateManager manager, bytes memory application)
        internal
        view
        returns (bytes[] memory contexts, bytes32[] memory modes, bytes[] memory executions)
    {
        bytes memory change = _single(_fresh(address(0xcafe)));
        Bootloader.Action memory action = _action(application);
        bytes memory sig = _permit(change, action, address(manager), bobKey);
        contexts = new bytes[](1);
        modes = new bytes32[](1);
        executions = new bytes[](1);
        contexts[0] = abi.encode(UpdateManager.Permission(account, change, action.gasLimit, DEADLINE, sig));
        modes[0] = manager.SINGLE_TRY();
        executions[0] = abi.encodePacked(address(app), uint256(0), application);
    }

    function test7710RevertingApplicationSettledRedemption() public {
        _installOnce();
        UpdateManager manager = new UpdateManager();
        (bytes[] memory contexts, bytes32[] memory modes, bytes[] memory executions) =
            _redemption(manager, abi.encodeCall(app.fail, ()));
        bytes32 hash = keccak256("delegation");
        assertEq(account.isValidSignature(hash, _ecdsa(bobKey, hash)), bytes4(0xffffffff));
        assertFalse(account.isRetired(bob));
        vm.expectEmit(true, true, false, true, address(manager));
        emit UpdateManager.Redeemed(address(account), address(this), false);
        manager.redeemDelegations(contexts, modes, executions);
        assertTrue(account.isRetired(bob));
        assertEq(_epoch(), 2);
        _assertSigners(LeanAccount(payable(address(account))), _once(address(0xcafe)));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        manager.redeemDelegations(contexts, modes, executions);
    }

    function test7710OuterHookRollsBackEvenSuccessfulApplication() public {
        _installOnce();
        UpdateManager manager = new RevertingManager();
        (bytes[] memory contexts, bytes32[] memory modes, bytes[] memory executions) =
            _redemption(manager, abi.encodeCall(app.run, ()));
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 1);
        vm.expectRevert(RevertingManager.HookFailure.selector);
        manager.redeemDelegations(contexts, modes, executions);
        assertEq(app.hits(), 0);
        assertEq(_epoch(), 1);
        assertFalse(account.isRetired(bob));
        _assertSigners(LeanAccount(payable(address(account))), _once(bob));
    }

    function test7710SecondRedemptionFailureRollsBackFirst() public {
        _installOnce();
        UpdateManager manager = new UpdateManager();
        (bytes[] memory one, bytes32[] memory mode, bytes[] memory call) =
            _redemption(manager, abi.encodeCall(app.run, ()));
        bytes[] memory contexts = new bytes[](2);
        bytes32[] memory modes = new bytes32[](2);
        bytes[] memory executions = new bytes[](2);
        for (uint256 i; i < 2; ++i) {
            contexts[i] = one[0];
            modes[i] = mode[0];
            executions[i] = call[0];
        }
        // The first redemption executes. Its replay as the second item is fatal.
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 1);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        manager.redeemDelegations(contexts, modes, executions);
        assertEq(app.hits(), 0);
        assertEq(_epoch(), 1);
        assertFalse(account.isRetired(bob));
        _assertSigners(LeanAccount(payable(address(account))), _once(bob));
    }

    function test7710ManagerDelegateModeAndCalldataBound() public {
        _installOnce();
        UpdateManager manager = new UpdateManager();
        UpdateManager other = new UpdateManager();
        (bytes[] memory contexts, bytes32[] memory modes, bytes[] memory executions) =
            _redemption(manager, abi.encodeCall(app.run, ()));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        other.redeemDelegations(contexts, modes, executions);
        vm.prank(alice);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        manager.redeemDelegations(contexts, modes, executions);
        modes[0] = 0;
        vm.expectRevert(UpdateManager.InvalidRedemption.selector);
        manager.redeemDelegations(contexts, modes, executions);
        modes[0] = manager.SINGLE_TRY();
        executions[0] = bytes.concat(executions[0], hex"ff");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        manager.redeemDelegations(contexts, modes, executions);
        assertEq(_epoch(), 1);
        assertFalse(account.isRetired(bob));
    }
}
