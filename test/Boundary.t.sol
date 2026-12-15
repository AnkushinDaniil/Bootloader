// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {BATCH_OPDATA_MODE} from "leekt/Constants.sol";
import {LeanAccount} from "lean/src/LeanAccount.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {LeanAuth} from "../src/LeanAuth.sol";
import {BootSetup} from "./BootSetup.sol";

contract BoundaryTest is BootSetup {
    function _ordinary(bytes memory cd, uint256 key) internal view returns (PackedUserOperation memory op) {
        op = _op(address(account), "", cd);
        op.signature = _sig(key, account.executionHash(entryPoint.getUserOpHash(op)));
    }

    function _afterLeanSwitch(uint256 key) internal view returns (PackedUserOperation memory op) {
        op = _op(address(account), "", _lean(abi.encodeCall(app.run, ())));
        op.nonce++;
        op.signature = _sig(key, entryPoint.getUserOpHash(op));
    }

    function testReusableExecutionRouteStillWorks() public {
        _receipt(_ordinary(_single(_proven(bob, bobKey)), aliceKey), true);
        assertEq(_epoch(), 1);
        _assertSigners(LeanAccount(payable(address(account))), _list(bob));
        assertFalse(account.isRetired(alice));
    }

    function testOldExecutionApprovalDoesNotReviveWhenSignersRestored() public {
        PackedUserOperation memory stale = _ordinary(_batch(abi.encodeCall(app.run, ())), aliceKey);
        _signed(_single(_proven(bob, bobKey)), aliceKey);
        _signed(_single(_proven(alice, aliceKey)), bobKey);
        _expectFailedOp("AA24 signature error");
        _handle(stale);
        assertEq(app.hits(), 0);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
    }

    function testOneTimeCannotUseExecutionRoute() public {
        PackedUserOperation memory change = _ordinary(_single(_fresh(bob)), aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(LeanAuth.RotationRequired.selector));
        _handle(change);
        _installOnce();
        change = _ordinary(_single(_fresh(makeAddr("next"))), bobKey);
        _expectValidationRevert(0, abi.encodeWithSelector(LeanAuth.RotationRequired.selector));
        _handle(change);
        assertFalse(account.isRetired(bob));
        assertEq(entryPoint.getNonce(address(account), 0), 0);
    }

    // Adapted from test_updatePostBunkerSignerBlockedForBundledBunkerRotation.
    function testPendingOldCallThenUpgradeRejectsWholeBundle() public {
        PackedUserOperation memory first = _ordinary(_batch(abi.encodeCall(app.run, ())), aliceKey);
        bytes memory switchCode = _single(_implementation(address(implementation), ""));
        PackedUserOperation memory second = _op(address(account), "", "");
        second.nonce = 1;
        _authorize(second, switchCode, aliceKey);
        _expectValidationRevert(1, abi.encodeWithSelector(Bootloader.PendingExecution.selector));
        _handleTwo(first, second);
        assertEq(_target(), address(boot));
        assertEq(_epoch(), 0);
        assertEq(app.hits(), 0);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
    }

    function testUpgradeWithPendingCallThenSecondSwitchRejected() public {
        Bootloader other = _compatible();
        bytes memory change = _single(_implementation(address(other), ""));
        PackedUserOperation memory first = _validated(change, _batch(abi.encodeCall(app.run, ())), aliceKey);
        // Sign a genuinely valid second switch against the intended intermediate state.
        uint256 snapshot = vm.snapshotState();
        _signed(change, aliceKey);
        assertEq(_target(), address(other));
        PackedUserOperation memory second = _op(address(account), "", "");
        second.nonce = 1;
        _authorize(second, _single(_implementation(address(implementation), "")), aliceKey);
        assertTrue(vm.revertToState(snapshot));
        _expectValidationRevert(1, abi.encodeWithSelector(Bootloader.PendingExecution.selector));
        _handleTwo(first, second);
        assertEq(_target(), address(boot));
        assertEq(_epoch(), 0);
        assertEq(app.hits(), 0);
    }

    function testUpdateOnlyThenNewAuthorityExecutes() public {
        bytes memory transition = BootloaderCalls.pair(0, _proven(bob, bobKey), address(implementation), "");
        PackedUserOperation memory first = _validated(transition, "", aliceKey);
        PackedUserOperation memory second = _afterLeanSwitch(bobKey);
        _handleTwo(first, second);
        assertEq(_epoch(), 2);
        assertEq(_target(), address(implementation));
        assertEq(app.hits(), 1);
        assertEq(entryPoint.getNonce(address(account), 0), 2);
    }

    function testUpdateOnlyCannotAuthorizeAnotherOperationInSameBundle() public {
        bytes memory change = _single(_proven(bob, bobKey));
        PackedUserOperation memory first = _validated(change, "", aliceKey);
        PackedUserOperation memory second = _op(address(account), "", _batch(abi.encodeCall(app.run, ())));
        second.nonce = 1;
        uint256 before = vm.snapshotState();
        _signed(change, aliceKey);
        bytes32 hash = account.executionHash(entryPoint.getUserOpHash(second));
        assertTrue(vm.revertToState(before));

        // Even a signature over the correct post-rotation state from the old
        // key cannot use the first operation's validation.
        second.signature = _sig(aliceKey, hash);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
        _handleTwo(first, second);
        assertEq(_epoch(), 0);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        assertEq(app.hits(), 0);

        second.signature = _sig(bobKey, hash);
        _handleTwo(first, second);
        assertEq(_epoch(), 1);
        assertEq(entryPoint.getNonce(address(account), 0), 2);
        assertEq(app.hits(), 1);
        _assertSigners(LeanAccount(payable(address(account))), _list(bob));
    }

    function testLaterValidationFailureRestoresBothNoncesCodeKeysAndRetirement() public {
        _installOnce();
        bytes memory transition = BootloaderCalls.pair(1, _proven(alice, aliceKey), address(implementation), "");
        PackedUserOperation memory first = _validated(transition, "", bobKey);
        PackedUserOperation memory second = _afterLeanSwitch(bobKey);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
        _handleTwo(first, second);
        assertEq(_epoch(), 1);
        assertEq(_target(), address(boot));
        assertFalse(account.isRetired(bob));
        _assertSigners(LeanAccount(payable(address(account))), _once(bob));
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        assertEq(app.hits(), 0);
    }

    function testPendingAuthorizationBoundToCurrentHash() public {
        this._withinOneTransaction();
    }

    function testIncomingHandoffChecksItsOwnBatchAtDispatch() public {
        Bootloader other = _compatible();
        bytes memory change = _single(_implementation(address(other), ""));
        bytes memory batch = abi.encodeCall(
            Bootloader.execute, (BATCH_OPDATA_MODE, abi.encode(_calls(abi.encodeCall(app.run, ())), change))
        );
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        _receipt(_validated(change, batch, aliceKey), false);
        assertEq(_target(), address(other));
        assertEq(_epoch(), 1);
    }

    function _withinOneTransaction() external {
        bytes memory cd = _batch(abi.encodeCall(app.run, ()));
        PackedUserOperation memory op = _ordinary(cd, aliceKey);
        bytes32 hash = entryPoint.getUserOpHash(op);
        Bootloader other = _compatible();
        vm.startPrank(address(entryPoint));
        assertEq(account.validateUserOp(op, hash, 0), 0);
        bytes memory getter = abi.encodeCall(IEntryPoint.getCurrentUserOpHash, ());
        vm.mockCall(address(entryPoint), getter, abi.encode(bytes32(uint256(1))));
        (bool ok,) = address(account).call(cd);
        assertFalse(ok);
        vm.mockCall(address(entryPoint), getter, abi.encode(hash));
        (ok,) = address(account).call(_batch(abi.encodeCall(app.fail, ())));
        assertFalse(ok);
        // A compatible implementation also checks the intended code address.
        vm.store(address(account), ERC1967Utils.IMPLEMENTATION_SLOT, bytes32(uint256(uint160(address(other)))));
        (ok,) = address(account).call(cd);
        assertFalse(ok);
        vm.store(address(account), ERC1967Utils.IMPLEMENTATION_SLOT, bytes32(uint256(uint160(address(boot)))));
        (ok,) = address(account).call(cd);
        assertTrue(ok);
        (ok,) = address(account).call(cd);
        assertFalse(ok);
        vm.stopPrank();
        assertEq(app.hits(), 1);
    }
}
