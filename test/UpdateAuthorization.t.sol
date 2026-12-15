// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {SlotDerivation} from "@openzeppelin/contracts/utils/SlotDerivation.sol";
import {LeanAccount} from "lean/src/LeanAccount.sol";
import {BunkerAccount} from "leekt/BunkerAccount.sol";
import {BATCH_MODE} from "leekt/Constants.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {Destinations} from "../src/Destinations.sol";
import {LeanAuth} from "../src/LeanAuth.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {BootSetup} from "./BootSetup.sol";

contract UpdateAuthorizationTest is BootSetup {
    function _untouched() private view {
        assertEq(_epoch(), 0);
        assertEq(_target(), address(boot));
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        assertEq(app.hits(), 0);
        _assertSigners(LeanAccount(payable(address(account))), _list(alice));
    }

    function _reject(PackedUserOperation memory op) private {
        _expectFailedOp("AA24 signature error");
        _handle(op);
        _untouched();
    }

    function testBadAuthorityAndInvalidProofNeverReachApplication() public {
        bytes memory application = _lean(abi.encodeCall(app.run, ()));
        bytes memory change = BootloaderCalls.pair(0, _proven(bob, bobKey), address(targets.lean()), "");
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        _reject(_validated(change, application, bobKey));
        change = BootloaderCalls.pair(0, _proven(bob, aliceKey), address(targets.lean()), "");
        PackedUserOperation memory op = _validated(change, application, aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(LeanAuth.InvalidProof.selector, 0));
        _handle(op);
        _untouched();
        change = BootloaderCalls.pair(0, _keys(bob), address(targets.lean()), "");
        op = _validated(change, application, aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(LeanAuth.InvalidProof.selector, 0));
        _handle(op);
        _untouched();
    }

    function testInitializerFailureRestoresCodeNonceKeysAndRetirement() public {
        _installOnce();
        // Previously initialized proxy. The canonical setup passes policy checks,
        // then the real Bunker initializer rejects it after the ERC-1967 write.
        bytes32 initializable = SlotDerivation.erc7201Slot("openzeppelin.storage.Initializable");
        vm.store(address(account), initializable, bytes32(uint256(1)));
        address next = makeAddr("unused");
        bytes memory init = abi.encodeCall(BunkerAccount.initialize, (next, address(0)));
        bytes memory change = BootloaderCalls.pair(1, _fresh(next), address(targets.bunker()), init);
        PackedUserOperation memory op = _validated(change, _batch(abi.encodeCall(app.run, ())), bobKey);
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        vm.expectCall(address(targets.bunker()), init);
        _expectValidationRevert(0, abi.encodeWithSelector(Initializable.InvalidInitialization.selector));
        _handle(op);
        assertEq(_target(), address(boot));
        assertEq(_epoch(), 1);
        _assertSigners(LeanAccount(payable(address(account))), _once(bob));
        assertFalse(account.isRetired(bob));
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        assertEq(app.hits(), 0);
    }

    function testRejectedFollowUpUndoesSuccessfulInitializerAndAllKeys() public {
        _installOnce();
        address next = makeAddr("destination");
        bytes memory init = abi.encodeCall(BunkerAccount.initialize, (next, address(0)));
        bytes memory change = BootloaderCalls.pair(1, _fresh(next), address(targets.bunker()), init);
        // This call is meaningful on Lean but invalid on the selected Bunker.
        PackedUserOperation memory op = _validated(change, _lean(abi.encodeCall(app.run, ())), bobKey);
        vm.expectCall(address(targets.bunker()), init);
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        _expectValidationRevert(0, abi.encodeWithSelector(Destinations.InvalidApplication.selector));
        _handle(op);
        assertEq(_epoch(), 1);
        assertEq(_target(), address(boot));
        assertFalse(account.isRetired(bob));
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        _assertSigners(LeanAccount(payable(address(account))), _once(bob));
        assertEq(vm.load(address(account), SlotDerivation.erc7201Slot("openzeppelin.storage.Initializable")), 0);
        assertEq(vm.load(address(account), SlotDerivation.erc7201Slot("bunker.storage.BunkerAccount")), 0);
    }

    function testUnsupportedInitializerAndEmptyBatchRejected() public {
        bytes memory application = _batch(abi.encodeCall(app.run, ()));
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        bytes memory change = _single(_implementation(address(app), abi.encodeCall(app.run, ())));
        PackedUserOperation memory op = _validated(change, application, aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(Destinations.UnsupportedDestination.selector));
        _handle(op);
        _untouched();
        change = _single(_implementation(address(targets.lean()), abi.encodeCall(app.run, ())));
        op = _validated(change, application, aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(Destinations.InvalidInitialization.selector));
        _handle(op);
        _untouched();
        change = _single(_fresh(bob));
        bytes memory empty = abi.encodeCall(Bootloader.execute, (BATCH_MODE, abi.encode(new BaseAccount.Call[](0))));
        op = _validated(change, empty, aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(Destinations.InvalidApplication.selector));
        _handle(op);
        _untouched();
    }

    function testSignedBunkerInitializerMustMatchNewKeys() public {
        address next = makeAddr("not the installed key");
        bytes memory init = abi.encodeCall(BunkerAccount.initialize, (next, address(0)));
        bytes memory execution = BootloaderCalls.pair(0, _fresh(bob), address(targets.bunker()), init);
        PackedUserOperation memory op = _validated(execution, _batch(abi.encodeCall(app.run, ())), aliceKey);
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        _expectValidationRevert(0, abi.encodeWithSelector(Destinations.InvalidInitialization.selector));
        _handle(op);
        _untouched();
    }

    function testBunkerCannotInheritAConsumedOrPendingNonceLane() public {
        uint192 lane = uint192(uint160(bob));
        uint256 firstNonce = entryPoint.getNonce(address(account), lane);
        bytes memory init = abi.encodeCall(BunkerAccount.initialize, (bob, address(0)));
        bytes memory change = BootloaderCalls.pair(0, _fresh(bob), address(targets.bunker()), init);
        PackedUserOperation memory op = _op(address(account), "", "");
        op.nonce = firstNonce;
        _authorize(op, change, aliceKey);
        bytes memory reason = abi.encodeWithSelector(Destinations.UnavailableBunkerNonce.selector, bob);
        _expectValidationRevert(0, reason);
        _handle(op);
        _untouched();
        assertEq(entryPoint.getNonce(address(account), lane), firstNonce);

        // A lane consumed before migration is equally unusable as an initial
        // Bunker credential. Spend it with a real, unrelated operation.
        op.callData = _batch(abi.encodeCall(app.run, ()));
        op.signature = _sig(aliceKey, account.executionHash(entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(entryPoint.getNonce(address(account), lane), firstNonce + 1);
        assertEq(app.hits(), 1);
        op = _validated(change, _batch(abi.encodeCall(app.run, ())), aliceKey);
        _expectValidationRevert(0, reason);
        _handle(op);
        assertEq(app.hits(), 1);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        assertEq(_epoch(), 0);
        assertEq(_target(), address(boot));
        _assertSigners(LeanAccount(payable(address(account))), _list(alice));
    }

    function testOneTimeImplementationOnlyRejected() public {
        _installOnce();
        bytes memory change = _single(_implementation(address(targets.lean()), ""));
        PackedUserOperation memory op = _validated(change, "", bobKey);
        _expectValidationRevert(0, abi.encodeWithSelector(LeanAuth.RotationRequired.selector));
        _handle(op);
        address target = address(targets.lean());
        vm.prank(address(account));
        vm.expectRevert(LeanAuth.RotationRequired.selector);
        account.updateImplementation(target, "");
        assertEq(_target(), address(boot));
        assertFalse(account.isRetired(bob));
    }

    function testReplayRetirementAndReinstallAcrossCompatibleUpgrade() public {
        _installOnce();
        Bootloader next = _compatible();
        bytes memory change = BootloaderCalls.pair(1, _proven(alice, aliceKey), address(next), "");
        PackedUserOperation memory op = _validated(change, _batch(abi.encodeCall(app.run, ())), bobKey);
        _receipt(op, true);
        assertEq(_target(), address(next));
        assertEq(_epoch(), 3);
        assertTrue(account.isRetired(bob));
        assertFalse(account.isRetired(alice));
        assertEq(app.hits(), 1);
        _expectFailedOp("AA25 invalid account nonce");
        _handle(op);
        bytes memory different = _single(_fresh(makeAddr("third")));
        PackedUserOperation memory attempt = _validated(different, "", bobKey);
        _expectFailedOp("AA24 signature error");
        _handle(attempt);
        bytes memory sig = _sig(bobKey, account.signedUpdateHash(different, DEADLINE));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(different, DEADLINE, sig);
        for (uint256 i; i < 2; ++i) {
            bytes memory reinstall = _single(i == 0 ? _fresh(bob) : _proven(bob, bobKey));
            attempt = _validated(reinstall, "", aliceKey);
            _expectValidationRevert(0, abi.encodeWithSelector(LeanAuth.Retired.selector, bob));
            _handle(attempt);
        }
        assertTrue(account.isRetired(bob));
        assertEq(_epoch(), 3);
        assertEq(entryPoint.getNonce(address(account), 0), 1);
        assertEq(app.hits(), 1);
    }

    function testRestoredSignerSetCannotReviveEarlierApprovalOrCrossRoutes() public {
        bytes memory old = _single(_fresh(makeAddr("unrelated")));
        bytes memory approval = _sig(aliceKey, account.signedUpdateHash(old, DEADLINE));
        PackedUserOperation memory stolen = _validated(old, "", aliceKey);
        stolen.signature = BootloaderCalls.validationSignature(old, approval);
        _reject(stolen);
        bytes memory sig4337 = _sig(aliceKey, account.validationUpdateHash(entryPoint.getUserOpHash(stolen), old));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(old, DEADLINE, sig4337);
        _receipt(_validated(_single(_proven(bob, bobKey)), "", aliceKey), true);
        _signed(_single(_proven(alice, aliceKey)), bobKey);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(old, DEADLINE, approval);
        // Even a fresh signature over old update bytes has a stale epoch.
        bytes memory freshSig = _sig(aliceKey, account.signedUpdateHash(old, DEADLINE));
        vm.expectRevert(Bootloader.BadNonce.selector);
        account.executeWithSignature(old, DEADLINE, freshSig);
        assertEq(_epoch(), 2);
        assertFalse(account.isRetired(alice));
        assertFalse(account.isRetired(bob));
    }

    function testMixedNofNRequiresEveryCurrentSignature() public {
        LeanAccount.Signer[] memory list = new LeanAccount.Signer[](2);
        list[0] = _list(alice)[0];
        list[1] = _once(bob)[0];
        _signed(_single(abi.encodeCall(Bootloader.updateSigners, list)), aliceKey);
        bytes memory rotation = _single(_keys(alice));
        PackedUserOperation memory op = _validated(rotation, "", aliceKey);
        bytes32 digest = account.validationUpdateHash(entryPoint.getUserOpHash(op), rotation);
        bytes memory a = _sig(aliceKey, digest);
        bytes memory b = _sig(bobKey, digest);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = BootloaderCalls.validationSignature(rotation, b);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = BootloaderCalls.validationSignature(rotation, bytes.concat(b, a));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertFalse(account.isRetired(bob));
        op.signature = BootloaderCalls.validationSignature(rotation, bytes.concat(a, b));
        _receipt(op, true);
        assertTrue(account.isRetired(bob));
        assertFalse(account.isRetired(alice));
        _assertSigners(LeanAccount(payable(address(account))), _list(alice));
    }

    // BunkerAccountEntryPointTest.test_modifiedNextAuthOrCallDataInvalidatesSignature.
    function testTamperingVersionNonceTargetInitSignerOrderCallsAndApplication() public {
        address third = makeAddr("third");
        LeanAccount.Signer[] memory list = new LeanAccount.Signer[](2);
        list[0] = _once(bob)[0];
        list[1] = _once(third)[0];
        bytes memory first = abi.encodeCall(Bootloader.updateSigners, list);
        bytes memory init = abi.encodeCall(BunkerAccount.initialize, (bob, third));
        address target = address(targets.bunker());
        bytes memory change = BootloaderCalls.pair(0, first, target, init);
        bytes memory application = _batch(abi.encodeCall(app.run, ()));
        PackedUserOperation memory op = _validated(change, application, aliceKey);
        bytes memory auth = _sig(aliceKey, account.validationUpdateHash(entryPoint.getUserOpHash(op), change));
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        op.signature[3] ^= 0x01;
        _reject(op);
        op.signature = BootloaderCalls.validationSignature(BootloaderCalls.pair(1, first, target, init), auth);
        _reject(op);
        op.signature =
            BootloaderCalls.validationSignature(BootloaderCalls.pair(0, first, address(targets.lean()), init), auth);
        _reject(op);
        op.signature = BootloaderCalls.validationSignature(
            BootloaderCalls.pair(0, first, target, bytes.concat(init, hex"00")), auth
        );
        _reject(op);
        (list[0], list[1]) = (list[1], list[0]);
        bytes memory swapped = abi.encodeCall(Bootloader.updateSigners, list);
        op.signature = BootloaderCalls.validationSignature(BootloaderCalls.pair(0, swapped, target, init), auth);
        _reject(op);
        bytes[] memory wrongOrder = new bytes[](2);
        wrongOrder[0] = _implementation(target, init);
        wrongOrder[1] = first;
        op.signature =
            BootloaderCalls.validationSignature(abi.encodeCall(Bootloader.executeUpdates, (0, wrongOrder)), auth);
        _reject(op);
        op.signature = BootloaderCalls.validationSignature(change, auth);
        op.callData = _batch(abi.encodeCall(app.fail, ()));
        _reject(op);
    }
}
