// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanAccount} from "lean/src/LeanAccount.sol";
import {BunkerAccount} from "leekt/BunkerAccount.sol";
import {BATCH_MODE} from "leekt/Constants.sol";
import {SimpleBunkerModeAccount} from "bunker/SimpleBunkerModeAccount.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {Application, BootSetup} from "./BootSetup.sol";

contract PersistenceTest is BootSetup {
    // Adapted from BunkerAccountEntryPointTest.test_executionRevertRetainsRotation_andBundleRevertRollsBack.
    function testSignerOnlyRevertRetainsRotation() public {
        _installOnce();
        address next = makeAddr("next");
        bytes memory change = _single(_fresh(next));
        PackedUserOperation memory op = _validated(change, _batch(abi.encodeCall(app.fail, ())), bobKey);
        vm.expectEmit(true, true, false, true, address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            entryPoint.getUserOpHash(op), address(account), op.nonce, abi.encodeWithSelector(Application.Boom.selector)
        );
        _receipt(op, false);
        assertEq(_target(), address(boot));
        assertEq(_epoch(), 2);
        assertTrue(account.isRetired(bob));
        _assertSigners(LeanAccount(payable(address(account))), _once(next));
    }

    function testImplementationOnlyRevertRetainsReusableKey() public {
        bytes memory change = _single(_implementation(address(implementation), ""));
        vm.expectCall(address(app), abi.encodeCall(app.fail, ()), 1);
        _receipt(_validated(change, _lean(abi.encodeCall(app.fail, ())), aliceKey), false);
        assertEq(_epoch(), 1);
        assertEq(_target(), address(implementation));
        _assertSigners(LeanAccount(payable(address(account))), _list(alice));
        PackedUserOperation memory op = _op(address(account), "", _lean(abi.encodeCall(app.run, ())));
        op.signature = _sig(aliceKey, entryPoint.getUserOpHash(op));
        _receipt(op, true);
        assertEq(app.hits(), 1);
    }

    function testBothRevertRetainsCodeKeysAndNonces() public {
        bytes memory change = BootloaderCalls.pair(0, _proven(bob, bobKey), address(implementation), "");
        vm.expectCall(address(app), abi.encodeCall(app.fail, ()), 1);
        _receipt(_validated(change, _lean(abi.encodeCall(app.fail, ())), aliceKey), false);
        assertEq(_epoch(), 2);
        assertEq(_target(), address(implementation));
        _assertSigners(LeanAccount(payable(address(account))), _list(bob));
    }

    function testApplicationOutOfGas() public {
        bytes memory change = BootloaderCalls.pair(0, _proven(bob, bobKey), address(implementation), "");
        PackedUserOperation memory op = _validated(change, _lean(abi.encodeCall(app.exhaust, ())), aliceKey);
        op.accountGasLimits = bytes32((uint256(600000) << 128) | 100000);
        _authorize(op, change, aliceKey);
        vm.expectCall(address(app), abi.encodeCall(app.exhaust, ()), 1);
        _receipt(op, false);
        assertEq(_epoch(), 2);
        assertEq(_target(), address(implementation));
        _assertSigners(LeanAccount(payable(address(account))), _list(bob));
    }

    function testUpdateOnlyReallySkipsExecution() public {
        bytes memory change = _single(_implementation(address(implementation), ""));
        _receipt(_validated(change, "", aliceKey), true);
        assertEq(_target(), address(implementation));
    }

    function testLeektBunkerActualInitializeExecuteAndRotate() public {
        address target = address(new BunkerAccount());
        bytes memory init = abi.encodeCall(BunkerAccount.initialize, (bob, address(0)));
        bytes memory change = BootloaderCalls.pair(0, _fresh(bob), target, init);
        bytes memory application =
            abi.encodeCall(Bootloader.execute, (BATCH_MODE, abi.encode(_calls(abi.encodeCall(app.fail, ())))));
        vm.expectCall(address(app), abi.encodeCall(app.fail, ()), 1);
        _receipt(_validated(change, application, aliceKey), false);
        assertEq(_target(), target);
        assertEq(_epoch(), 2);
        BunkerAccount wallet = BunkerAccount(payable(address(account)));
        assertEq(wallet.signer0(), bob);
        address fresh = makeAddr("next");
        PackedUserOperation memory op = _op(
            address(account),
            "",
            abi.encodeCall(
                Bootloader.execute,
                (wallet.BATCH_OPDATA_MODE(), abi.encode(_calls(abi.encodeCall(app.run, ())), abi.encodePacked(fresh)))
            )
        );
        op.nonce = wallet.encodeSignerNonce(bob);
        op.signature = _ecdsa(bobKey, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(wallet.signer0(), fresh);
        assertEq(app.hits(), 1);
        assertEq(entryPoint.getNonce(address(account), uint192(uint160(bob))), op.nonce + 1);
    }

    function testYoavActualInitializeExecuteAndRotate() public {
        SimpleBunkerModeAccount yoav = new SimpleBunkerModeAccount(entryPoint);
        address[] memory owners = new address[](1);
        owners[0] = bob;
        bytes memory init = abi.encodeCall(SimpleBunkerModeAccount.initialize, owners);
        bytes memory change = BootloaderCalls.pair(0, _fresh(bob), address(yoav), init);
        SimpleBunkerModeAccount wallet = SimpleBunkerModeAccount(payable(address(account)));
        bytes memory application = abi.encodeCall(wallet.rotateAndExecute, (bob, _calls(abi.encodeCall(app.fail, ()))));
        vm.expectCall(address(app), abi.encodeCall(app.fail, ()), 1);
        _receipt(_validated(change, application, aliceKey), false);
        assertEq(_target(), address(yoav));
        assertEq(wallet.keys(bob), 1);
        address fresh = makeAddr("fresh");
        PackedUserOperation memory op = _op(
            address(account), "", abi.encodeCall(wallet.rotateAndExecute, (fresh, _calls(abi.encodeCall(app.run, ()))))
        );
        op.signature = _ecdsa(bobKey, entryPoint.getUserOpHash(op));
        _receipt(op, true);
        assertEq(wallet.keys(bob), 2);
        assertEq(wallet.keys(fresh), 1);
        assertEq(app.hits(), 1);
    }
}
