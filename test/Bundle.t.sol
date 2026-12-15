// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BootSetup} from "./BootSetup.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {LeanAccount} from "lean/src/LeanAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

contract BundleTest is BootSetup {
    /// @dev The second operation validates against the new code and new key in
    ///      the very same handleOps. Its signature is a plain Lean signature.
    function _bundle(uint256 key) private view returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](2);
        ops[0] = _operation(BootloaderCalls.pair(0, _proven(bob, bobKey), address(implementation), ""), true, aliceKey);
        ops[1] = _pay(LeanAccount(payable(address(account))), 1 ether);
        ops[1].nonce = 1;
        ops[1].signature = _sig(key, entryPoint.getUserOpHash(ops[1]));
    }

    function testValidationSwitchAppliesToNextOp() public {
        PackedUserOperation[] memory ops = _bundle(bobKey);
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
        assertEq(recipient.balance, 1 ether);
        assertEq(_target(), address(implementation));
        assertEq(entryPoint.getNonce(address(account), 0), 2);
    }

    function testValidationUpgradePersistsWhenLaterExecutionReverts() public {
        PackedUserOperation[] memory ops = _bundle(bobKey);
        // The second UserOperation validates with the new key, then attempts
        // an unaffordable transfer. EntryPoint catches that execution revert.
        ops[1].callData = _pay(LeanAccount(payable(address(account))), 100 ether).callData;
        ops[1].signature = _sig(bobKey, entryPoint.getUserOpHash(ops[1]));
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
        assertEq(recipient.balance, 0);
        assertEq(_target(), address(implementation));
        _assertSigners(LeanAccount(payable(address(account))), _list(bob));
        assertEq(entryPoint.getNonce(address(account), 0), 2);
    }

    function testInvalidLaterOpRollsBackValidationUpdate() public {
        PackedUserOperation[] memory ops = _bundle(aliceKey);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
        assertEq(recipient.balance, 0);
        assertEq(_target(), address(boot));
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        assertEq(account.updateNonce(), 0);
        _assertSigners(LeanAccount(payable(address(account))), _list(alice));
    }

    function testExecutionFailureOnlyConsumesEntryPointNonce() public {
        bytes memory invalid = BootloaderCalls.pair(0, _proven(bob, bobKey), address(ecdsaVerifier), "");
        _handle(_operation(invalid, false, aliceKey));
        assertEq(_target(), address(boot));
        assertEq(entryPoint.getNonce(address(account), 0), 1);
        assertEq(account.updateNonce(), 0);
        _assertSigners(LeanAccount(payable(address(account))), _list(alice));
    }
}
