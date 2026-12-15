// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SlotDerivation} from "@openzeppelin/contracts/utils/SlotDerivation.sol";
import {
    KEY_CONFIG_SLOT,
    ACTIVATION_SLOT,
    UPDATE_NONCE_SLOT,
    DELEGATION_NONCE_SLOT,
    TRANSPORTS_SLOT,
    PENDING_CALLER_SLOT,
    TRANSPORT_EXECUTOR_SLOT,
    PENDING_EXECUTION_SLOT
} from "../src/Constants.sol";
import {AccountSetup} from "./AccountSetup.sol";

contract ConstantsTest is AccountSetup {
    function testStorageSlotsMatchTheirOriginalDerivations() public pure {
        assertEq(KEY_CONFIG_SLOT, SlotDerivation.erc7201Slot("bootloader.storage.KeyConfig"));
        assertEq(ACTIVATION_SLOT, SlotDerivation.erc7201Slot("bootloader.storage.Activation"));
        assertEq(UPDATE_NONCE_SLOT, SlotDerivation.erc7201Slot("bootloader.storage.UpdateNonce"));
        assertEq(DELEGATION_NONCE_SLOT, SlotDerivation.erc7201Slot("bootloader.storage.DelegationNonce"));
        assertEq(TRANSPORTS_SLOT, SlotDerivation.erc7201Slot("bootloader.storage.Transports"));
        assertEq(PENDING_CALLER_SLOT, keccak256("bootloader.storage.PendingCaller"));
        assertEq(TRANSPORT_EXECUTOR_SLOT, keccak256("bootloader.storage.TransportExecutor"));
        assertEq(PENDING_EXECUTION_SLOT, keccak256("bootloader.storage.PendingExecution"));
    }

    function testProxyUsesTheExpectedSlotsAcrossRotation() public {
        _direct(address(only4337));
        bytes32 initial = account.initialAuthority();
        assertEq(vm.load(proxy, KEY_CONFIG_SLOT), bytes32(uint256(uint160(address(ecdsaVerifier)))));
        assertEq(vm.load(proxy, ACTIVATION_SLOT), initial);
        assertEq(uint256(vm.load(proxy, UPDATE_NONCE_SLOT)), 1);
        _signed(_single(1, _proven(other, OTHER_KEY)), OWNER_KEY);
        assertEq(vm.load(proxy, ACTIVATION_SLOT), initial);
        assertEq(uint256(vm.load(proxy, UPDATE_NONCE_SLOT)), 2);
        assertEq(account.signer().key, abi.encodePacked(other));
        assertEq(vm.load(address(core), KEY_CONFIG_SLOT), 0);
        assertEq(vm.load(address(only4337), KEY_CONFIG_SLOT), 0);
    }
}
