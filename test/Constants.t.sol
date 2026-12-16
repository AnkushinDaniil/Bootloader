// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SlotDerivation} from "@openzeppelin/contracts/utils/SlotDerivation.sol";
import {SIGNER_STORAGE} from "../src/Constants.sol";
import {
    ACTIVATION_SLOT,
    TRANSPORTS_SLOT,
    PENDING_CALLER_SLOT,
    PENDING_EXECUTION_SLOT
} from "../src/examples/ExampleConstants.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract ConstantsTest is AccountSetup {
    function testStorageSlotsMatchTheirOriginalDerivations() public pure {
        assertEq(SIGNER_STORAGE, SlotDerivation.erc7201Slot("leanaccount.storage.LeanAccount"));
        assertEq(ACTIVATION_SLOT, SlotDerivation.erc7201Slot("bootloader.storage.Activation"));
        assertEq(TRANSPORTS_SLOT, SlotDerivation.erc7201Slot("bootloader.storage.Transports"));
        assertEq(PENDING_CALLER_SLOT, keccak256("bootloader.storage.PendingCaller"));
        assertEq(PENDING_EXECUTION_SLOT, keccak256("bootloader.storage.PendingExecution"));
    }

    function testProxyUsesTheExpectedSlotsAcrossRotation() public {
        _direct(_aa());
        bytes32 initial = account.initialAuthority();
        assertEq(uint256(vm.load(proxy, SIGNER_STORAGE)), 1);
        assertEq(
            vm.load(proxy, keccak256(abi.encode(SIGNER_STORAGE))), bytes32(uint256(uint160(address(ecdsaVerifier))))
        );
        assertEq(vm.load(proxy, ACTIVATION_SLOT), initial);
        assertEq(uint256(vm.load(proxy, bytes32(uint256(SIGNER_STORAGE) + 1))), 1);
        _signed(_single(1, _proven(other, OTHER_KEY)), OWNER_KEY);
        assertEq(vm.load(proxy, ACTIVATION_SLOT), initial);
        assertEq(uint256(vm.load(proxy, bytes32(uint256(SIGNER_STORAGE) + 1))), 2);
        assertEq(account.signers()[0].key, abi.encodePacked(other));
        assertEq(vm.load(address(core), SIGNER_STORAGE), 0);
        assertEq(vm.load(implementation, SIGNER_STORAGE), 0);
    }
}
