// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount, PackedUserOperation} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {
    ENTRY_POINT_V09,
    UPDATE_VERSION,
    VALIDATION_TYPEHASH,
    EXECUTION_TYPEHASH,
    ATOMIC_BATCH_MODE,
    PENDING_CALLER_SLOT,
    PENDING_EXECUTION_SLOT
} from "../Constants.sol";
import {BootloaderFactory} from "../BootloaderFactory.sol";
import {TransportAccount} from "./TransportAccount.sol";

/// @notice EntryPoint v0.9. Updates commit in validation. Only the application reaches execute.
contract Account4337 is TransportAccount, IAccount {
    using TransientSlot for TransientSlot.Bytes32Slot;
    using TransientSlot for TransientSlot.AddressSlot;
    using TransientSlot for bytes32;

    error PendingExecution();

    constructor(BootloaderFactory source) TransportAccount(source) {}

    function entryPoint() public pure returns (IEntryPoint) {
        return IEntryPoint(ENTRY_POINT_V09);
    }

    function _idle() internal view override {
        require(PENDING_EXECUTION_SLOT.asBytes32().tload() == 0, PendingExecution());
    }

    function validationUpdateHash(bytes32 userOpHash, bytes calldata execution) public view returns (bytes32) {
        return _typed(
            keccak256(
                abi.encode(VALIDATION_TYPEHASH, UPDATE_VERSION, authorityHash(), userOpHash, keccak256(execution))
            )
        );
    }

    function executionHash(bytes32 userOpHash) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(EXECUTION_TYPEHASH, authorityHash(), userOpHash)));
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingFunds)
        external
        returns (uint256 result)
    {
        require(
            msg.sender == ENTRY_POINT_V09 && msg.sender.code.length != 0 && op.sender == address(this), Unauthorized()
        );
        _idle();
        result = _validate(op, userOpHash);
        if (missingFunds != 0) {
            (bool paid,) = payable(msg.sender).call{value: missingFunds}("");
            (paid); // EntryPoint enforces prefunding.
        }
    }

    function _validate(PackedUserOperation calldata op, bytes32 hash) private returns (uint256) {
        bytes calldata sig = op.signature;
        if (bytes4(sig) == UPDATE_VERSION) {
            if (sig.length < 8) return 1;
            uint256 end = 8 + uint256(uint32(bytes4(sig[4:8])));
            if (end > sig.length) return 1;
            bytes calldata execution = sig[8:end];
            if (!_valid(validationUpdateHash(hash, execution), sig[end:])) return 1;
            _apply(execution);
            if (op.callData.length == 0) return 0;
            // Other transports also implement ERC-7821. The new receiver must accept this EntryPoint.
            if (ERC1967Utils.getImplementation() != SELF) {
                require(
                    this.entryPoint() == entryPoint() && this.supportsExecutionMode(ATOMIC_BATCH_MODE),
                    InvalidApplication()
                );
            }
        } else {
            if (!_valid(executionHash(hash), sig)) return 1;
        }
        _checkedBatch(op.callData);
        // Bind the capability to the implementation that will actually receive EntryPoint's call.
        PENDING_CALLER_SLOT.asAddress().tstore(msg.sender);
        PENDING_EXECUTION_SLOT.asBytes32()
            .tstore(keccak256(abi.encode(ERC1967Utils.getImplementation(), hash, keccak256(op.callData))));
        return 0;
    }

    function _authorizeExecution() internal view virtual override {
        require(msg.sender == ENTRY_POINT_V09, Unauthorized());
        bytes32 hash = entryPoint().getCurrentUserOpHash();
        // When installed as a transport, SELF is the module and the implementation is the router.
        bytes32 expected = keccak256(abi.encode(ERC1967Utils.getImplementation(), hash, keccak256(msg.data)));
        require(hash != 0 && PENDING_EXECUTION_SLOT.asBytes32().tload() == expected, Unauthorized());
    }

    function _afterExecution() internal override {
        if (msg.sender == ENTRY_POINT_V09) {
            PENDING_EXECUTION_SLOT.asBytes32().tstore(0);
            PENDING_CALLER_SLOT.asAddress().tstore(address(0));
        }
    }
}
