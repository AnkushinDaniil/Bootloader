// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount, PackedUserOperation} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {BatchExecutionLib} from "leekt/lib/BatchExecutionLib.sol";
import {CanonicalBootloader} from "../core/CanonicalBootloader.sol";
import {TransportAccount} from "./TransportAccount.sol";

/// @notice EntryPoint v0.9. Updates commit in validation. Only the application reaches execute.
contract Account4337 is TransportAccount, IAccount, IERC7821 {
    using TransientSlot for TransientSlot.Bytes32Slot;

    IEntryPoint public constant entryPoint = IEntryPoint(0x433709009B8330FDa32311DF1C2AFA402eD8D009);
    bytes4 private constant VERSION = bytes4("BL01");
    bytes32 private constant VALIDATION =
        keccak256("ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)");
    bytes32 private constant EXECUTION = keccak256("Execution(bytes32 state,bytes32 userOpHash)");
    TransientSlot.Bytes32Slot private constant PENDING =
        TransientSlot.Bytes32Slot.wrap(keccak256("bootloader.storage.PendingExecution"));

    error InvalidApplication();
    error PendingExecution();

    constructor(CanonicalBootloader source) TransportAccount(source) {}

    function _idle() internal view override {
        require(PENDING.tload() == 0, PendingExecution());
    }

    function validationUpdateHash(bytes32 userOpHash, bytes calldata execution) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(VALIDATION, VERSION, authorityHash(), userOpHash, keccak256(execution))));
    }

    function executionHash(bytes32 userOpHash) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(EXECUTION, authorityHash(), userOpHash)));
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingFunds)
        external
        returns (uint256 result)
    {
        require(
            msg.sender == address(entryPoint) && msg.sender.code.length != 0 && op.sender == address(this),
            Unauthorized()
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
        if (bytes4(sig) == VERSION) {
            if (sig.length < 8) return 1;
            uint256 end = 8 + uint256(uint32(bytes4(sig[4:8])));
            if (end > sig.length) return 1;
            bytes calldata execution = sig[8:end];
            if (!_valid(validationUpdateHash(hash, execution), sig[end:])) return 1;
            _apply(execution);
            if (op.callData.length == 0) return 0;
            // A receiver without an execution ABI can only be installed with empty callData.
            if (ERC1967Utils.getImplementation() != SELF) {
                require(IERC7821(address(this)).supportsExecutionMode(bytes32(bytes1(0x01))), InvalidApplication());
            }
        } else {
            require(!_hasOneTime(), RotationRequired());
            if (!_valid(executionHash(hash), sig)) return 1;
        }
        _checkApplication(op.callData);
        // Bind the capability to the implementation that will actually receive EntryPoint's call.
        PENDING.tstore(keccak256(abi.encode(ERC1967Utils.getImplementation(), hash, keccak256(op.callData))));
        return 0;
    }

    function supportsExecutionMode(bytes32 mode) public pure returns (bool) {
        return mode == bytes32(bytes1(0x01));
    }

    function _checkApplication(bytes calldata cd) private view {
        require(BatchExecutionLib.hasExecuteSelector(cd), InvalidApplication());
        (bytes32 mode, bytes memory data) = abi.decode(cd[4:], (bytes32, bytes));
        require(supportsExecutionMode(mode), InvalidApplication());
        Execution[] memory calls = abi.decode(data, (Execution[]));
        require(
            calls.length != 0 && keccak256(cd) == keccak256(abi.encodeCall(this.execute, (mode, abi.encode(calls)))),
            InvalidApplication()
        );
        for (uint256 i; i < calls.length; ++i) {
            require(calls[i].target != address(0) && calls[i].target != address(this), InvalidApplication());
        }
    }

    function execute(bytes32, bytes calldata executionData) external payable {
        require(msg.sender == address(entryPoint), Unauthorized());
        bytes32 hash = entryPoint.getCurrentUserOpHash();
        require(hash != 0 && PENDING.tload() == keccak256(abi.encode(SELF, hash, keccak256(msg.data))), Unauthorized());
        _checkApplication(msg.data);
        BatchExecutionLib.executeBatchCalldata(executionData);
        PENDING.tstore(0);
    }
}
