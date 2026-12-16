// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC7579Utils} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {Call} from "../../IPortableAccount.sol";
import {ATOMIC_BATCH_MODE, BATCH_TRY, SINGLE_DEFAULT, SINGLE_TRY, SINGLE_HEADER_SIZE} from "../ExampleConstants.sol";
import {BatchExecution} from "../BatchExecution.sol";
import {Transport} from "./Transport.sol";

/// @dev MetaMask v1.3.0 pins solc 0.8.23. Its ModeCode is bytes32 on the wire.
interface IERC7710Manager {
    function redeemDelegations(
        bytes[] calldata permissionContexts,
        bytes32[] calldata modes,
        bytes[] calldata executions
    ) external;
}

/// @notice The proxy can redeem as a delegate and receive callbacks as a delegator.
contract Transport7710 is Transport, BatchExecution, ReentrancyGuardTransient {
    event TryExecuteUnsuccessful(uint256 index, bytes result);

    function _manager() private view returns (address manager) {
        manager = _account().transportExecutor(SELF);
        require(
            manager != address(0) && manager != SELF && manager != address(this) && manager.code.length != 0,
            Unauthorized()
        );
    }

    /// @dev The manager sees the proxy as redeemer. An encoded empty chain authorizes the proxy's own execution.
    function redeemDelegations(
        bytes[] calldata permissionContexts,
        bytes32[] calldata modes,
        bytes[] calldata executions
    ) external onlyDelegateCall {
        require(msg.sender == address(this), Unauthorized());
        IERC7710Manager(_manager()).redeemDelegations(permissionContexts, modes, executions);
    }

    /// @dev Guard execution, not forwarding: a self-authorized redemption calls back into this same proxy.
    function executeFromExecutor(bytes32 mode, bytes calldata execution)
        external
        payable
        nonReentrant
        onlyDelegateCall
        returns (bytes[] memory results)
    {
        require(msg.sender == _manager(), Unauthorized());
        Call[] memory calls;
        if (mode == ATOMIC_BATCH_MODE || mode == BATCH_TRY) {
            calls = _checkedBatch(msg.data, this.executeFromExecutor.selector, mode);
        } else {
            require(
                (mode == SINGLE_DEFAULT || mode == SINGLE_TRY) && execution.length >= SINGLE_HEADER_SIZE,
                InvalidApplication()
            );
            (address target, uint256 value, bytes calldata data) = ERC7579Utils.decodeSingle(execution);
            require(target != address(0) && target != address(this), InvalidApplication());
            calls = new Call[](1);
            calls[0] = Call(target, value, data);
        }

        if (mode == SINGLE_DEFAULT || mode == ATOMIC_BATCH_MODE) return _run(calls, true);
        results = new bytes[](calls.length);
        for (uint256 i; i < calls.length; ++i) {
            Call memory item = calls[i];
            bool success = LowLevelCall.callNoReturn(item.target, item.value, item.data);
            results[i] = LowLevelCall.returnData();
            if (!success) emit TryExecuteUnsuccessful(i, results[i]);
        }
    }
}
