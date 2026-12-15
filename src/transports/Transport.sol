// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {ATOMIC_BATCH_MODE, EXECUTION_DATA_OFFSET} from "../Constants.sol";
import {Signer} from "../auth/Signer.sol";
import {SignerAuth} from "../auth/SignerAuth.sol";
import {ITransportAccount} from "./ITransportAccount.sol";

/// @dev Shared batch execution for delegatecall modules. The account owns setup, keys and upgrades.
abstract contract Transport is SignerAuth {
    address internal immutable SELF = address(this);

    error Unauthorized();
    error InvalidUpdates();

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    error InvalidApplication();

    modifier onlyDelegateCall() {
        require(address(this) != SELF, Unauthorized());
        _;
    }

    function _account() internal view returns (ITransportAccount) {
        return ITransportAccount(address(this));
    }

    function _signer() internal view override returns (Signer memory) {
        return _account().signer();
    }

    function _apply(bytes calldata execution) internal {
        require(bytes4(execution) == ITransportAccount.executeUpdates.selector, InvalidUpdates());
        Address.functionCall(address(this), execution);
    }

    function _authorizeExecution() internal view virtual;

    function _afterExecution() internal virtual {}

    function execute(bytes32, bytes calldata) external payable onlyDelegateCall {
        _authorizeExecution();
        _run(_checkedBatch(msg.data, this.execute.selector), false);
        _afterExecution();
    }

    /// @dev Only callbacks that return results pay to copy successful return data.
    function _run(Call[] memory calls, bool collect) internal virtual returns (bytes[] memory results) {
        if (collect) results = new bytes[](calls.length);
        for (uint256 i; i < calls.length; ++i) {
            Call memory item = calls[i];
            if (!LowLevelCall.callNoReturn(item.target, item.value, item.data)) LowLevelCall.bubbleRevert();
            if (collect) results[i] = LowLevelCall.returnData();
        }
    }

    /// @dev Validate the complete envelope before the first call, including during UserOp validation.
    function _checkedBatch(bytes calldata encoded, bytes4 selector) internal view returns (Call[] memory calls) {
        require(encoded.length >= EXECUTION_DATA_OFFSET, InvalidApplication());
        calls = abi.decode(encoded[EXECUTION_DATA_OFFSET:], (Call[]));
        bytes memory canonical = abi.encodeWithSelector(selector, ATOMIC_BATCH_MODE, abi.encode(calls));
        require(calls.length != 0 && keccak256(encoded) == keccak256(canonical), InvalidApplication());
        for (uint256 i; i < calls.length; ++i) {
            require(calls[i].target != address(0) && calls[i].target != address(this), InvalidApplication());
        }
    }
}
