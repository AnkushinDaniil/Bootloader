// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC7579Utils} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {ATOMIC_BATCH_MODE, SINGLE_DEFAULT, SINGLE_HEADER_SIZE} from "../ExampleConstants.sol";
import {BatchTransport} from "./BatchTransport.sol";

/// @notice Account callbacks for an external, owner-selected delegation manager.
contract Transport7710 is BatchTransport, ReentrancyGuardTransient {
    function _authorizeExecution() internal view override {
        require(
            msg.sender != address(this) && msg.sender.code.length != 0 && _account().executorFor(msg.sender) == SELF,
            Unauthorized()
        );
    }

    /// @dev The selector route alone confers no authority. Only the registered manager can use it.
    function executeFromExecutor(bytes32 mode, bytes calldata execution)
        external
        payable
        onlyDelegateCall
        returns (bytes[] memory)
    {
        _authorizeExecution();
        if (mode == ATOMIC_BATCH_MODE) {
            return _run(_checkedBatch(msg.data, this.executeFromExecutor.selector), true);
        }
        require(mode == SINGLE_DEFAULT && execution.length >= SINGLE_HEADER_SIZE, InvalidApplication());
        (address target, uint256 value, bytes calldata data) = ERC7579Utils.decodeSingle(execution);
        require(target != address(0), InvalidApplication());
        if (target == address(this)) {
            require(value == 0, InvalidUpdates());
            _apply(data);
            return new bytes[](1);
        }
        Call[] memory calls = new Call[](1);
        calls[0] = Call(target, value, data);
        return _run(calls, true);
    }

    function _run(Call[] memory calls, bool collect) internal override nonReentrant returns (bytes[] memory) {
        return super._run(calls, collect);
    }
}
