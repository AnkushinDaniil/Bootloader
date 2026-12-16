// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BatchExecution} from "../BatchExecution.sol";
import {ATOMIC_BATCH_MODE} from "../ExampleConstants.sol";
import {Transport} from "./Transport.sol";

/// @dev External executors must authenticate the caller before running the account's batch.
abstract contract BatchTransport is Transport, BatchExecution {
    function _authorizeExecution() internal view virtual;

    function _afterExecution() internal virtual {}

    function execute(bytes32, bytes calldata) external payable onlyDelegateCall {
        _authorizeExecution();
        _run(_checkedBatch(msg.data, this.execute.selector, ATOMIC_BATCH_MODE), false);
        _afterExecution();
    }
}
