// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {ATOMIC_BATCH_MODE, EXECUTION_DATA_OFFSET} from "../Constants.sol";
import {Signer} from "../Signer.sol";
import {BootloaderFactory} from "../BootloaderFactory.sol";
import {AccountUpdates} from "../AccountUpdates.sol";

/// @dev Shared by fixed implementations and the runtime transport router.
abstract contract TransportSetup is AccountUpdates, IERC7821 {
    address private immutable FACTORY;

    constructor(BootloaderFactory factory) {
        FACTORY = address(factory);
    }

    modifier firstUse() {
        require(_activation().value == 0 && updateNonce() == 0, AlreadyInitialized());
        require(msg.sender == FACTORY, Unauthorized());
        _;
        _activation().value = _authorityAt(SELF, updateNonce() + 1);
    }

    function activate(bytes32 expectedSigner) external firstUse {
        require(expectedSigner == signerHash() && msg.data.length == 36, InvalidSetup());
    }

    function activateWithSigner(Signer calldata next, bytes calldata proof) external firstUse {
        _replace(next, proof);
    }

    function initialAuthority() external view returns (bytes32) {
        return _activation().value;
    }

    function supportsExecutionMode(bytes32 mode) public pure returns (bool) {
        return mode == ATOMIC_BATCH_MODE;
    }
}

/// @dev Each transport must authorize the caller, including when installed as a module.
abstract contract TransportAccount is TransportSetup {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    error InvalidApplication();

    constructor(BootloaderFactory factory) TransportSetup(factory) {}

    function _authorizeExecution() internal view virtual;

    function _afterExecution() internal virtual {}

    function execute(bytes32, bytes calldata) external payable {
        _authorizeExecution();
        Call[] memory calls = _checkedBatch(msg.data);
        for (uint256 i; i < calls.length; ++i) {
            Call memory item = calls[i];
            if (!LowLevelCall.callNoReturn(item.target, item.value, item.data)) LowLevelCall.bubbleRevert();
        }
        _afterExecution();
    }

    /// @dev Validate the complete envelope before the first call, including during UserOp validation.
    function _checkedBatch(bytes calldata encoded) internal view returns (Call[] memory calls) {
        require(encoded.length >= EXECUTION_DATA_OFFSET, InvalidApplication());
        calls = abi.decode(encoded[EXECUTION_DATA_OFFSET:], (Call[]));
        bytes memory canonical = abi.encodeCall(this.execute, (ATOMIC_BATCH_MODE, abi.encode(calls)));
        require(calls.length != 0 && keccak256(encoded) == keccak256(canonical), InvalidApplication());
        for (uint256 i; i < calls.length; ++i) {
            require(calls[i].target != address(0) && calls[i].target != address(this), InvalidApplication());
        }
    }
}
