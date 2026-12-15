// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {FrameConstants} from "../../Constants.sol";
import {Frames} from "./Frames.sol";
import {IFrameValidation} from "./IFrameValidation.sol";
import {Transport} from "../Transport.sol";

/// @notice Static VERIFY and authorized SENDER batches. Claim resolution stays in the validator.
contract TransportFrames is Transport {
    IFrameValidation public immutable frameLogic;

    error InvalidValidator();
    error NotFrameEntryPoint();
    error StaleAuthority();

    constructor(IFrameValidation logic) {
        require(address(logic).code.length != 0 && logic.frameHelper().code.length != 0, InvalidValidator());
        frameLogic = logic;
    }

    function verifyFrame(bytes32 expectedAuthority) external onlyDelegateCall {
        require(msg.sender == FrameConstants.ENTRY_POINT, NotFrameEntryPoint());
        require(expectedAuthority == _account().authorityHash(), StaleAuthority());
        uint256 scope = frameLogic.validateFrame();
        Frames.approve(frameLogic.frameHelper(), scope);
    }

    function _authorizeExecution() internal view override {
        require(msg.sender == address(this), Unauthorized());
    }
}
