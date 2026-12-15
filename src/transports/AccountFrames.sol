// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {AccountAuth} from "../AccountAuth.sol";
import {FrameConstants} from "../Constants.sol";
import {Frames} from "./frames/Frames.sol";
import {IFrameValidation} from "./frames/IFrameValidation.sol";
import {TransportAccount} from "./TransportAccount.sol";

abstract contract FramesSupport is AccountAuth {
    IFrameValidation public immutable frameLogic;

    error NotFrameEntryPoint();
    error StaleAuthority();

    constructor(IFrameValidation logic) {
        frameLogic = logic;
    }

    function verifyFrame(bytes32 expectedAuthority) external {
        require(msg.sender == FrameConstants.ENTRY_POINT, NotFrameEntryPoint());
        require(expectedAuthority == _authorityHash(), StaleAuthority());
        uint256 scope = frameLogic.validateFrame(_signer());
        Frames.approve(frameLogic.frameHelper(), scope);
    }
}

contract AccountFrames is TransportAccount, FramesSupport {
    constructor(IFrameValidation logic) TransportAccount(logic.source()) FramesSupport(logic) {}

    function _authorizeExecution() internal view override {
        require(msg.sender == address(this), Unauthorized());
    }
}
