// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Account4337} from "./Account4337.sol";
import {FramesSupport} from "./AccountFrames.sol";
import {IFrameValidation} from "./frames/IFrameValidation.sol";

contract AccountDual is Account4337, FramesSupport {
    constructor(IFrameValidation logic) Account4337(logic.source()) FramesSupport(logic) {}

    function _authorizeExecution() internal view override {
        if (msg.sender == address(this)) _idle();
        else super._authorizeExecution();
    }
}
