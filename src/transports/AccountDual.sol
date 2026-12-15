// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Account4337} from "./Account4337.sol";
import {FramesSupport, FrameClaims} from "./AccountFrames.sol";

contract AccountDual is Account4337, FramesSupport {
    constructor(FrameClaims logic) Account4337(logic.source()) FramesSupport(logic) {}
}
