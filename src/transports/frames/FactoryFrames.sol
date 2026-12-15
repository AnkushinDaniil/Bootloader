// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BootloaderFactory} from "../../BootloaderFactory.sol";
import {FactoryAdapter} from "../FactoryAdapters.sol";
import {FrameConstants} from "../../Constants.sol";

contract FactoryFrames is FactoryAdapter {
    constructor(BootloaderFactory target) FactoryAdapter(target, FrameConstants.ENTRY_POINT) {}
}
