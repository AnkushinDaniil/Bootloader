// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/Script.sol";
import {NativeFrames} from "../src/frames/NativeFrames.sol";
import {FrameCode} from "../test/fixtures/FrameCode.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

/// @notice Optional pinned dependencies. Deploying these bytecodes does not enable EIP-8141.
contract DeployFrames is DeterministicDeploy {
    function run() external returns (address helper, address proof) {
        helper = _deploy(FrameCode.FRAME_HELPER);
        require(helper == NativeFrames.HELPER && helper.codehash == NativeFrames.RUNTIME_HASH, "Wrong helper");
        proof = _deploy(FrameCode.LEAN_SPHINCS_PROOF);
        console2.log("Frame helper", helper);
        console2.log("leanSPHINCS proof verifier", proof);
    }
}
