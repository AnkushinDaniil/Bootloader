// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script} from "forge-std/Script.sol";

/// @dev Shared zero-salt deployer for infrastructure only. The BootloaderFactory issues every proxy.
abstract contract DeterministicDeploy is Script {
    function _deploy(bytes memory code) internal returns (address target) {
        target = vm.computeCreate2Address(0, keccak256(code), CREATE2_FACTORY);
        if (target.code.length != 0) return target;
        vm.startBroadcast();
        (bool ok,) = CREATE2_FACTORY.call(bytes.concat(bytes32(0), code));
        vm.stopBroadcast();
        require(ok && target.code.length != 0, "CREATE2 failed");
    }
}
