// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {Destinations} from "../src/Destinations.sol";
import {UpdateManager} from "../src/UpdateManager.sol";

/// @notice Deploy shared infrastructure in one run. No user keys or updates.
contract Deploy is Script {
    function run() external returns (BootloaderFactory factory, Bootloader implementation, UpdateManager manager) {
        vm.startBroadcast();
        Destinations targets = Destinations(_deploy(vm.getCode("Destinations.sol:Destinations")));
        bytes memory code = vm.getCode("BootloaderFactory.sol:BootloaderFactory");
        factory = BootloaderFactory(_deploy(bytes.concat(code, abi.encode(targets))));
        implementation = factory.implementation();
        manager = UpdateManager(_deploy(vm.getCode("UpdateManager.sol:UpdateManager")));
        vm.stopBroadcast();
        console2.log("Destinations", address(targets));
        console2.log("Factory", address(factory));
        console2.log("ECDSA verifier", address(implementation.ecdsaVerifier()));
        console2.log("leanSPHINCS verifier", address(implementation.leanSphincsVerifier()));
        console2.log("Bootloader", address(implementation));
        console2.log("One-time verifier", address(targets.oneTime()));
        console2.log("Lean", address(targets.lean()));
        console2.log("Bunker (leekt)", address(targets.bunker()));
        console2.log("Bunker (yoavw)", address(targets.yoav()));
        console2.log("Update manager", address(manager));
    }

    function _deploy(bytes memory code) private returns (address target) {
        target = vm.computeCreate2Address(0, keccak256(code), CREATE2_FACTORY);
        if (target.code.length != 0) return target;
        (bool ok,) = CREATE2_FACTORY.call(bytes.concat(bytes32(0), code));
        require(ok && target.code.length != 0, "CREATE2 failed");
    }
}
