// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {LeanSphincs7913} from "../src/Verifiers.sol";
import {UpdateManager} from "../src/UpdateManager.sol";

abstract contract DeterministicDeploy is Script {
    function _deploy(bytes memory code) internal returns (address target) {
        target = vm.computeCreate2Address(0, keccak256(code), CREATE2_FACTORY);
        if (target.code.length != 0) return target;
        (bool ok,) = CREATE2_FACTORY.call(bytes.concat(bytes32(0), code));
        require(ok && target.code.length != 0, "CREATE2 failed");
    }
}

/// @notice Deploy shared infrastructure in one run. No user keys or updates.
contract Deploy is DeterministicDeploy {
    function run() external returns (BootloaderFactory factory, Bootloader implementation, UpdateManager manager) {
        vm.startBroadcast();
        factory = BootloaderFactory(_deploy(vm.getCode("BootloaderFactory.sol:BootloaderFactory")));
        implementation = factory.implementation();
        manager = UpdateManager(_deploy(vm.getCode("UpdateManager.sol:UpdateManager")));
        vm.stopBroadcast();
        console2.log("Factory", address(factory));
        console2.log("Bootloader", address(implementation));
        console2.log("ECDSA verifier", address(implementation.ecdsaVerifier()));
        console2.log("One-time verifier", address(implementation.oneTime()));
        console2.log("leanSPHINCS verifier", address(implementation.leanSphincsVerifier()));
        console2.log(
            "leanSPHINCS primitive", address(LeanSphincs7913(address(implementation.leanSphincsVerifier())).primitive())
        );
        console2.log("Frame logic", address(implementation.frameLogic()));
        console2.log("Frame helper", implementation.frameLogic().frameHelper());
        console2.log("Frame proof", implementation.frameLogic().sphincsProof());
        console2.log("Update manager", address(manager));
    }
}
