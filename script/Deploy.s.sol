// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {Bootloader} from "../src/Bootloader.sol";

/// @notice One fixed CREATE2 deployment, including on networks without ERC-4337.
contract Deploy is Script {
    function run() external returns (BootloaderFactory factory) {
        bytes memory code = vm.getCode("BootloaderFactory.sol:BootloaderFactory");
        address target = vm.computeCreate2Address(0, keccak256(code), CREATE2_FACTORY);
        if (target.code.length == 0) {
            vm.startBroadcast();
            (bool ok,) = CREATE2_FACTORY.call(bytes.concat(bytes32(0), code));
            vm.stopBroadcast();
            require(ok && target.code.length != 0, "CREATE2 failed");
        }
        factory = BootloaderFactory(target);
        Bootloader boot = factory.implementation();
        console2.log("Factory", target);
        console2.log("Bootloader", address(boot));
        console2.log("ECDSA verifier", address(boot.ecdsaVerifier()));
        console2.log("leanSPHINCS verifier", address(boot.leanSphincsVerifier()));
    }
}
