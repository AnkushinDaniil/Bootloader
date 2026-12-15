// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";

/// @notice Deploy the canonical issuer and Bootloader independently of any wallet's verifiers.
contract Deploy is Script {
    function run() external returns (BootloaderFactory deployer) {
        bytes memory code = vm.getCode("BootloaderFactory.sol:BootloaderFactory");
        address issuer = vm.computeCreate2Address(0, keccak256(code), CREATE2_FACTORY);
        if (issuer.code.length == 0) {
            vm.startBroadcast();
            (bool ok,) = CREATE2_FACTORY.call(bytes.concat(bytes32(0), code));
            vm.stopBroadcast();
            require(ok && issuer.code.length != 0, "CREATE2 failed");
        }
        deployer = BootloaderFactory(issuer);
        console2.log("Factory", issuer);
        console2.log("Bootloader", address(deployer.bootloader()));
    }
}
