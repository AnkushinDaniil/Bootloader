// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/Script.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

/// @notice Deploy the canonical issuer independently of verifiers, EntryPoint or a Frames helper.
contract Deploy is DeterministicDeploy {
    function run() external returns (BootloaderFactory deployer) {
        deployer = BootloaderFactory(_deploy(vm.getCode("BootloaderFactory.sol:BootloaderFactory")));
        address bootloader = address(deployer.bootloader());
        bytes memory code = vm.getCode("ERC1967Proxy.sol:ERC1967Proxy");
        console2.log("Factory", address(deployer));
        console2.log("Bootloader", bootloader);
        console2.log("Proxy init code hash");
        console2.logBytes32(keccak256(bytes.concat(code, abi.encode(bootloader, bytes("")))));
    }
}
