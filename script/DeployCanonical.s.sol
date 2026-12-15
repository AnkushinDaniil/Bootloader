// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {CanonicalDeployer} from "../src/core/CanonicalDeployer.sol";

/// @notice Only the fixed issuer, its Bootloader and the three native verifier identities.
contract DeployCanonical is Script {
    function run() external returns (CanonicalDeployer deployer) {
        bytes memory code = vm.getCode("CanonicalDeployer.sol:CanonicalDeployer");
        address issuer = vm.computeCreate2Address(0, keccak256(code), CREATE2_FACTORY);
        if (issuer.code.length == 0) {
            vm.startBroadcast();
            (bool ok,) = CREATE2_FACTORY.call(bytes.concat(bytes32(0), code));
            vm.stopBroadcast();
            require(ok && issuer.code.length != 0, "CREATE2 failed");
        }
        deployer = CanonicalDeployer(issuer);
        console2.log("Canonical deployer", issuer);
        console2.log("Canonical Bootloader", address(deployer.implementation()));
        console2.log("Reusable ECDSA", address(deployer.implementation().ecdsaVerifier()));
        console2.log("One-time ECDSA", address(deployer.implementation().oneTime()));
        console2.log("leanSPHINCS", address(deployer.implementation().leanSphincsVerifier()));
    }
}
