// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/Script.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {LeanHandoff} from "../src/handoffs/LeanHandoff.sol";
import {DeterministicDeploy} from "./Deploy.s.sol";

/// @notice Optional wallet destinations. Run Deploy first and verify the Lean fixture with check-lean.sh.
contract DeployHandoffs is DeterministicDeploy {
    function run() external {
        bytes32 hash = keccak256(vm.getCode("BootloaderFactory.sol:BootloaderFactory"));
        Bootloader boot = BootloaderFactory(vm.computeCreate2Address(0, hash, CREATE2_FACTORY)).implementation();
        vm.startBroadcast();
        address target =
            _deploy(bytes.concat(vm.getCode("test/fixtures/LeanAccount.json"), abi.encode(boot.entryPoint())));
        LeanHandoff lean =
            LeanHandoff(_deploy(bytes.concat(vm.getCode("LeanHandoff.sol:LeanHandoff"), abi.encode(boot, target))));
        address leekt = _deploy(bytes.concat(vm.getCode("BunkerHandoffs.sol:LeektBunkerHandoff"), abi.encode(boot)));
        address yoav = _deploy(bytes.concat(vm.getCode("BunkerHandoffs.sol:YoavBunkerHandoff"), abi.encode(boot)));
        vm.stopBroadcast();
        console2.log("Lean installer", address(lean));
        console2.log("Lean destination", target);
        console2.log("Lean ECDSA", address(lean.leanEcdsa()));
        console2.log("Lean leanSPHINCS", address(lean.leanSphincs()));
        console2.log("Leekt Bunker", leekt);
        console2.log("Yoav Bunker", yoav);
    }
}
