// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/Script.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {ENTRY_POINT_V09} from "../src/examples/ExampleConstants.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

/// @notice Optional infrastructure. This does not sign a delegation or initialize an EOA.
contract Deploy7702 is DeterministicDeploy {
    function run() external returns (address delegate) {
        address creator = address(IEntryPoint(ENTRY_POINT_V09).senderCreator());
        require(creator.code.length != 0, "Missing SenderCreator");
        address transport = _deploy(vm.getCode("Transport4337.sol:Transport4337"));
        delegate = _deploy(bytes.concat(vm.getCode("Account7702.sol:Account7702"), abi.encode(transport)));
        console2.log("SenderCreator", creator);
        console2.log("Transport4337", transport);
        console2.log("Account7702", delegate);
    }
}
