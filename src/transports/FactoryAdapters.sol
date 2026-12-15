// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Signer} from "../Signer.sol";
import {BootloaderFactory} from "../BootloaderFactory.sol";

/// @dev Neither adapter issues CREATE2 or verifies an approval. The caller is fixed at deployment.
abstract contract FactoryAdapter {
    BootloaderFactory public immutable factory;
    address private immutable CALLER;

    error Unauthorized();

    constructor(BootloaderFactory target, address caller) {
        require(caller != address(0), Unauthorized());
        factory = target;
        CALLER = caller;
    }

    function createAccount(
        Signer[] calldata initial,
        address implementation,
        bytes calldata initData,
        bytes calldata approval
    ) external returns (address) {
        require(msg.sender == CALLER, Unauthorized());
        return factory.createAndMigrate(initial, implementation, initData, approval);
    }
}

contract Factory4337 is FactoryAdapter {
    constructor(BootloaderFactory target, address senderCreator) FactoryAdapter(target, senderCreator) {}
}

contract FactoryFrames is FactoryAdapter {
    constructor(BootloaderFactory target) FactoryAdapter(target, address(0xaa)) {}
}
