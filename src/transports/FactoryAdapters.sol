// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Signer} from "../Signer.sol";
import {CanonicalDeployer} from "../core/CanonicalDeployer.sol";

/// @dev Neither adapter issues CREATE2 or verifies an approval. The caller is fixed at deployment.
abstract contract FactoryAdapter {
    CanonicalDeployer public immutable deployer;
    address private immutable CALLER;

    error Unauthorized();

    constructor(CanonicalDeployer target, address caller) {
        require(caller != address(0), Unauthorized());
        deployer = target;
        CALLER = caller;
    }

    function createAccount(Signer[] calldata initial, bytes calldata execution, bytes calldata approval)
        external
        returns (address)
    {
        require(msg.sender == CALLER, Unauthorized());
        return deployer.createAndMigrate(initial, execution, approval);
    }
}

contract Factory4337 is FactoryAdapter {
    constructor(CanonicalDeployer target, address senderCreator) FactoryAdapter(target, senderCreator) {}
}

contract FactoryFrames is FactoryAdapter {
    constructor(CanonicalDeployer target) FactoryAdapter(target, address(0xaa)) {}
}
