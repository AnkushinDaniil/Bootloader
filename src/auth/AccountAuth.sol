// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {KeyConfig} from "./KeyConfig.sol";

/// @dev Shared signing state and an atomic, destination-independent ERC-1967 switch.
abstract contract AccountAuth is KeyConfig {
    address internal immutable SELF = address(this);
    error AlreadyInitialized();
    error InvalidImplementation();

    function _authorityAt(address implementation, uint256 epoch) internal view returns (bytes32) {
        return keccak256(abi.encode(implementation, epoch, _signer()));
    }

    /// @dev Setup sees the new implementation and the proxy as its caller. An initializer
    /// must revert on failure. Its ABI and authorization policy belong to the destination.
    function _installImplementation(address next, bytes memory initData) internal {
        require(next != SELF && next != address(this) && next.code.length != 0, InvalidImplementation());
        ERC1967Utils.upgradeToAndCall(next, "");
        if (initData.length != 0) Address.functionCall(address(this), initData);
        require(ERC1967Utils.getImplementation() == next, InvalidImplementation());
    }
}
