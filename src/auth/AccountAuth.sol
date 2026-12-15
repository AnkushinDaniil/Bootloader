// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1822Proxiable} from "@openzeppelin/contracts/interfaces/draft-IERC1822.sol";
import {ACTIVATION_SLOT, UPDATE_NONCE_SLOT} from "../Constants.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {KeyConfig} from "./KeyConfig.sol";

interface IAuthority {
    function authorityHash() external view returns (bytes32);
}

/// @dev Shared proxy state, authority hash and implementation checks.
abstract contract AccountAuth is KeyConfig {
    address internal immutable SELF = address(this);
    error AlreadyInitialized();
    error InvalidImplementation();

    function _checkImplementation(address next) internal view {
        require(next != SELF && next != address(this) && next.code.length != 0, InvalidImplementation());
        require(IERC1822Proxiable(next).proxiableUUID() == ERC1967Utils.IMPLEMENTATION_SLOT, InvalidImplementation());
    }

    function _activation() internal pure returns (StorageSlot.Bytes32Slot storage) {
        return StorageSlot.getBytes32Slot(ACTIVATION_SLOT);
    }

    function _nonce() internal pure returns (StorageSlot.Uint256Slot storage) {
        return StorageSlot.getUint256Slot(UPDATE_NONCE_SLOT);
    }

    function _authorityAt(address implementation, uint256 epoch) internal view returns (bytes32) {
        return keccak256(abi.encode(implementation, epoch, _signer()));
    }

    function _authorityHash() internal view returns (bytes32) {
        return _authorityAt(ERC1967Utils.getImplementation(), _nonce().value);
    }
}
