// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1822Proxiable} from "@openzeppelin/contracts/interfaces/draft-IERC1822.sol";
import {
    ACTIVATION_SLOT,
    UPDATE_NONCE_SLOT,
    EIP712_PREFIX,
    DOMAIN_TYPEHASH,
    NAME_HASH,
    VERSION_HASH
} from "./Constants.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {KeyConfig} from "./KeyConfig.sol";
import {SignerLib} from "./Signer.sol";

interface IAuthority {
    function authorityHash() external view returns (bytes32);
}

/// @dev Common state and approval encoding. The active verifier is always read from the proxy.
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

    function _typed(bytes32 message) internal view returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
        return keccak256(abi.encodePacked(EIP712_PREFIX, domain, message));
    }

    /// @dev Preserve the wallet wire format with exactly one length-prefixed signature.
    function _valid(bytes32 digest, bytes calldata signature) internal view returns (bool) {
        return signature.length >= 2 && uint16(bytes2(signature[:2])) == signature.length - 2
            && SignerLib.verify(_signer(), digest, signature[2:]);
    }
}
