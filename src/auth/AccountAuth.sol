// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {KEY_PROOF_TYPEHASH, UPDATE_NONCE_SLOT} from "../Constants.sol";
import {KeyConfig} from "./KeyConfig.sol";
import {Signer, SignerLib} from "./Signer.sol";

/// @dev Shared signing state and an atomic, destination-independent ERC-1967 switch.
abstract contract AccountAuth is KeyConfig {
    address internal immutable SELF = address(this);
    error AlreadyInitialized();
    error InvalidImplementation();
    error InvalidProof(uint256 index);

    event SignerUpdated(uint256 indexed nonce, bytes32 indexed signerHash);

    function _nonce() internal pure returns (StorageSlot.Uint256Slot storage) {
        return StorageSlot.getUint256Slot(UPDATE_NONCE_SLOT);
    }

    function updateNonce() public view returns (uint256) {
        return _nonce().value;
    }

    function _authorityHash(Signer memory current) internal view returns (bytes32) {
        return keccak256(abi.encode(ERC1967Utils.getImplementation(), updateNonce(), current));
    }

    function _keyProofAt(bytes32 state, bytes32 nextSigners, uint256 index) internal view returns (bytes32) {
        return _typed(keccak256(abi.encode(KEY_PROOF_TYPEHASH, state, nextSigners, index)));
    }

    /// @dev The current signer authorizes the call. A different signer also proves possession.
    function _replace(Signer calldata next, bytes memory proof) internal {
        SignerLib.check(next);
        Signer memory current = _signer();
        bytes32 nextHash = keccak256(abi.encode(next));
        if (nextHash == keccak256(abi.encode(current))) {
            require(proof.length == 0, InvalidProof(0));
        } else {
            require(
                proof.length != 0 && SignerLib.verify(next, _keyProofAt(_authorityHash(current), nextHash, 0), proof),
                InvalidProof(0)
            );
        }
        _setSigner(next);
        emit SignerUpdated(++_nonce().value, nextHash);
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
