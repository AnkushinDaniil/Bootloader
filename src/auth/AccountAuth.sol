// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {KEY_PROOF_TYPEHASH, SIGNER_STORAGE} from "../Constants.sol";
import {KeyConfig} from "./KeyConfig.sol";
import {Signer, SignerLib} from "./Signer.sol";

/// @dev Optional extra condition for implementations which require activation before first use.
/// The slot is read on the proxy after setup. This can only add to the mandatory signer check.
interface IRequiredActivation {
    function requiredActivationSlot() external pure returns (bytes32);
}

/// @dev Shared signing state and an atomic, destination-independent ERC-1967 switch.
abstract contract AccountAuth is KeyConfig {
    address internal immutable SELF = address(this);
    error AlreadyInitialized();
    error InvalidImplementation();
    error InvalidProof(uint256 index);
    error InvalidProofCount(uint256 expected, uint256 actual);

    event SignerUpdated(uint256 indexed nonce, bytes32 indexed signerHash);

    /// @notice Check the proposed list directly on the implementation, without reading a proxy.
    function checkSigners(Signer[] calldata proposed) external view virtual returns (bytes32) {
        require(address(this) == SELF, InvalidImplementation());
        SignerLib.check(proposed);
        return SIGNER_STORAGE;
    }

    function _implementation() internal view virtual returns (address) {
        return address(this) == SELF ? SELF : ERC1967Utils.getImplementation();
    }

    /// @dev A delegation can carry stale storage. An implementation slot alone cannot identify a proxy.
    function _isProxy() internal view returns (bool) {
        return address(this) != SELF && ERC1967Utils.getImplementation() == SELF && !_hasDelegationPrefix(address(this));
    }

    function _hasDelegationPrefix(address target) private view returns (bool delegated) {
        assembly ("memory-safe") {
            extcodecopy(target, 0, 0, 1)
            delegated := eq(byte(0, mload(0)), 0xef)
        }
    }

    function _authorityHash(Signer[] memory current) internal view returns (bytes32) {
        return keccak256(abi.encode(_implementation(), updateNonce(), current));
    }

    function _keyProofAt(bytes32 state, bytes32 nextSigners, uint256 index) internal view returns (bytes32) {
        return _typed(keccak256(abi.encode(KEY_PROOF_TYPEHASH, state, nextSigners, index)));
    }

    /// @dev All possession proofs bind the same pre-rotation authority and new ordered list.
    /// A retained pair, even at a new position, needs an empty proof.
    function _replace(Signer[] calldata next, bytes[] calldata proofs) internal {
        SignerLib.check(next);
        require(proofs.length == next.length, InvalidProofCount(next.length, proofs.length));
        Signer[] memory current = _signers();
        bytes32 state = _authorityHash(current);
        bytes32 nextHash = keccak256(abi.encode(next));
        for (uint256 i; i < next.length; ++i) {
            bytes calldata proof = proofs[i];
            if (_retained(current, next[i])) {
                require(proof.length == 0, InvalidProof(i));
            } else {
                require(
                    proof.length != 0 && SignerLib.verify(next[i], _keyProofAt(state, nextHash, i), proof),
                    InvalidProof(i)
                );
            }
        }
        _rotate(next, nextHash);
    }

    function _rotate(Signer[] calldata next, bytes32 nextHash) internal {
        _setSigners(next);
        emit SignerUpdated(++_layout().updateNonce, nextHash);
    }

    function _retained(Signer[] memory current, Signer calldata proposed) private pure returns (bool) {
        bytes32 keyHash = keccak256(proposed.key);
        for (uint256 i; i < current.length; ++i) {
            if (current[i].verifier == proposed.verifier && keccak256(current[i].key) == keyHash) return true;
        }
        return false;
    }

    /// @dev Always query the destination directly against the post-rotation list. Setup runs on
    /// the switched proxy and sees the migration nonce. Read back shared storage, never its getters.
    function _installImplementation(address next, bytes memory initData) internal returns (uint256 epoch) {
        require(
            _isProxy() && next != SELF && next != address(this) && next.code.length != 0 && !_hasDelegationPrefix(next),
            InvalidImplementation()
        );

        Layout storage layout = _layout();
        Signer[] memory current = layout.signers;
        require(current.length != 0, SignerLib.NoSigners());
        bytes32 expected = keccak256(abi.encode(current));
        (bool ok, bytes32 word,) =
            LowLevelCall.staticcallReturn64Bytes(next, abi.encodeCall(this.checkSigners, current));
        require(ok && LowLevelCall.returnDataSize() == 32 && word == SIGNER_STORAGE, InvalidImplementation());

        epoch = ++layout.updateNonce;
        ERC1967Utils.upgradeToAndCall(next, "");
        if (initData.length != 0) Address.functionCall(address(this), initData);
        require(
            ERC1967Utils.getImplementation() == next && layout.updateNonce == epoch
                && keccak256(abi.encode(layout.signers)) == expected,
            InvalidImplementation()
        );
        // A modular upgrade may inherit activation. A first installation must actually activate.
        (ok, word,) =
            LowLevelCall.staticcallReturn64Bytes(next, abi.encodeCall(IRequiredActivation.requiredActivationSlot, ()));
        if (ok && LowLevelCall.returnDataSize() == 32 && word != 0) {
            require(StorageSlot.getBytes32Slot(word).value != 0, InvalidImplementation());
        }
    }
}
