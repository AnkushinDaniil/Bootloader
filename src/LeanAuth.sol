// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {SlotDerivation} from "@openzeppelin/contracts/utils/SlotDerivation.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Signer, Signers} from "./Signer.sol";
import {Secp256k1Verifier, LeanSphincs7913} from "./Verifiers.sol";
import {FrameLogic} from "./FrameLogic.sol";

/// @dev Shared infrastructure is deployed identically even on chains without Frames.
library LeanSetup {
    struct Verifiers {
        IERC7913SignatureVerifier ecdsa;
        IERC7913SignatureVerifier sphincs;
        FrameLogic frames;
        IERC7913SignatureVerifier oneTime;
    }

    function deploy() internal returns (Verifiers memory v) {
        v.ecdsa = new Secp256k1Verifier();
        v.oneTime = new Secp256k1Verifier();
        v.sphincs = new LeanSphincs7913();
        v.frames = new FrameLogic(v.ecdsa, v.oneTime, v.sphincs);
    }
}

/// @dev Lean's ordered N-of-N policy and signer layout with native ERC-7913 verification.
abstract contract LeanAuth {
    FrameLogic public immutable frameLogic;
    IERC7913SignatureVerifier public immutable ecdsaVerifier;
    IERC7913SignatureVerifier public immutable leanSphincsVerifier;
    IERC7913SignatureVerifier public immutable oneTime;
    bytes32 private constant DOMAIN =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant PROOF = keccak256("AcceptKey(bytes32 state,bytes32 nextSigners,uint256 index)");

    struct History {
        mapping(address => bool) spent;
    }

    error AlreadyInitialized();
    error NoSigners();
    error NotAVerifier(IERC7913SignatureVerifier verifier);
    error InvalidKey(IERC7913SignatureVerifier verifier, bytes key);
    error DuplicateSigner(IERC7913SignatureVerifier verifier, bytes key);
    error Retired(address key);
    error InvalidProof(uint256 index);
    error InvalidKeySet();
    error RotationRequired();

    constructor(LeanSetup.Verifiers memory verifiers) {
        require(verifiers.ecdsa != verifiers.oneTime, InvalidKeySet());
        frameLogic = verifiers.frames;
        ecdsaVerifier = verifiers.ecdsa;
        leanSphincsVerifier = verifiers.sphincs;
        oneTime = verifiers.oneTime;
    }

    function _history() private pure returns (History storage state) {
        bytes32 slot = SlotDerivation.erc7201Slot("bootloader.storage.RetiredECDSA");
        assembly ("memory-safe") { state.slot := slot }
    }

    function isRetired(address key) public view returns (bool) {
        return _history().spent[key];
    }

    function _nonce() internal pure returns (StorageSlot.Uint256Slot storage) {
        return StorageSlot.getUint256Slot(SlotDerivation.erc7201Slot("bootloader.storage.UpdateNonce"));
    }

    function updateNonce() public view returns (uint256) {
        return _nonce().value;
    }

    function _executionNonce() internal pure returns (StorageSlot.Uint256Slot storage) {
        return StorageSlot.getUint256Slot(SlotDerivation.erc7201Slot("bootloader.storage.ExecutionNonce"));
    }

    function executionNonce() public view returns (uint256) {
        return _executionNonce().value;
    }

    function signers() external view returns (Signer[] memory) {
        return Signers.layout().signers;
    }

    function authorityHash() public view returns (bytes32) {
        return keccak256(abi.encode(ERC1967Utils.getImplementation(), updateNonce(), Signers.layout().signers));
    }

    function _typed(bytes32 message) internal view returns (bytes32) {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN, keccak256("Bootloader"), keccak256("1"), block.chainid, address(this)));
        return keccak256(abi.encodePacked(hex"1901", domain, message));
    }

    function keyProofHash(bytes32 nextSigners, uint256 index) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(PROOF, authorityHash(), nextSigners, index)));
    }

    function _initialize(Signer[] calldata initial) internal {
        Signer[] storage active = Signers.layout().signers;
        require(active.length == 0, AlreadyInitialized());
        _checkSigners(initial);
        for (uint256 i; i < initial.length; ++i) {
            active.push(initial[i]);
        }
    }

    // Classes follow the pinned verifier identities. A 20-byte key alone says nothing about its scheme.
    function _ecdsa(IERC7913SignatureVerifier verifier) private view returns (bool) {
        return verifier == ecdsaVerifier || verifier == oneTime;
    }

    function _checkSigners(Signer[] calldata list) private view {
        require(list.length != 0, NoSigners());
        for (uint256 i; i < list.length; ++i) {
            IERC7913SignatureVerifier v = list[i].verifier;
            bytes calldata key = list[i].key;
            require(address(v).code.length != 0, NotAVerifier(v));
            bool valid = key.length != 0;
            if (_ecdsa(v)) valid = key.length == 20 && bytes20(key) != 0;
            if (v == leanSphincsVerifier) valid = key.length == 36 && bytes18(key[18:]) != 0;
            require(valid, InvalidKey(v, key));
            if (_ecdsa(v)) {
                address owner = address(bytes20(key));
                require(!isRetired(owner), Retired(owner));
            }
            for (uint256 j; j < i; ++j) {
                if (keccak256(list[j].key) != keccak256(key)) continue;
                require(list[j].verifier != v, DuplicateSigner(v, key));
                require(!_ecdsa(v) || !_ecdsa(list[j].verifier), InvalidKeySet());
            }
        }
    }

    function _hasOneTime() internal view returns (bool) {
        Signer[] storage active = Signers.layout().signers;
        for (uint256 i; i < active.length; ++i) {
            if (active[i].verifier == oneTime) return true;
        }
        return false;
    }

    function _valid(bytes32 digest, bytes calldata signatures) internal view returns (bool) {
        Signer[] storage active = Signers.layout().signers;
        bool valid = active.length != 0;
        uint256 at = 0;
        for (uint256 i; i < active.length; ++i) {
            Signer storage signer = active[i];
            if (_ecdsa(signer.verifier) && isRetired(address(bytes20(signer.key)))) return false;
            if (signatures.length < at + 2) return false;
            uint256 end = at + 2 + uint16(bytes2(signatures[at:at + 2]));
            if (signatures.length < end) return false;
            if (!Signers.verify(signer, digest, signatures[at + 2:end])) valid = false;
            at = end;
        }
        return valid && at == signatures.length;
    }

    /// @dev Retire designated credentials first, so even the same replacement
    /// cannot reinstall one. Any invalid proof or failed handoff unwinds the writes.
    function _replace(Signer[] calldata next, bytes[] memory proofs) internal {
        Signer[] storage old = Signers.layout().signers;
        require(proofs.length == 0 || proofs.length == next.length, InvalidKeySet());
        for (uint256 i; i < old.length; ++i) {
            if (old[i].verifier == oneTime) {
                address key = address(bytes20(old[i].key));
                require(!isRetired(key), Retired(key));
                _history().spent[key] = true;
            }
        }
        _checkSigners(next);
        bytes32 nextHash = keccak256(abi.encode(next));
        for (uint256 i; i < next.length; ++i) {
            Signer calldata s = next[i];
            bool fresh = true;
            for (uint256 j; j < old.length; ++j) {
                if (keccak256(old[j].key) != keccak256(s.key)) continue;
                require(s.verifier != oneTime || !_ecdsa(old[j].verifier), InvalidKeySet());
                if (s.verifier == old[j].verifier) fresh = false;
            }
            if (fresh && s.verifier != oneTime) {
                require(
                    proofs.length != 0 && proofs[i].length != 0
                        && Signers.verify(s, keyProofHash(nextHash, i), proofs[i]),
                    InvalidProof(i)
                );
            } else {
                require(proofs.length == 0 || proofs[i].length == 0, InvalidProof(i));
            }
        }
        delete Signers.layout().signers;
        for (uint256 i; i < next.length; ++i) {
            old.push(next[i]);
        }
    }
}
