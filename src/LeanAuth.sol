// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {IERC1822Proxiable} from "@openzeppelin/contracts/interfaces/draft-IERC1822.sol";
import {SlotDerivation} from "@openzeppelin/contracts/utils/SlotDerivation.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Signer, Signers} from "./Signer.sol";
import {Secp256k1Verifier, LeanSphincs7913} from "./Verifiers.sol";

/// @dev Only the native verifier identities are part of the canonical deployment.
library LeanSetup {
    struct Verifiers {
        IERC7913SignatureVerifier ecdsa;
        IERC7913SignatureVerifier sphincs;
        IERC7913SignatureVerifier oneTime;
    }

    function deploy() internal returns (Verifiers memory v) {
        v.ecdsa = new Secp256k1Verifier();
        v.oneTime = new Secp256k1Verifier();
        v.sphincs = new LeanSphincs7913();
    }
}

interface IVerifierSet {
    function verifierSetHash() external view returns (bytes32);
}

/// @dev Lean's ordered N-of-N policy and signer layout with native ERC-7913 verification.
abstract contract LeanAuth {
    address internal immutable SELF = address(this);
    bytes32 internal immutable VERIFIER_SET;
    IERC7913SignatureVerifier internal immutable ECDSA;
    IERC7913SignatureVerifier internal immutable SPHINCS;
    IERC7913SignatureVerifier internal immutable ONE_TIME;
    bytes32 private constant DOMAIN =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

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
    error InvalidImplementation();

    constructor(LeanSetup.Verifiers memory v) {
        require(v.ecdsa != v.oneTime, InvalidKeySet());
        ECDSA = v.ecdsa;
        SPHINCS = v.sphincs;
        ONE_TIME = v.oneTime;
        VERIFIER_SET = keccak256(abi.encode(v));
    }

    function _checkImplementation(address next) internal view {
        require(next != SELF && next != address(this) && next.code.length != 0, InvalidImplementation());
        require(
            IERC1822Proxiable(next).proxiableUUID() == ERC1967Utils.IMPLEMENTATION_SLOT
                && IVerifierSet(next).verifierSetHash() == VERIFIER_SET,
            InvalidImplementation()
        );
    }

    function _activation() internal pure returns (StorageSlot.Bytes32Slot storage) {
        return StorageSlot.getBytes32Slot(SlotDerivation.erc7201Slot("bootloader.storage.Activation"));
    }

    function _history() internal pure returns (History storage state) {
        bytes32 slot = SlotDerivation.erc7201Slot("bootloader.storage.RetiredECDSA");
        assembly ("memory-safe") { state.slot := slot }
    }

    function _isRetired(address key) internal view returns (bool) {
        return _history().spent[key];
    }

    function _nonce() internal pure returns (StorageSlot.Uint256Slot storage) {
        return StorageSlot.getUint256Slot(SlotDerivation.erc7201Slot("bootloader.storage.UpdateNonce"));
    }

    function _authorityHash() internal view returns (bytes32) {
        return keccak256(abi.encode(ERC1967Utils.getImplementation(), _nonce().value, Signers.layout().signers));
    }

    function _typed(bytes32 message) internal view returns (bytes32) {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN, keccak256("Bootloader"), keccak256("1"), block.chainid, address(this)));
        return keccak256(abi.encodePacked(hex"1901", domain, message));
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
    function _ecdsa(IERC7913SignatureVerifier verifier) internal view returns (bool) {
        return verifier == ECDSA || verifier == ONE_TIME;
    }

    function _checkSigners(Signer[] calldata list) internal view {
        require(list.length != 0, NoSigners());
        for (uint256 i; i < list.length; ++i) {
            IERC7913SignatureVerifier v = list[i].verifier;
            bytes calldata key = list[i].key;
            require(address(v).code.length != 0, NotAVerifier(v));
            bool valid = key.length != 0;
            if (_ecdsa(v)) valid = key.length == 20 && bytes20(key) != 0;
            if (v == SPHINCS) valid = key.length == 36 && bytes18(key[18:]) != 0;
            require(valid, InvalidKey(v, key));
            if (_ecdsa(v)) {
                address owner = address(bytes20(key));
                require(!_isRetired(owner), Retired(owner));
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
            if (active[i].verifier == ONE_TIME) return true;
        }
        return false;
    }

    function _valid(bytes32 digest, bytes calldata signatures) internal view returns (bool) {
        Signer[] storage active = Signers.layout().signers;
        bool valid = active.length != 0;
        uint256 at = 0;
        for (uint256 i; i < active.length; ++i) {
            Signer storage signer = active[i];
            if (_ecdsa(signer.verifier) && _isRetired(address(bytes20(signer.key)))) return false;
            if (signatures.length < at + 2) return false;
            uint256 end = at + 2 + uint16(bytes2(signatures[at:at + 2]));
            if (signatures.length < end) return false;
            if (!Signers.verify(signer, digest, signatures[at + 2:end])) valid = false;
            at = end;
        }
        return valid && at == signatures.length;
    }
}
