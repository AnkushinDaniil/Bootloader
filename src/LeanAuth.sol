// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanAccount} from "lean/src/LeanAccount.sol";
import {EcdsaVerifier} from "lean/src/verifiers/EcdsaVerifier.sol";
import {IFrameVerifier} from "lean/src/frame/IFrameVerifier.sol";
import {SlotDerivation} from "@openzeppelin/contracts/utils/SlotDerivation.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {FrameCode} from "lean/src/frame/FrameCode.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {LeanSphincsVerifier, ILeanSphincs} from "lean/src/verifiers/LeanSphincsVerifier.sol";
import {LeanFrameAccount} from "lean/src/frame/LeanFrameAccount.sol";

/// @dev Identical shared verifiers on every chain, including those without Frames.
/// Separate their creation code from the account's runtime.
library LeanSetup {
    struct Verifiers {
        EcdsaVerifier ecdsa;
        LeanSphincsVerifier sphincs;
        LeanFrameAccount frames;
        OneTimeVerifier oneTime;
    }

    function deploy() internal returns (Verifiers memory v) {
        v.ecdsa = new EcdsaVerifier();
        v.oneTime = new OneTimeVerifier();
        v.sphincs = new LeanSphincsVerifier(ILeanSphincs(address(new LeanSphincs())));
        bytes memory code = FrameCode.LEAN_SPHINCS_PROOF;
        address proof;
        assembly ("memory-safe") {
            proof := create(0, add(code, 32), mload(code))
        }
        require(proof.code.length != 0, LeanFrameAccount.FrameInstructionFailed());
        // Only checkSigners, frameClaim and verifyFrame are used from this helper.
        v.frames = new LeanFrameAccount(
            IEntryPoint(address(0)), LeanFrameAccount.FrameVerifiers(v.ecdsa, address(0x81a1), v.sphincs, proof)
        );
    }
}

/// @notice The verifier address designates one-time use. The stored key
/// remains the standard Lean 20-byte ECDSA address. No ERC-1271 authority.
contract OneTimeVerifier is EcdsaVerifier, IFrameVerifier {
    function frameClaim(bytes calldata key) external pure returns (address, bytes32) {
        return (address(0x81a1), bytes32(uint256(uint160(bytes20(key)))));
    }
}

/// @dev The Lean layout, ordered proofs and signer policy live here. Retirement
/// uses an independent namespace, as does the monotonic update counter.
abstract contract LeanAuth {
    LeanFrameAccount public immutable frameLogic;
    EcdsaVerifier public immutable ecdsaVerifier;
    LeanSphincsVerifier public immutable leanSphincsVerifier;
    OneTimeVerifier public immutable oneTime;
    bytes32 private constant DOMAIN =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant PROOF = keccak256("AcceptKey(bytes32 state,bytes32 nextSigners,uint256 index)");

    struct History {
        mapping(address => bool) spent;
    }

    error Retired(address key);
    error InvalidProof(uint256 index);
    error InvalidKeySet();
    error RotationRequired();

    constructor(LeanSetup.Verifiers memory verifiers) {
        frameLogic = verifiers.frames;
        ecdsaVerifier = verifiers.ecdsa;
        leanSphincsVerifier = verifiers.sphincs;
        oneTime = verifiers.oneTime;
    }

    function _layout() internal pure returns (LeanAccount.Layout storage state) {
        bytes32 slot = SlotDerivation.erc7201Slot("leanaccount.storage.LeanAccount");
        assembly ("memory-safe") { state.slot := slot }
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

    function signers() external view returns (LeanAccount.Signer[] memory) {
        return _layout().signers;
    }

    function authorityHash() public view returns (bytes32) {
        return _authorityHash(ERC1967Utils.getImplementation());
    }

    function _authorityHash(address implementation) internal view returns (bytes32) {
        return keccak256(abi.encode(implementation, updateNonce(), _layout().signers));
    }

    function _typed(bytes32 message) internal view returns (bytes32) {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN, keccak256("Bootloader"), keccak256("1"), block.chainid, address(this)));
        return keccak256(abi.encodePacked(hex"1901", domain, message));
    }

    function keyProofHash(bytes32 nextSigners, uint256 index) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(PROOF, authorityHash(), nextSigners, index)));
    }

    /// @dev Creation validates key formats without demanding signatures from
    /// the initial keys. Their exact ordered list commits to the CREATE2 address.
    function _initialize(LeanAccount.Signer[] calldata initial) internal {
        frameLogic.checkSigners(initial);
        LeanAccount.Signer[] storage active = _layout().signers;
        require(active.length == 0, LeanAccount.AlreadyInitialized());
        for (uint256 i; i < initial.length; ++i) {
            _checkDuplicateKey(initial, i);
            active.push(initial[i]);
        }
    }

    function _checkDuplicateKey(LeanAccount.Signer[] calldata list, uint256 i) private pure {
        if (list[i].key.length != 20) return;
        for (uint256 j; j < i; ++j) {
            require(keccak256(list[j].key) != keccak256(list[i].key), InvalidKeySet());
        }
    }

    function _hasOneTime() internal view returns (bool) {
        LeanAccount.Signer[] storage active = _layout().signers;
        for (uint256 i; i < active.length; ++i) {
            if (active[i].verifier == oneTime) return true;
        }
        return false;
    }

    /// @dev Lean's ordered N-of-N framing. A spent address cannot return even
    /// through the reusable ECDSA verifier. Only one-time signers are retired.
    function _valid(bytes32 digest, bytes calldata signatures) internal view returns (bool) {
        LeanAccount.Signer[] storage active = _layout().signers;
        bool valid = active.length != 0;
        uint256 at = 0;
        for (uint256 i; i < active.length; ++i) {
            LeanAccount.Signer storage signer = active[i];
            if (signer.key.length == 20 && isRetired(address(bytes20(signer.key)))) return false;
            if (signatures.length < at + 2) return false;
            uint256 end = at + 2 + uint16(bytes2(signatures[at:at + 2]));
            if (signatures.length < end) return false;
            if (!signer.verifier.verify(signer.key, digest, signatures[at + 2:end])) valid = false;
            at = end;
        }
        return valid && at == signatures.length;
    }

    /// @dev Like MigrationValidator's used-signer registry, scoped here by
    /// the proxy itself. These changes revert together with any later failure.
    function _replace(LeanAccount.Signer[] calldata next, bytes[] memory proofs) internal {
        frameLogic.checkSigners(next);
        LeanAccount.Signer[] storage old = _layout().signers;
        require(proofs.length == 0 || proofs.length == next.length, InvalidKeySet());
        for (uint256 i; i < old.length; ++i) {
            if (old[i].verifier == oneTime) {
                address key = address(bytes20(old[i].key));
                require(!isRetired(key), Retired(key));
                _history().spent[key] = true;
            }
        }
        bytes32 nextHash = keccak256(abi.encode(next));
        for (uint256 i; i < next.length; ++i) {
            LeanAccount.Signer calldata s = next[i];
            bool fresh = true;
            if (s.key.length == 20) {
                address key = address(bytes20(s.key));
                require(!isRetired(key), Retired(key));
                _checkDuplicateKey(next, i);
            }
            for (uint256 j; j < old.length; ++j) {
                if (keccak256(old[j].key) == keccak256(s.key)) {
                    require(s.verifier != oneTime, InvalidKeySet());
                    if (s.verifier == old[j].verifier) fresh = false;
                }
            }
            if (fresh && s.verifier != oneTime) {
                require(
                    proofs.length != 0 && s.verifier.verify(s.key, keyProofHash(nextHash, i), proofs[i]),
                    InvalidProof(i)
                );
            } else {
                // Never demand a signature from an undisclosed one-time successor.
                require(proofs.length == 0 || proofs[i].length == 0, InvalidProof(i));
            }
        }
        delete _layout().signers;
        for (uint256 i; i < next.length; ++i) {
            old.push(next[i]);
        }
    }
}
