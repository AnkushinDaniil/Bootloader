// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1822Proxiable} from "@openzeppelin/contracts/interfaces/draft-IERC1822.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {ERC165} from "@openzeppelin/contracts/utils/introspection/ERC165.sol";
import {IVerifier} from "lean/src/IVerifier.sol";
import {EcdsaVerifier} from "lean/src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsVerifier, ILeanSphincs} from "lean/src/verifiers/LeanSphincsVerifier.sol";
import {Signer, Signers, IBootloaderHandoff} from "../Signer.sol";
import {LeanSphincs7913} from "../Verifiers.sol";
import {Bootloader} from "../Bootloader.sol";

interface ILeanDestination {
    function entryPoint() external view returns (address);
    function checkSigners(LeanHandoff.LegacySigner[] calldata signers) external view;
}

/// @notice Destination-side installer. Only the final, unmodified upstream account remains installed.
/// The signed initializer names the same final implementation as the immutable configuration.
contract LeanHandoff is ERC165, IERC1822Proxiable, IBootloaderHandoff {
    struct LegacySigner {
        IVerifier verifier;
        bytes key;
    }

    address private immutable SELF = address(this);
    address private immutable NATIVE_ECDSA;
    address private immutable NATIVE_SPHINCS;
    address public immutable implementation;
    IVerifier public immutable leanEcdsa;
    IVerifier public immutable leanSphincs;

    error UnsupportedVerifier(address verifier);
    error InvalidInitialization();

    constructor(Bootloader source, address target) {
        require(IERC1822Proxiable(target).proxiableUUID() == ERC1967Utils.IMPLEMENTATION_SLOT, InvalidInitialization());
        require(ILeanDestination(target).entryPoint() == address(source.entryPoint()), InvalidInitialization());
        implementation = target;
        NATIVE_ECDSA = address(source.ecdsaVerifier());
        NATIVE_SPHINCS = address(source.leanSphincsVerifier());
        leanEcdsa = new EcdsaVerifier();
        leanSphincs = new LeanSphincsVerifier(ILeanSphincs(address(LeanSphincs7913(NATIVE_SPHINCS).primitive())));
    }

    function proxiableUUID() external view returns (bytes32) {
        require(address(this) == SELF, InvalidInitialization());
        return ERC1967Utils.IMPLEMENTATION_SLOT;
    }

    function supportsInterface(bytes4 id) public view override returns (bool) {
        return id == type(IBootloaderHandoff).interfaceId || super.supportsInterface(id);
    }

    function _map(address verifier) private view returns (IVerifier) {
        if (verifier == NATIVE_ECDSA) return leanEcdsa;
        if (verifier == NATIVE_SPHINCS) return leanSphincs;
        // Includes one-time keys. Lean has no equivalent retirement rule.
        revert UnsupportedVerifier(verifier);
    }

    function mappedSigners(Signer[] calldata native) public view returns (LegacySigner[] memory result) {
        result = new LegacySigner[](native.length);
        for (uint256 i; i < native.length; ++i) {
            result[i] = LegacySigner(_map(address(native[i].verifier)), native[i].key);
        }
    }

    function previewHandoff(Signer[] calldata native, bool, bytes calldata initData)
        external
        view
        returns (address, bytes32)
    {
        require(
            keccak256(initData) == keccak256(abi.encodeCall(this.acceptSigners, implementation)),
            InvalidInitialization()
        );
        LegacySigner[] memory mapped = mappedSigners(native);
        ILeanDestination(implementation).checkSigners(mapped);
        return (implementation, keccak256(abi.encode(mapped)));
    }

    function acceptSigners(address target) external {
        require(
            msg.sender == address(this) && ERC1967Utils.getImplementation() == SELF && target == implementation,
            InvalidInitialization()
        );
        LegacySigner[] storage active = _signers();
        for (uint256 i; i < active.length; ++i) {
            active[i].verifier = _map(address(active[i].verifier));
        }
        ERC1967Utils.upgradeToAndCall(target, "");
    }

    function _signers() private pure returns (LegacySigner[] storage list) {
        // Same ERC-7201 array. Only the verifier ABI changes.
        Signers.Layout storage state = Signers.layout();
        assembly ("memory-safe") { list.slot := state.slot }
    }
}
