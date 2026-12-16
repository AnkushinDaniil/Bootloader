// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {IFrameVerifier} from "../frames/IFrameVerifier.sol";
import {INVALID_SIGNATURE} from "./ExampleConstants.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {LeanSphincs as Sphincs} from "lean-sphincs/LeanSphincs.sol";

/// @notice Standalone ERC-7913 verifier for 20-byte secp256k1 addresses.
contract Secp256k1Verifier is IERC7913SignatureVerifier, IFrameVerifier {
    function frameClaim(bytes calldata key) external pure returns (address, bytes32) {
        if (key.length != 20) return (address(0), 0);
        return (address(0x81a1), bytes32(uint256(uint160(bytes20(key)))));
    }

    function verify(bytes calldata key, bytes32 digest, bytes calldata signature) external pure returns (bytes4) {
        if (key.length != 20) return INVALID_SIGNATURE;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(digest, signature);
        if (err != ECDSA.RecoverError.NoError || recovered != address(bytes20(key))) return INVALID_SIGNATURE;
        return IERC7913SignatureVerifier.verify.selector;
    }
}

/// @notice Every listed verifier must accept its own key. The key is abi.encode(address[] verifiers, bytes[] keys).
///         The signature is abi.encode(bytes[] signatures), in the same order.
contract AllOfVerifier is IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 digest, bytes calldata signature) external view returns (bytes4) {
        (address[] memory verifiers, bytes[] memory keys) = abi.decode(key, (address[], bytes[]));
        bytes[] memory signatures = abi.decode(signature, (bytes[]));
        if (verifiers.length == 0 || keys.length != verifiers.length || signatures.length != verifiers.length) {
            return INVALID_SIGNATURE;
        }
        for (uint256 i; i < verifiers.length; ++i) {
            if (
                IERC7913SignatureVerifier(verifiers[i]).verify(keys[i], digest, signatures[i])
                    != IERC7913SignatureVerifier.verify.selector
            ) {
                return INVALID_SIGNATURE;
            }
        }
        return IERC7913SignatureVerifier.verify.selector;
    }
}

/// @notice The public key is P || root. The message is digest || 0x00000000.
contract SphincsVerifier is IERC7913SignatureVerifier, IFrameVerifier {
    Sphincs public immutable primitive = new Sphincs();

    /// @dev Zero-salt deployment of the pinned leanSPHINCS PROOF verifier in the wallet vectors.
    function frameClaim(bytes calldata key) external pure returns (address, bytes32) {
        if (key.length != 36 || bytes18(key[18:]) == 0) return (address(0), 0);
        return (0x160746835CA2A7e90ce989c79440b67aDF946c13, keccak256(key));
    }

    function verify(bytes calldata key, bytes32 digest, bytes calldata signature) external view returns (bytes4) {
        if (key.length != 36 || bytes18(key[18:]) == 0) return INVALID_SIGNATURE;
        if (!primitive.verify(bytes18(key[:18]), bytes18(key[18:]), digest, 0, signature)) return INVALID_SIGNATURE;
        return IERC7913SignatureVerifier.verify.selector;
    }
}
