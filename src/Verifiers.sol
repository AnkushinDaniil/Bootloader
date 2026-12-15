// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";

/// @notice Two deployments use identical cryptography. The account assigns key lifetime by address.
contract Secp256k1Verifier is IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 digest, bytes calldata signature) external pure returns (bytes4) {
        if (key.length != 20) return 0xffffffff;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(digest, signature);
        if (err != ECDSA.RecoverError.NoError || recovered != address(bytes20(key))) return 0xffffffff;
        return IERC7913SignatureVerifier.verify.selector;
    }
}

/// @notice The public key is P || root. The message is digest || 0x00000000.
contract LeanSphincs7913 is IERC7913SignatureVerifier {
    LeanSphincs public immutable primitive = new LeanSphincs();

    function verify(bytes calldata key, bytes32 digest, bytes calldata signature) external view returns (bytes4) {
        if (key.length != 36 || bytes18(key[18:]) == 0) return 0xffffffff;
        if (!primitive.verify(bytes18(key[:18]), bytes18(key[18:]), digest, 0, signature)) return 0xffffffff;
        return IERC7913SignatureVerifier.verify.selector;
    }
}
