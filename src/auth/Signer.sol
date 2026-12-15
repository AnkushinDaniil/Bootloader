// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";

/// @dev The verifier defines the key and signature encodings.
struct Signer {
    IERC7913SignatureVerifier verifier;
    bytes key;
}

library SignerLib {
    error NotAVerifier(IERC7913SignatureVerifier verifier);
    error EmptyKey();

    function check(Signer memory signer) internal view {
        require(address(signer.verifier).code.length != 0, NotAVerifier(signer.verifier));
        require(signer.key.length != 0, EmptyKey());
    }

    function verify(Signer memory signer, bytes32 digest, bytes memory signature) internal view returns (bool) {
        if (signer.key.length == 0) return false;
        (bool ok, bytes32 word,) = LowLevelCall.staticcallReturn64Bytes(
            address(signer.verifier), abi.encodeCall(IERC7913SignatureVerifier.verify, (signer.key, digest, signature))
        );
        return ok && LowLevelCall.returnDataSize() >= 32 && word == bytes32(IERC7913SignatureVerifier.verify.selector);
    }
}
