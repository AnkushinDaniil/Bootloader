// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";

/// @dev The verifier defines the key and raw proof encodings.
struct Signer {
    IERC7913SignatureVerifier verifier;
    bytes key;
}

library SignerLib {
    error NoSigners();
    error NotAVerifier(IERC7913SignatureVerifier verifier);
    error EmptyKey();
    error DuplicateSigner(IERC7913SignatureVerifier verifier, bytes key);

    function check(Signer[] calldata list) internal view {
        require(list.length != 0, NoSigners());
        for (uint256 i; i < list.length; ++i) {
            Signer calldata signer = list[i];
            require(address(signer.verifier).code.length != 0, NotAVerifier(signer.verifier));
            require(signer.key.length != 0, EmptyKey());
            bytes32 keyHash = keccak256(signer.key);
            for (uint256 j; j < i; ++j) {
                require(
                    signer.verifier != list[j].verifier || keyHash != keccak256(list[j].key),
                    DuplicateSigner(signer.verifier, signer.key)
                );
            }
        }
    }

    /// @dev Exactly one big-endian uint16 length and raw proof per signer, in storage order.
    function validate(Signer[] memory list, bytes32 digest, bytes calldata signatures) internal view returns (bool) {
        if (list.length == 0) return false;
        uint256 offset = 0;
        for (uint256 i; i < list.length; ++i) {
            if (signatures.length < offset + 2) return false;
            uint256 end = offset + 2 + uint16(bytes2(signatures[offset:offset + 2]));
            if (end > signatures.length || !verify(list[i], digest, signatures[offset + 2:end])) return false;
            offset = end;
        }
        return offset == signatures.length;
    }

    function verify(Signer memory signer, bytes32 digest, bytes memory signature) internal view returns (bool) {
        if (signer.key.length == 0) return false;
        (bool ok, bytes32 word,) = LowLevelCall.staticcallReturn64Bytes(
            address(signer.verifier), abi.encodeCall(IERC7913SignatureVerifier.verify, (signer.key, digest, signature))
        );
        return ok && LowLevelCall.returnDataSize() == 32 && word == bytes32(IERC7913SignatureVerifier.verify.selector);
    }
}
