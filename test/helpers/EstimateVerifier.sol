// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";

/// @dev Wallet simulation fixture only. No setters. The RPC state override supplies a single
/// (account, original key, approval digest) and a disposable public key in slots 0 and 1.
/// All other digests, including the new key's possession proof, use the actual credential.
contract EstimateVerifier is IERC7913SignatureVerifier {
    bytes32 private request;
    address private disposable;

    function verify(bytes calldata key, bytes32 digest, bytes calldata signature) external view returns (bytes4) {
        if (key.length != 20) return 0xffffffff;
        address expected = address(bytes20(key));
        if (keccak256(abi.encode(msg.sender, key, digest)) == request) expected = disposable;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(digest, signature);
        if (err != ECDSA.RecoverError.NoError || recovered != expected) return 0xffffffff;
        return IERC7913SignatureVerifier.verify.selector;
    }
}
