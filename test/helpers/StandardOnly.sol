// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";

/// @dev Test-only deterministic wire format. No isKey, frameClaim or other private extension.
contract StandardOnly is IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 digest, bytes calldata signature) external pure returns (bytes4) {
        bytes memory expected = abi.encodePacked(bytes1(0xa5), keccak256(key), digest);
        return keccak256(signature) == keccak256(expected) ? bytes4(0x024ad318) : bytes4(0xffffffff);
    }
}
