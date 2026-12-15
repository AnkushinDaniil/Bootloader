// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Optional EIP-8141 claim for a signature under a specific key.
interface IFrameVerifier {
    function frameClaim(bytes calldata key) external view returns (address frameVerifier, bytes32 frameKey);
}
