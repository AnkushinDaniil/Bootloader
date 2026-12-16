// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @dev The validator reads the calling proxy's ordered signer list during static verification.
interface IFrameValidation {
    function frameHelper() external view returns (address);
    function validateFrame() external view returns (uint256 scope);
}
