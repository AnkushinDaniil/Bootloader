// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Signer} from "../auth/Signer.sol";

/// @notice Optional ERC-165 profile for accounts continuing with the same logical credential.
interface IAccountSigner {
    function signer() external view returns (Signer memory);
    /// @dev keccak256(abi.encode(signer())) with one tuple, independent of implementation and nonce.
    function signerHash() external view returns (bytes32);
}
