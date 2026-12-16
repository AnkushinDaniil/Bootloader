// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Signer} from "../auth/Signer.sol";

/// @notice Optional ERC-165 profile for accounts continuing with the same ordered credentials.
interface IAccountSigner {
    function signers() external view returns (Signer[] memory);
    /// @dev keccak256(abi.encode(signers())), independent of implementation and nonce.
    function signerHash() external view returns (bytes32);
}
