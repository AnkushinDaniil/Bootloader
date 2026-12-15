// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Signer} from "../../auth/Signer.sol";

/// @dev Native methods on the proxy. Modules use this interface without inheriting the account.
interface ITransportAccount {
    function implementation() external view returns (address);
    function signer() external view returns (Signer memory);
    function authorityHash() external view returns (bytes32);
    function transportFor(bytes4 selector) external view returns (address);
    function executorFor(address caller) external view returns (address);
    function executeUpdates(uint256 nonce, bytes[] calldata calls) external;
}
