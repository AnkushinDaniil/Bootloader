// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccountSigner} from "../IAccountSigner.sol";

/// @dev Native methods on the proxy. Modules use this interface without inheriting the account.
interface ITransportAccount is IAccountSigner {
    function implementation() external view returns (address);
    function authorityHash() external view returns (bytes32);
    function transportFor(bytes4 selector) external view returns (address);
    function executorFor(address caller) external view returns (address);
    function transportExecutor(address module) external view returns (address);
    function executeUpdates(uint256 nonce, bytes[] calldata calls) external;
}
