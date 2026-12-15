// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BootloaderFactory} from "../../BootloaderFactory.sol";
import {Signer} from "../../Signer.sol";

/// @dev The proxy reads its sole signer from storage. The external validator receives
/// that pair by static call and never keeps a second copy in storage.
interface IFrameValidation {
    function source() external view returns (BootloaderFactory);
    function frameHelper() external view returns (address);
    function validateFrame(Signer calldata active) external view returns (uint256 scope);
}
