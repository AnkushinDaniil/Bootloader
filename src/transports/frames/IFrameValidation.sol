// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BootloaderFactory} from "../../BootloaderFactory.sol";
import {Signer} from "../../Signer.sol";

/// @dev The transport validates the supplied account credential in a separate static call.
interface IFrameValidation {
    function source() external view returns (BootloaderFactory);
    function frameHelper() external view returns (address);
    function validateFrame(Signer calldata active) external view returns (uint256 scope);
}
