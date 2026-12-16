// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SIGNER_STORAGE} from "../Constants.sol";
import {SignerAuth} from "./SignerAuth.sol";
import {Signer} from "./Signer.sol";

/// @dev Shared by the bootloader and native destinations. The array occupies the
/// namespace root. Its length does not affect the position of the update nonce.
abstract contract KeyConfig is SignerAuth {
    /// @custom:storage-location erc7201:leanaccount.storage.LeanAccount
    struct Layout {
        Signer[] signers;
        uint256 updateNonce;
    }

    function _layout() internal pure returns (Layout storage config) {
        assembly ("memory-safe") { config.slot := SIGNER_STORAGE }
    }

    function updateNonce() public view returns (uint256) {
        return _layout().updateNonce;
    }

    function _signers() internal view virtual override returns (Signer[] memory) {
        return _layout().signers;
    }

    function _setSigners(Signer[] memory next) internal virtual {
        _layout().signers = next;
    }
}
