// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {KEY_CONFIG_SLOT} from "../Constants.sol";
import {SignerAuth} from "./SignerAuth.sol";
import {Signer} from "./Signer.sol";

/// @dev The initial key store. A replacement implementation can override both accessors
/// and move the pair in its authenticated initializer. No configurable delegatecall target.
abstract contract KeyConfig is SignerAuth {
    /// @custom:storage-location erc7201:bootloader.storage.KeyConfig
    struct Layout {
        Signer current;
    }

    function _keyConfig() internal pure returns (Layout storage config) {
        assembly ("memory-safe") { config.slot := KEY_CONFIG_SLOT }
    }

    function _signer() internal view virtual override returns (Signer memory) {
        return _keyConfig().current;
    }

    function _setSigner(Signer memory next) internal virtual {
        _keyConfig().current = next;
    }
}
