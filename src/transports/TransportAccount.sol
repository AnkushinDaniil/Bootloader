// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Signer} from "../Signer.sol";
import {BootloaderFactory} from "../BootloaderFactory.sol";
import {AccountUpdates} from "../AccountUpdates.sol";

/// @dev The approved receiver prepares the proxy while it still has its original authority.
abstract contract TransportAccount is AccountUpdates {
    address private immutable FACTORY;

    constructor(BootloaderFactory factory) {
        FACTORY = address(factory);
    }

    modifier firstUse() {
        require(_activation().value == 0 && updateNonce() == 0, AlreadyInitialized());
        require(msg.sender == FACTORY, Unauthorized());
        _;
        _activation().value = _authorityAt(SELF, updateNonce() + 1);
    }

    function activate(bytes32 expectedSigner) external firstUse {
        require(expectedSigner == signerHash() && msg.data.length == 36, InvalidSetup());
    }

    function activateWithSigner(Signer calldata next, bytes calldata proof) external firstUse {
        _replace(next, proof);
    }

    function initialAuthority() external view returns (bytes32) {
        return _activation().value;
    }
}
