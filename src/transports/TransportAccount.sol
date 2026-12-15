// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Signer, Signers} from "../Signer.sol";
import {LeanSetup} from "../LeanAuth.sol";
import {BootloaderFactory} from "../BootloaderFactory.sol";
import {AccountUpdates} from "../AccountUpdates.sol";

/// @dev The approved receiver prepares the proxy while it still has its original authority.
abstract contract TransportAccount is AccountUpdates {
    address private immutable FACTORY;

    constructor(BootloaderFactory factory)
        AccountUpdates(LeanSetup.Verifiers(factory.ecdsaVerifier(), factory.leanSphincsVerifier(), factory.oneTime()))
    {
        FACTORY = address(factory);
    }

    modifier firstUse() {
        require(_activation().value == 0 && updateNonce() == 0, AlreadyInitialized());
        require(msg.sender == FACTORY, Unauthorized());
        _;
        // The Bootloader advances the epoch once for the implementation switch.
        _activation().value = keccak256(abi.encode(SELF, updateNonce() + 1, Signers.layout().signers));
    }

    function activate(bytes32 expectedSigners) external firstUse {
        require(!_hasOneTime(), RotationRequired());
        require(expectedSigners == signersHash() && msg.data.length == 36, InvalidSetup());
    }

    function activateWithSigners(Signer[] calldata next, bytes[] calldata proofs) external firstUse {
        _replace(next, proofs);
        emit SignersUpdated(++_nonce().value, keccak256(abi.encode(next)));
    }

    function initialAuthority() external view returns (bytes32) {
        return _activation().value;
    }
}
