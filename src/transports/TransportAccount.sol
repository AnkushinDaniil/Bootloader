// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {Signer} from "../Signer.sol";
import {LeanSetup} from "../LeanAuth.sol";
import {AccountUpdates} from "../core/AccountUpdates.sol";
import {CanonicalBootloader} from "../core/CanonicalBootloader.sol";

/// @dev Same verifier identities, storage and update logic in every installed account.
abstract contract TransportAccount is AccountUpdates {
    CanonicalBootloader private immutable CORE;

    constructor(CanonicalBootloader source)
        AccountUpdates(LeanSetup.Verifiers(source.ecdsaVerifier(), source.leanSphincsVerifier(), source.oneTime()))
    {
        CORE = source;
    }

    // Use the same update bytecode in every implementation. No general fallback and no
    // caller-selected delegatecall. msg.sender, msg.data (including proofs) and storage
    // are preserved. Each selector authenticates in the core after the local idle check.
    function _forwardUpdate() private {
        _idle();
        Address.functionDelegateCall(address(CORE), msg.data);
    }

    function updateSigners(Signer[] calldata) external override {
        _forwardUpdate();
    }

    function updateImplementation(address, bytes calldata) external override {
        _forwardUpdate();
    }

    function executeUpdates(uint256, bytes[] calldata) external override {
        _forwardUpdate();
    }

    function executeWithSignature(bytes calldata, uint256, bytes calldata) external override {
        _forwardUpdate();
    }

    /// @notice Confirm the effective signer set and record the first installed authority exactly once.
    function activate(bytes32 expectedSigners) external onlySelf {
        require(_activation().value == 0, AlreadyInitialized());
        require(expectedSigners == signersHash() && msg.data.length == 36, InvalidSetup());
        _activation().value = authorityHash();
    }

    function initialAuthority() external view returns (bytes32) {
        return _activation().value;
    }
}
