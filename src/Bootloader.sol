// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {EXECUTE_TYPEHASH} from "./Constants.sol";
import {AccountAuth} from "./auth/AccountAuth.sol";
import {Signer, SignerLib} from "./auth/Signer.sol";

/// @notice A proxy can rotate its signer list here until it installs a destination account.
contract Bootloader is AccountAuth {
    address private immutable FACTORY = msg.sender;
    error Unauthorized();
    error InvalidSignature();
    error InvalidCalls();
    error InvalidSetup();

    modifier onlySelf() {
        require(msg.sender == address(this), Unauthorized());
        _;
    }

    /// @dev Only this call and the ordered signer list are part of the proxy constructor's setup.
    function initializeBootloader(Signer[] calldata initial) external {
        require(msg.sender == FACTORY && address(this).code.length == 0, Unauthorized());
        // The factory has validated this exact list before constructing the proxy.
        _setSigners(initial);
    }

    function signers() external view returns (Signer[] memory) {
        return _signers();
    }

    /// @notice Approve setSigners, migrate, or both in that order, with the pre-call authority.
    /// @param route The caller of the factory at creation, or the direct caller afterwards.
    function executeWithSignature(address route, bytes[] calldata calls, bytes calldata signature) external {
        require(
            (msg.sender == FACTORY || msg.sender == route) && ERC1967Utils.getImplementation() == SELF, Unauthorized()
        );
        Signer[] memory current = _signers();
        bytes32 digest =
            _typed(keccak256(abi.encode(EXECUTE_TYPEHASH, _authorityHash(current), route, _hashCalls(calls))));
        require(SignerLib.validate(current, digest, signature), InvalidSignature());

        // The last call may switch the proxy. Never dispatch another call under the new code.
        for (uint256 i; i < calls.length; ++i) {
            Address.functionCall(address(this), calls[i]);
        }
    }

    /// @dev EIP-712 encodes bytes[] by hashing the ordered hashes of its elements.
    function _hashCalls(bytes[] calldata calls) private pure returns (bytes32) {
        if (calls.length == 1) {
            bytes4 selector = bytes4(calls[0]);
            require(selector == this.setSigners.selector || selector == this.migrate.selector, InvalidCalls());
            return keccak256(abi.encode(keccak256(calls[0])));
        }
        require(
            calls.length == 2 && bytes4(calls[0]) == this.setSigners.selector
                && bytes4(calls[1]) == this.migrate.selector,
            InvalidCalls()
        );
        return keccak256(abi.encode(keccak256(calls[0]), keccak256(calls[1])));
    }

    function setSigners(Signer[] calldata next, bytes[] calldata proofs) external onlySelf {
        _replace(next, proofs);
    }

    function migrate(address implementation, bytes calldata initData) external onlySelf {
        require(initData.length >= 4, InvalidSetup());
        ++_layout().updateNonce;
        _installImplementation(implementation, initData);
    }
}
