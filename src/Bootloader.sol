// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {LeanAuth, LeanSetup} from "./LeanAuth.sol";
import {Signer} from "./Signer.sol";

/// @notice The proxy uses this code only during creation. Both calls are made by its factory.
contract Bootloader is LeanAuth {
    address private immutable FACTORY = msg.sender;
    bytes32 private constant MIGRATE =
        keccak256("Migrate(bytes32 state,address route,address implementation,bytes initData)");

    error Unauthorized();
    error InvalidSignature();
    error InvalidSetup();

    constructor(LeanSetup.Verifiers memory verifiers) LeanAuth(verifiers) {}

    /// @dev The factory supplies this call as the ERC-1967 proxy's constructor data.
    function setSigners(Signer[] calldata initial) external {
        require(msg.sender == FACTORY && address(this).code.length == 0, Unauthorized());
        _initialize(initial);
    }

    /// @dev The initial authority approves one destination and its exact setup. Prepare the
    /// receiver before changing the slot, so any replacement proofs use the original authority.
    function migrate(address route, address implementation, bytes calldata initData, bytes calldata signatures)
        external
    {
        require(msg.sender == FACTORY && _nonce().value == 0, Unauthorized());
        bytes32 digest =
            _typed(keccak256(abi.encode(MIGRATE, _authorityHash(), route, implementation, keccak256(initData))));
        require(_valid(digest, signatures), InvalidSignature());
        _checkImplementation(implementation);
        Address.functionDelegateCall(implementation, initData);
        ++_nonce().value;
        ERC1967Utils.upgradeToAndCall(implementation, "");
        require(_activation().value == _authorityHash(), InvalidSetup());
    }
}
