// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {MIGRATE_TYPEHASH} from "./Constants.sol";
import {AccountAuth, IAuthority} from "./auth/AccountAuth.sol";
import {Signer, SignerLib} from "./auth/Signer.sol";

/// @notice The proxy uses this code only during creation. Both calls are made by its factory.
contract Bootloader is AccountAuth {
    address private immutable FACTORY = msg.sender;
    error Unauthorized();
    error InvalidSignature();
    error InvalidSetup();

    /// @dev This exact pair is committed by the ERC-1967 proxy's CREATE2 initcode.
    function setSigner(Signer calldata initial) external {
        require(msg.sender == FACTORY && address(this).code.length == 0, Unauthorized());
        SignerLib.check(initial);
        _setSigner(initial);
    }

    /// @dev The initial signer approves the destination and its exact setup.
    function migrate(address route, address implementation, bytes calldata initData, bytes calldata signature)
        external
    {
        require(msg.sender == FACTORY && _nonce().value == 0, Unauthorized());
        bytes32 digest = _typed(
            keccak256(abi.encode(MIGRATE_TYPEHASH, _authorityHash(), route, implementation, keccak256(initData)))
        );
        require(_valid(digest, signature), InvalidSignature());
        _checkImplementation(implementation);
        // A successor proves possession against the Bootloader and nonce zero.
        // Run setup once before changing either field of that authority.
        Address.functionDelegateCall(implementation, initData);
        ++_nonce().value;
        ERC1967Utils.upgradeToAndCall(implementation, "");
        bytes32 expected = _activation().value;
        require(expected != 0 && IAuthority(address(this)).authorityHash() == expected, InvalidSetup());
    }
}
