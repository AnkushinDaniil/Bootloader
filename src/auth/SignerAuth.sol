// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {EIP712_PREFIX, DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH} from "../Constants.sol";
import {Signer, SignerLib} from "./Signer.sol";

/// @dev The verifying contract is the address that checks the permission (proxy or manager).
abstract contract TypedData {
    function _typed(bytes32 message) internal view returns (bytes32) {
        return _typedFor(NAME_HASH, address(this), message);
    }

    function _typedFor(bytes32 name, address account, bytes32 message) internal view returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, name, VERSION_HASH, block.chainid, account));
        return keccak256(abi.encodePacked(EIP712_PREFIX, domain, message));
    }
}

/// @dev Native accounts read storage. Delegate-called transports use the account getter.
abstract contract SignerAuth is TypedData {
    function _signers() internal view virtual returns (Signer[] memory);

    function _valid(bytes32 digest, bytes calldata signatures) internal view returns (bool) {
        return SignerLib.validate(_signers(), digest, signatures);
    }
}
