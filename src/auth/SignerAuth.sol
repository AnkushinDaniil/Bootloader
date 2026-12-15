// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {EIP712_PREFIX, DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH} from "../Constants.sol";
import {Signer, SignerLib} from "./Signer.sol";

/// @dev The verifying contract is the address that checks the permission (proxy or manager).
abstract contract TypedData {
    function _typed(bytes32 message) internal view returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
        return keccak256(abi.encodePacked(EIP712_PREFIX, domain, message));
    }
}

/// @dev The account reads its key store. A delegated transport reads the account's signer getter.
abstract contract SignerAuth is TypedData {
    function _signer() internal view virtual returns (Signer memory);

    /// @dev The wallet supplies exactly one length-prefixed ERC-7913 signature.
    function _framed(bytes calldata signature) internal pure returns (bool) {
        return signature.length >= 2 && uint16(bytes2(signature[:2])) == signature.length - 2;
    }

    function _valid(bytes32 digest, bytes calldata signature) internal view returns (bool) {
        return _framed(signature) && SignerLib.verify(_signer(), digest, signature[2:]);
    }
}
