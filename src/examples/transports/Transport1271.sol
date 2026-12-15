// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ACCOUNT_SIGNATURE_TYPEHASH, INVALID_SIGNATURE} from "../ExampleConstants.sol";
import {Transport} from "./Transport.sol";

/// @notice Optional, read-only contract signatures. The requester is part of the signed message.
/// @dev The calling protocol owns its replay rules. This transport never grants execution rights.
contract Transport1271 is Transport, IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view onlyDelegateCall returns (bytes4) {
        bytes32 digest =
            _typed(keccak256(abi.encode(ACCOUNT_SIGNATURE_TYPEHASH, _account().authorityHash(), msg.sender, hash)));
        return _valid(digest, signature) ? IERC1271.isValidSignature.selector : INVALID_SIGNATURE;
    }
}
