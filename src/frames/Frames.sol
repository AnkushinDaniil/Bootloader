// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {Signer} from "../auth/Signer.sol";
import {IFrameVerifier} from "./IFrameVerifier.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";

// EIP-8141 at 7dbd3287. Helper tags are one byte and parameter IDs are full words.
library FrameConstants {
    address internal constant ENTRY_POINT = address(0xaa);
    address internal constant SECP256K1_VERIFIER = address(0x81a1);

    uint8 internal constant TXPARAM = 0x01;
    uint8 internal constant FRAMEPARAM = 0x02;
    uint8 internal constant HASCLAIM = 0x03;
    uint8 internal constant APPROVE = 0x04;

    uint256 internal constant SIG_HASH = 0x08;
    uint256 internal constant FRAME_COUNT = 0x09;
    uint256 internal constant CURRENT_FRAME_INDEX = 0x0a;

    uint256 internal constant RESOLVED_TARGET = 0x00;
    uint256 internal constant MODE = 0x02;
    uint256 internal constant ALLOWED_SCOPE = 0x06;
    uint256 internal constant SENDER = 0x02;
}

/// @dev EIP-8141 at 7dbd3287. FrameHelper.yul takes a one-byte tag followed by 32-byte words.
library Frames {
    error InvalidFrame();
    error NoFrameVerifier();
    error MissingClaim(address verifier, bytes32 key);

    /// @dev A plain ERC-7913 verifier does not have to implement this optional mapping.
    function resolve(IERC7913SignatureVerifier verifier, bytes memory key) internal view returns (address, bytes32) {
        (bool ok, bytes32 proof, bytes32 claim) =
            LowLevelCall.staticcallReturn64Bytes(address(verifier), abi.encodeCall(IFrameVerifier.frameClaim, key));
        if (!ok || LowLevelCall.returnDataSize() != 64 || uint256(proof) > type(uint160).max) return (address(0), 0);
        return (address(uint160(uint256(proof))), claim);
    }

    /// @dev Resolve each credential once. Aliases for the same native claim cannot count twice.
    function requireClaims(
        address helper,
        Signer[] memory active,
        bytes32 digest,
        function(IERC7913SignatureVerifier, bytes memory) internal view returns (address, bytes32) resolveClaim
    ) internal view {
        require(active.length != 0, InvalidFrame());
        bytes32[] memory seen = new bytes32[](active.length);
        for (uint256 i; i < active.length; ++i) {
            (address proof, bytes32 key) = resolveClaim(active[i].verifier, active[i].key);
            require(proof != address(0) && key != 0, NoFrameVerifier());
            bytes32 claim = keccak256(abi.encode(proof, key));
            for (uint256 j; j < i; ++j) {
                require(seen[j] != claim, InvalidFrame());
            }
            seen[i] = claim;
            require(hasClaim(helper, proof, key, uint256(digest)), MissingClaim(proof, key));
        }
    }

    function txParam(address helper, uint256 param) internal view returns (uint256) {
        return _read(helper, abi.encodePacked(FrameConstants.TXPARAM, param));
    }

    function frameParam(address helper, uint256 param, uint256 index) internal view returns (uint256) {
        return _read(helper, abi.encodePacked(FrameConstants.FRAMEPARAM, param, index));
    }

    function hasClaim(address helper, address proof, bytes32 key, uint256 digest) internal view returns (bool) {
        return _read(helper, abi.encodePacked(FrameConstants.HASCLAIM, uint256(uint160(proof)), key, digest)) == 1;
    }

    function approve(address helper, uint256 scope) internal {
        bytes memory result = Address.functionDelegateCall(helper, abi.encodePacked(FrameConstants.APPROVE, scope));
        require(result.length == 0, InvalidFrame());
    }

    function _read(address helper, bytes memory input) private view returns (uint256) {
        bytes memory result = Address.functionStaticCall(helper, input);
        require(result.length == 32, InvalidFrame());
        return uint256(bytes32(result));
    }
}
