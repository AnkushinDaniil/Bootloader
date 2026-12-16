// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Signer} from "../auth/Signer.sol";
import {FrameConstants as F, Frames} from "./Frames.sol";

/// @dev Only these optional Bootloader paths touch the EIP-8141 helper. Check its pinned
/// runtime before reading a claim or delegating APPROVE. Ordinary deployments need no helper.
library NativeFrames {
    using Frames for address;

    address internal constant HELPER = 0xA2fcEc790FF370fa2F9B1725c64aAAc57174615c;
    bytes32 internal constant RUNTIME_HASH = 0x28968a946939bcc943dde0eb44223e26183ba8a58f4ba3ad1aa1d56bf5cb0131;

    error InvalidHelper();
    error NotFrameEntryPoint();

    function _helper() private view returns (address) {
        require(HELPER.codehash == RUNTIME_HASH, InvalidHelper());
        return HELPER;
    }

    function verify(Signer[] memory current) internal {
        require(msg.sender == F.ENTRY_POINT, NotFrameEntryPoint());
        address helper = _helper();
        bytes32 digest = bytes32(helper.txParam(F.SIG_HASH));
        helper.requireClaims(current, digest, Frames.resolve);
        uint256 index = helper.txParam(F.CURRENT_FRAME_INDEX);
        uint256 scope = helper.frameParam(F.ALLOWED_SCOPE, index);
        require(scope != 0, Frames.InvalidFrame());
        helper.approve(scope);
    }

    function requireRotation(Signer[] memory current, Signer[] calldata next) internal view {
        address helper = _helper();
        uint256 index = helper.txParam(F.CURRENT_FRAME_INDEX);
        require(
            helper.frameParam(F.MODE, index) == F.SENDER
                && helper.frameParam(F.RESOLVED_TARGET, index) == uint160(address(this)),
            Frames.InvalidFrame()
        );
        bytes32 digest = bytes32(helper.txParam(F.SIG_HASH));
        helper.requireClaims(current, digest, Frames.resolve);
        helper.requireClaims(next, digest, Frames.resolve);
    }

    function requireInstallation(Signer[] memory current, bytes32 digest) internal view {
        _helper().requireClaims(current, digest, Frames.resolve);
    }
}
