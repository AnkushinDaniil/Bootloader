// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {CanonicalBootloader} from "../core/CanonicalBootloader.sol";
import {LeanAuth} from "../LeanAuth.sol";
import {FrameLogic} from "../FrameLogic.sol";
import {TransportAccount} from "./TransportAccount.sol";

/// @dev Deployed separately, only where needed. Both receivers use the same proof addresses.
contract FrameClaims is FrameLogic {
    CanonicalBootloader public immutable source;

    constructor(CanonicalBootloader core) FrameLogic(core.ecdsaVerifier(), core.oneTime(), core.leanSphincsVerifier()) {
        source = core;
    }
}

abstract contract FramesSupport is LeanAuth {
    FrameClaims public immutable frameLogic;

    error NotFrameEntryPoint();
    error StaleAuthority();

    constructor(FrameClaims logic) {
        frameLogic = logic;
    }

    function verifyFrame(bytes32 expectedAuthority) external {
        require(msg.sender == address(0xaa), NotFrameEntryPoint());
        // The signed VERIFY calldata fixes the account epoch even if a different route
        // changes the implementation without consuming the protocol sender nonce.
        require(expectedAuthority == authorityHash(), StaleAuthority());
        // Static VERIFY cannot retire a key if SENDER subsequently fails.
        require(!_hasOneTime(), RotationRequired());
        Address.functionDelegateCall(address(frameLogic), abi.encodeCall(FrameLogic.verifyFrame, ()));
    }
}

contract AccountFrames is TransportAccount, FramesSupport {
    constructor(FrameClaims logic) TransportAccount(logic.source()) FramesSupport(logic) {}
}
