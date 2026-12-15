// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {SlotDerivation} from "@openzeppelin/contracts/utils/SlotDerivation.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {LeanAuth} from "../LeanAuth.sol";
import {Secp256k1Verifier, LeanSphincs7913} from "../Verifiers.sol";
import {FrameLogic} from "../FrameLogic.sol";

/// @dev Preserve the reference constructor, helpers and deployment order for measurement.
library IntegratedSetup {
    struct Verifiers {
        IERC7913SignatureVerifier ecdsa;
        IERC7913SignatureVerifier sphincs;
        FrameLogic frames;
        IERC7913SignatureVerifier oneTime;
    }

    function deploy() internal returns (Verifiers memory v) {
        v.ecdsa = new Secp256k1Verifier();
        v.oneTime = new Secp256k1Verifier();
        v.sphincs = new LeanSphincs7913();
        v.frames = new FrameLogic(v.ecdsa, v.oneTime, v.sphincs);
    }
}

/// @dev The original factory init code commits to immutable declaration order.
abstract contract IntegratedFrames {
    FrameLogic public immutable frameLogic;
}

abstract contract IntegratedAuth is IntegratedFrames, LeanAuth {
    constructor(IntegratedSetup.Verifiers memory verifiers) {
        require(verifiers.ecdsa != verifiers.oneTime, InvalidKeySet());
        frameLogic = verifiers.frames;
        ecdsaVerifier = verifiers.ecdsa;
        leanSphincsVerifier = verifiers.sphincs;
        oneTime = verifiers.oneTime;
    }

    function _executionNonce() internal pure returns (StorageSlot.Uint256Slot storage) {
        return StorageSlot.getUint256Slot(SlotDerivation.erc7201Slot("bootloader.storage.ExecutionNonce"));
    }

    function executionNonce() public view returns (uint256) {
        return _executionNonce().value;
    }
}
