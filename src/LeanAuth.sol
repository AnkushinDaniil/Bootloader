// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SlotDerivation} from "@openzeppelin/contracts/utils/SlotDerivation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanAccount} from "lean/src/LeanAccount.sol";
import {LeanFrameAccount} from "lean/src/frame/LeanFrameAccount.sol";
import {FrameCode} from "lean/src/frame/FrameCode.sol";
import {EcdsaVerifier} from "lean/src/verifiers/EcdsaVerifier.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {LeanSphincsVerifier, ILeanSphincs} from "lean/src/verifiers/LeanSphincsVerifier.sol";

/// @dev Provisional interoperability boundary. The initial tuple ABI is also
///      part of the frozen address recipe. Change live storage only by upgrade.
abstract contract LeanAuth {
    LeanFrameAccount public immutable frameLogic;
    EcdsaVerifier public immutable ecdsaVerifier;
    LeanSphincsVerifier public immutable leanSphincsVerifier;

    // No chain-dependent discovery. All children are created once, in the same
    // order on every chain. Frame instructions only run when verifyFrame is used.
    constructor() {
        ecdsaVerifier = new EcdsaVerifier();
        leanSphincsVerifier = new LeanSphincsVerifier(ILeanSphincs(address(new LeanSphincs())));
        bytes memory code = FrameCode.LEAN_SPHINCS_PROOF;
        address proof;
        assembly ("memory-safe") {
            proof := create(0, add(code, 32), mload(code))
        }
        require(proof.code.length != 0, LeanFrameAccount.FrameInstructionFailed());
        // Only checkSigners, frameClaim and verifyFrame are used from this helper.
        frameLogic = new LeanFrameAccount(
            IEntryPoint(address(0)),
            LeanFrameAccount.FrameVerifiers(ecdsaVerifier, address(0x81a1), leanSphincsVerifier, proof)
        );
    }

    /// @notice EIP-8141 VERIFY is read-only. State changes belong in SENDER.
    function verifyFrame() external {
        // Fixed selector and constructor-created immutable logic. Delegate so
        // claims and APPROVE apply to this proxy, never to the shared verifier.
        (bool ok, bytes memory result) =
            address(frameLogic).delegatecall(abi.encodeCall(LeanFrameAccount.verifyFrame, ()));
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 32), mload(result))
            }
        }
    }

    function signers() external view returns (LeanAccount.Signer[] memory) {
        return _layout().signers;
    }

    function _initialized() internal view returns (bool) {
        return _layout().signers.length != 0;
    }

    function _replace(LeanAccount.Signer[] calldata next) internal {
        frameLogic.checkSigners(next);
        LeanAccount.Layout storage state = _layout();
        delete state.signers;
        for (uint256 i; i < next.length; ++i) {
            state.signers.push(next[i]);
        }
    }

    function _signersHash() internal view returns (bytes32) {
        return keccak256(abi.encode(_layout().signers));
    }

    function _valid(bytes32 digest, bytes calldata signatures) internal view returns (bool) {
        LeanAccount.Signer[] storage list = _layout().signers;
        bool valid = list.length != 0;
        uint256 at = 0;
        for (uint256 i; i < list.length; ++i) {
            if (signatures.length < at + 2) return false;
            uint256 end = at + 2 + uint16(bytes2(signatures[at:at + 2]));
            if (signatures.length < end) return false;
            LeanAccount.Signer storage signer = list[i];
            if (!signer.verifier.verify(signer.key, digest, signatures[at + 2:end])) valid = false;
            at = end;
        }
        return valid && at == signatures.length;
    }

    function _layout() private pure returns (LeanAccount.Layout storage state) {
        bytes32 slot = SlotDerivation.erc7201Slot("leanaccount.storage.LeanAccount");
        assembly ("memory-safe") {
            state.slot := slot
        }
    }
}
