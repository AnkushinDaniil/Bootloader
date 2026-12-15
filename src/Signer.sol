// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {SlotDerivation} from "@openzeppelin/contracts/utils/SlotDerivation.sol";

/// @dev Same ordered ABI tuples and storage as Lean. The verifier's return ABI is ERC-7913.
struct Signer {
    IERC7913SignatureVerifier verifier;
    bytes key;
}

library Signers {
    /// @custom:storage-location erc7201:leanaccount.storage.LeanAccount
    struct Layout {
        Signer[] signers;
    }

    function layout() internal pure returns (Layout storage state) {
        bytes32 slot = SlotDerivation.erc7201Slot("leanaccount.storage.LeanAccount");
        assembly ("memory-safe") { state.slot := slot }
    }

    /// @dev Only the ERC-7913 credential is packed. Identity and state hash the ordered tuples.
    function credential(Signer memory signer) internal pure returns (bytes memory) {
        return abi.encodePacked(address(signer.verifier), signer.key);
    }

    function verify(Signer memory signer, bytes32 digest, bytes memory signature) internal view returns (bool) {
        // The nonempty key selects only OZ's ERC-7913 staticcall and full magic-word check.
        return signer.key.length != 0 && SignatureChecker.isValidSignatureNow(credential(signer), digest, signature);
    }
}

/// @dev Optional ERC-165 extension. The signed destination may constrain setup and
/// commit to its effective signer representation before the proxy slot changes.
interface IBootloaderHandoff {
    function previewHandoff(Signer[] calldata signers, bool paired, bytes calldata initData)
        external
        view
        returns (address implementation, bytes32 signersHash);
}
