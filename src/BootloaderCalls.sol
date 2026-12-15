// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanAccount} from "lean/src/LeanAccount.sol";
import {Bootloader} from "./Bootloader.sol";

/// @notice Encoding helpers for clients and Solidity integrations. No authority or storage.
library BootloaderCalls {
    function single(uint256 nonce, bytes memory update) internal pure returns (bytes memory) {
        bytes[] memory calls = new bytes[](1);
        calls[0] = update;
        return abi.encodeCall(Bootloader.executeUpdates, (nonce, calls));
    }

    function both(uint256 nonce, LeanAccount.Signer[] memory list, address next, bytes memory initData)
        internal
        pure
        returns (bytes memory)
    {
        return pair(nonce, abi.encodeCall(Bootloader.updateSigners, list), next, initData);
    }

    /// @dev Append proofs without changing the updateSigners selector.
    function signers(LeanAccount.Signer[] memory next, bytes[] memory proofs) internal pure returns (bytes memory) {
        bytes memory cd = abi.encodeCall(Bootloader.updateSigners, next);
        if (proofs.length == 0) return cd;
        return bytes.concat(cd, abi.encode(proofs));
    }

    function pair(uint256 nonce, bytes memory first, address next, bytes memory init)
        internal
        pure
        returns (bytes memory)
    {
        bytes[] memory calls = new bytes[](2);
        calls[0] = first;
        calls[1] = abi.encodeCall(Bootloader.updateImplementation, (next, init));
        return abi.encodeCall(Bootloader.executeUpdates, (nonce, calls));
    }

    function validationSignature(bytes memory execution, bytes memory signatures) internal pure returns (bytes memory) {
        require(execution.length <= type(uint32).max, Bootloader.InvalidUpdates());
        return bytes.concat(bytes4("BL01"), bytes4(uint32(execution.length)), execution, signatures);
    }
}
