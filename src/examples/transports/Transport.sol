// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {Signer} from "../../auth/Signer.sol";
import {SignerAuth} from "../../auth/SignerAuth.sol";
import {ITransportAccount} from "./ITransportAccount.sol";

/// @dev Shared account context for delegatecall modules. Selector-only transports need no executor.
abstract contract Transport is SignerAuth {
    address internal immutable SELF = address(this);

    error Unauthorized();
    error InvalidUpdates();

    modifier onlyDelegateCall() {
        require(address(this) != SELF, Unauthorized());
        _;
    }

    function _account() internal view returns (ITransportAccount) {
        return ITransportAccount(address(this));
    }

    function _signers() internal view override returns (Signer[] memory) {
        return _account().signers();
    }

    function _apply(bytes calldata execution) internal {
        require(bytes4(execution) == ITransportAccount.executeUpdates.selector, InvalidUpdates());
        Address.functionCall(address(this), execution);
    }
}
