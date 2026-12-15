// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {AccountModular} from "../src/transports/AccountModular.sol";
import {Account4337} from "../src/transports/Account4337.sol";
import {Account7710} from "../src/transports/Account7710.sol";
import {FramesSupport} from "../src/transports/AccountFrames.sol";
import {ENTRY_POINT_V09} from "../src/Constants.sol";

/// @dev Wallet-side examples. Verify each runtime independently before signing its code hash.
library TransportConfigs {
    function erc4337(address module) internal view returns (AccountModular.Transport memory) {
        bytes4[] memory selectors = new bytes4[](4);
        selectors[0] = Account4337.validateUserOp.selector;
        selectors[1] = Account4337.entryPoint.selector;
        selectors[2] = Account4337.executionHash.selector;
        selectors[3] = Account4337.validationUpdateHash.selector;
        return AccountModular.Transport(module, module.codehash, selectors, ENTRY_POINT_V09);
    }

    function frames(address module, address proxy) internal view returns (AccountModular.Transport memory) {
        bytes4[] memory selectors = new bytes4[](2);
        selectors[0] = FramesSupport.verifyFrame.selector;
        selectors[1] = FramesSupport(module).frameLogic.selector;
        return AccountModular.Transport(module, module.codehash, selectors, proxy);
    }

    function erc7710(address module) internal view returns (AccountModular.Transport memory) {
        bytes4[] memory selectors = new bytes4[](4);
        selectors[0] = Account7710.redeemDelegations.selector;
        selectors[1] = Account7710.delegationNonce.selector;
        selectors[2] = Account7710.delegationHash.selector;
        selectors[3] = Account7710.supportsDelegationMode.selector;
        return AccountModular.Transport(module, module.codehash, selectors, address(0));
    }
}
