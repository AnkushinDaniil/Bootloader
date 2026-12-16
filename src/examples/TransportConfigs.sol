// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {AccountModular} from "./AccountModular.sol";
import {Transport1271} from "./transports/Transport1271.sol";
import {Transport4337} from "./transports/Transport4337.sol";
import {Transport7710} from "./transports/Transport7710.sol";
import {TransportFrames} from "./transports/frames/TransportFrames.sol";
import {ENTRY_POINT_V09} from "./ExampleConstants.sol";

/// @dev Wallet-side examples. Check the module and its dependencies before signing its routes.
library TransportConfigs {
    function erc4337(address module) internal pure returns (AccountModular.Transport memory) {
        bytes4[] memory selectors = new bytes4[](4);
        selectors[0] = Transport4337.validateUserOp.selector;
        selectors[1] = Transport4337.entryPoint.selector;
        selectors[2] = Transport4337.executionHash.selector;
        selectors[3] = Transport4337.validationUpdateHash.selector;
        return AccountModular.Transport(module, selectors, ENTRY_POINT_V09);
    }

    function frames(address module) internal view returns (AccountModular.Transport memory) {
        bytes4[] memory selectors = new bytes4[](2);
        selectors[0] = TransportFrames.verifyFrame.selector;
        selectors[1] = TransportFrames(module).frameLogic.selector;
        return AccountModular.Transport(module, selectors, address(0));
    }

    function erc1271(address module) internal pure returns (AccountModular.Transport memory) {
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = Transport1271.isValidSignature.selector;
        return AccountModular.Transport(module, selectors, address(0));
    }

    /// @dev MetaMask Delegation Framework v1.3.0. Check the singleton deployment on the intended chain.
    function erc7710(address module) internal view returns (AccountModular.Transport memory) {
        return erc7710(module, 0xdb9B1e94B5b69Df7e401DDbedE43491141047dB3);
    }

    function erc7710(address module, address manager) internal view returns (AccountModular.Transport memory) {
        require(manager.code.length != 0 && manager != module, AccountModular.InvalidTransport());
        bytes4[] memory selectors = new bytes4[](2);
        selectors[0] = Transport7710.executeFromExecutor.selector;
        selectors[1] = Transport7710.redeemDelegations.selector;
        return AccountModular.Transport(module, selectors, manager);
    }
}
