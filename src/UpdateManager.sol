// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Bootloader} from "./Bootloader.sol";

/// @notice Narrow ERC-7710 manager. One permission covers one update and
/// one ERC-7579 single TRY call. Redemption failures revert the whole batch.
contract UpdateManager {
    bytes32 public constant SINGLE_TRY = bytes32(uint256(1) << 240);

    struct Permission {
        Bootloader account;
        bytes execution;
        uint256 gasLimit;
        uint256 deadline;
        bytes signatures;
    }

    error InvalidRedemption();
    event Redeemed(address indexed account, address indexed redeemer, bool actionSucceeded);

    function redeemDelegations(bytes[] calldata contexts, bytes32[] calldata modes, bytes[] calldata executions)
        external
        virtual
    {
        require(contexts.length == modes.length && modes.length == executions.length, InvalidRedemption());
        for (uint256 i; i < contexts.length; ++i) {
            bytes calldata cd = executions[i];
            require(modes[i] == SINGLE_TRY && cd.length >= 52, InvalidRedemption());
            Permission memory p = abi.decode(contexts[i], (Permission));
            Bootloader.Action memory action =
                Bootloader.Action(address(bytes20(cd[:20])), uint256(bytes32(cd[20:52])), p.gasLimit, cd[52:]);
            // The account checks this manager and the actual redeemer in the
            // stateful authorization. ERC-1271 cannot consume a credential.
            bool success = p.account.executeWithAction(p.execution, msg.sender, action, p.deadline, p.signatures);
            emit Redeemed(address(p.account), msg.sender, success);
        }
        _afterRedemption();
    }

    function _afterRedemption() internal virtual {}
}
