// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {AccountModular} from "../../src/examples/AccountModular.sol";
import {IERC7710Manager} from "../../src/examples/transports/Transport7710.sol";

/// @dev ABI subset of lib/delegation-framework/src/{interfaces/IDelegationManager,utils/Types}.sol (solc 0.8.23).
interface IMetaMask is IERC7710Manager {
    struct Caveat {
        address enforcer;
        bytes terms;
        bytes args;
    }

    struct Delegation {
        address delegate;
        address delegator;
        bytes32 authority;
        Caveat[] caveats;
        uint256 salt;
        bytes signature;
    }

    error InvalidERC1271Signature();
    error InvalidDelegate();
    error BatchDataLengthMismatch();
    error CannotUseADisabledDelegation();

    function getDomainHash() external view returns (bytes32);
    function getDelegationHash(Delegation calldata delegation) external pure returns (bytes32);
    function disableDelegation(Delegation calldata delegation) external;
}

abstract contract DelegationSetup is Test {
    IMetaMask internal constant MM = IMetaMask(0xdb9B1e94B5b69Df7e401DDbedE43491141047dB3);
    address internal constant EXACT = 0x146713078D39eCC1F5338309c28405ccf85Abfbb;
    address internal constant EXACT_BATCH = 0x1e141e455d08721Dd5BCDA1BaA6Ea5633Afd5017;
    address internal constant LIMIT = 0x04658B29F6b82ed55274221a06Fc97D318E25416;

    function _managerInput() internal view returns (bytes memory) {
        string memory json =
            vm.readFile("lib/delegation-framework/broadcast/DeployDelegationFramework.s.sol/1/run-latest.json");
        return vm.parseJsonBytes(json, ".transactions[1].transaction.input");
    }

    function _deployManager() internal {
        _published(_managerInput(), address(MM));
    }

    function _deployEnforcers() internal {
        string memory json =
            vm.readFile("lib/delegation-framework/broadcast/DeployCaveatEnforcers.s.sol/1/run-1743424334.json");
        _published(vm.parseJsonBytes(json, ".transactions[14].transaction.input"), EXACT_BATCH);
        _published(vm.parseJsonBytes(json, ".transactions[15].transaction.input"), EXACT);
        _published(vm.parseJsonBytes(json, ".transactions[17].transaction.input"), LIMIT);
    }

    /// @dev Use the released v1.3.0 salt and constructor bytes and check the resulting singleton address.
    function _published(bytes memory input, address expected) private {
        (bool ok, bytes memory result) = CREATE2_FACTORY.call(input);
        assertTrue(ok);
        assertEq(address(bytes20(result)), expected);
        assertGt(expected.code.length, 0);
    }

    function _exactGrant(address delegator, address delegate, address enforcer, bytes memory execution)
        internal
        pure
        returns (IMetaMask.Delegation memory)
    {
        IMetaMask.Caveat[] memory caveats = new IMetaMask.Caveat[](2);
        caveats[0] = IMetaMask.Caveat(enforcer, execution, "");
        caveats[1] = IMetaMask.Caveat(LIMIT, abi.encode(uint256(1)), "");
        return IMetaMask.Delegation(delegate, delegator, bytes32(type(uint256).max), caveats, 42, "");
    }

    function _delegationMessage(IMetaMask.Delegation memory grant) internal view returns (bytes32) {
        bytes32 hash = MessageHashUtils.toTypedDataHash(MM.getDomainHash(), MM.getDelegationHash(grant));
        return keccak256(
            abi.encode(
                keccak256("AccountSignature(bytes32 state,address caller,bytes32 hash)"),
                AccountModular(payable(grant.delegator)).authorityHash(),
                address(MM),
                hash
            )
        );
    }

    function _context(IMetaMask.Delegation memory grant) internal pure returns (bytes memory) {
        IMetaMask.Delegation[] memory chain = new IMetaMask.Delegation[](1);
        chain[0] = grant;
        return abi.encode(chain);
    }

    function _redemption(bytes memory context, bytes32 mode, bytes memory execution)
        internal
        pure
        returns (bytes memory)
    {
        bytes[] memory contexts = new bytes[](1);
        bytes32[] memory modes = new bytes32[](1);
        bytes[] memory actions = new bytes[](1);
        (contexts[0], modes[0], actions[0]) = (context, mode, execution);
        return abi.encodeCall(IERC7710Manager.redeemDelegations, (contexts, modes, actions));
    }
}
