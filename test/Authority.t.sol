// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Bootloader} from "../src/Bootloader.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {FactoryAdapter} from "../src/examples/transports/FactoryAdapters.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract SharedAuthorityTest is AccountSetup {
    function testGenesisSignsInstallationAndSuccessorSignsFirstUserOp() public {
        Signer memory initial = _ecdsa(other);
        Signer memory next = _ecdsa(owner);
        proxy = issuer.getAddress(_list(initial), 0);
        account = AccountModular(payable(proxy));
        vm.deal(proxy, 5 ether);
        bytes32 state = keccak256(abi.encode(address(core), uint256(0), _list(initial)));

        bytes memory proof = _raw(OWNER_KEY, _proofDigest(state, next));
        bytes memory setup = abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(_list(next))), _one(_aa())));
        bytes[] memory calls = new bytes[](2);
        calls[0] = abi.encodeCall(Bootloader.setSigners, (_list(next), _proofs(proof)));
        calls[1] = abi.encodeCall(Bootloader.migrate, (implementation, setup));
        bytes memory approval = _sig(OTHER_KEY, _bootHash(proxy, address(adapter4337), initial, 0, calls));
        bytes memory initCode = abi.encodePacked(
            address(adapter4337), abi.encodeCall(FactoryAdapter.createAccount, (_list(initial), 0, calls, approval))
        );
        PackedUserOperation memory op = _op(proxy, initCode, _mark());
        state = keccak256(abi.encode(implementation, uint256(2), _list(next)));
        op.signature = _sig(OWNER_KEY, _executionHash(op, state));
        _receipt(op, true);
        assertEq(account.authorityHash(), state);
        assertEq(account.initialAuthority(), state);
        assertEq(marker.hits(), 1);
    }

    function testOnlyTheExactOrderedUpdatesAreAuthorized() public {
        _direct(_aa());
        bytes memory keys = _proven(other, OTHER_KEY);
        bytes memory code = _code(nextImplementation, "");
        bytes memory pair = _pair(1, keys, code);
        bytes memory signature = _sig(OWNER_KEY, account.signedUpdateHash(pair, DEADLINE));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(_single(1, keys), DEADLINE, signature);
        bytes memory reversed = _pair(1, code, keys);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(reversed, DEADLINE, signature);
        bytes memory signedReversed = _sig(OWNER_KEY, account.signedUpdateHash(reversed, DEADLINE));
        vm.expectRevert(AccountUpdates.InvalidUpdates.selector);
        account.executeWithSignature(reversed, DEADLINE, signedReversed);
        assertEq(account.updateNonce(), 1);
        account.executeWithSignature(pair, DEADLINE, signature);
        assertEq(account.updateNonce(), 3);
        assertEq(_target(), nextImplementation);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(other)))));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(pair, DEADLINE, signature);
    }

    function testSignedRouteIsUpdateOnlyAndExpiryIsNotPartOfFirstUse() public {
        vm.warp(DEADLINE + 1);
        _direct(_aa());
        bytes memory upgrade = _single(1, _code(nextImplementation, ""));
        bytes memory approval = _sig(OWNER_KEY, account.signedUpdateHash(upgrade, DEADLINE));
        vm.expectRevert(AccountUpdates.Expired.selector);
        account.executeWithSignature(upgrade, DEADLINE, approval);
        bytes memory app = _mark();
        uint256 expiry = block.timestamp + 10;
        bytes memory signedApp = _sig(OWNER_KEY, account.signedUpdateHash(app, expiry));
        vm.expectRevert(AccountUpdates.InvalidUpdates.selector);
        account.executeWithSignature(app, expiry, signedApp);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.updateImplementation(nextImplementation, "");
        assertEq(marker.hits(), 0);
        assertEq(account.updateNonce(), 1);
    }

    function testApprovalCannotReviveWhenImplementationAndSignersAreRestored() public {
        _direct(_aa());
        bytes memory first = _single(1, _code(nextImplementation, ""));
        bytes memory signature = _sig(OWNER_KEY, account.signedUpdateHash(first, DEADLINE));
        _receipt(_update(first, "", OWNER_KEY), true);
        _signed(_single(2, _code(implementation, "")), OWNER_KEY);
        assertEq(_target(), implementation);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(owner)))));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(first, DEADLINE, signature);
        assertEq(account.updateNonce(), 3);
    }
}
