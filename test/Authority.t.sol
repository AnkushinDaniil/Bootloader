// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {AccountUpdates} from "../src/AccountUpdates.sol";
import {FactoryAdapter} from "../src/transports/FactoryAdapters.sol";
import {TransportAccount} from "../src/transports/TransportAccount.sol";
import {LeanAuth} from "../src/LeanAuth.sol";
import {Signer} from "../src/Signer.sol";
import {AccountSetup} from "./AccountSetup.sol";

contract SharedAuthorityTest is AccountSetup {
    function testOrderedNofNInstallationAndFreshKeyProofs() public {
        Signer[] memory pair = new Signer[](2);
        pair[0] = _list(owner)[0];
        pair[1] = _list(other)[0];
        Signer[] memory reversed = new Signer[](2);
        (reversed[0], reversed[1]) = (pair[1], pair[0]);
        assertNotEq(issuer.getAddress(pair), issuer.getAddress(reversed));
        bytes memory setup = _activate(pair);
        bytes32 digest = _installationHash(address(this), pair, address(dual), setup);
        bytes memory first = _sig(OWNER_KEY, digest);
        bytes memory second = _sig(OTHER_KEY, digest);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(pair, address(dual), setup, first);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(pair, address(dual), setup, bytes.concat(second, first));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(reversed, address(dual), setup, bytes.concat(second, first));
        proxy = issuer.createAndMigrate(pair, address(dual), setup, bytes.concat(first, second));
        account = TransportAccount(payable(proxy));
        assertEq(_target(), address(dual));
        assertEq(account.signersHash(), keccak256(abi.encode(pair)));

        pair[1] = _list(vm.addr(0xcafe))[0];
        bytes[] memory proofs = new bytes[](2); // Retained owner needs no proof.
        bytes32 nextHash = keccak256(abi.encode(pair));
        proofs[1] = _raw(0xcafe, account.keyProofHash(nextHash, 0));
        _approvePair(pair, proofs, true);
        assertEq(account.updateNonce(), 1);
        proofs[1] = _raw(0xcafe, account.keyProofHash(nextHash, 1));
        _approvePair(pair, proofs, false);
        assertEq(account.signersHash(), nextHash);
        assertEq(account.updateNonce(), 2);
    }

    function _approvePair(Signer[] memory next, bytes[] memory proofs, bool invalidProof) private {
        bytes memory update = _single(1, bytes.concat(_keys(next), abi.encode(proofs)));
        bytes32 hash = account.signedUpdateHash(update, DEADLINE);
        bytes memory both = bytes.concat(_sig(OWNER_KEY, hash), _sig(OTHER_KEY, hash));
        if (invalidProof) vm.expectRevert(abi.encodeWithSelector(LeanAuth.InvalidProof.selector, 1));
        account.executeWithSignature(update, DEADLINE, both);
    }

    function testOneTimeGenesisSignsOnlyInstallationAndIsRetiredBeforeFirstValidation() public {
        Signer[] memory initial = _once(other);
        Signer[] memory next = _list(owner);
        proxy = issuer.getAddress(initial);
        account = TransportAccount(payable(proxy));
        vm.deal(proxy, 5 ether);
        bytes32 state = keccak256(abi.encode(address(core), uint256(0), initial));
        bytes[] memory proofs = new bytes[](1);
        bytes32 proofHash = keccak256(
            abi.encode(
                keccak256("AcceptKey(bytes32 state,bytes32 nextSigners,uint256 index)"),
                state,
                keccak256(abi.encode(next)),
                uint256(0)
            )
        );
        proofs[0] = _raw(OWNER_KEY, _typed(proxy, proofHash));
        bytes memory setup = abi.encodeCall(TransportAccount.activateWithSigners, (next, proofs));
        bytes memory approval =
            _sig(OTHER_KEY, _installationHash(address(adapter4337), initial, address(only4337), setup));
        bytes memory initCode = abi.encodePacked(
            address(adapter4337),
            abi.encodeCall(FactoryAdapter.createAccount, (initial, address(only4337), setup, approval))
        );
        PackedUserOperation memory op = _op(proxy, initCode, _mark());
        state = keccak256(abi.encode(address(only4337), uint256(2), next));
        op.signature = _sig(OWNER_KEY, _executionHash(op, state));
        _receipt(op, true);
        assertTrue(account.isRetired(other));
        assertFalse(account.isRetired(owner));
        assertEq(account.authorityHash(), state);
        assertEq(account.initialAuthority(), state);
        assertEq(marker.hits(), 1);
    }

    function testRetirementCrossesImplementationsAndBothEcdsaAliases() public {
        _direct(address(only4337));
        _signed(_single(1, _keys(_once(other))), OWNER_KEY);
        assertFalse(account.isRetired(other));
        bytes memory both = _pair(2, _proven(owner, OWNER_KEY), _code(address(dual), ""));
        _signed(both, OTHER_KEY);
        assertEq(account.updateNonce(), 4);
        assertTrue(account.isRetired(other));
        _signed(_single(4, _code(address(onlyFrames), "")), OWNER_KEY);
        assertTrue(account.isRetired(other));
        _rejectRetired(_once(other));
        _rejectRetired(_list(other));
        assertEq(_target(), address(onlyFrames));
        assertEq(account.updateNonce(), 5);
        assertEq(account.signersHash(), keccak256(abi.encode(_list(owner))));
    }

    function _rejectRetired(Signer[] memory next) private {
        bytes memory execution = _single(5, _keys(next));
        bytes memory sig = _sig(OWNER_KEY, account.signedUpdateHash(execution, DEADLINE));
        vm.expectRevert(abi.encodeWithSelector(LeanAuth.Retired.selector, other));
        account.executeWithSignature(execution, DEADLINE, sig);
    }

    function testOneTimeCannotJustChangeCode() public {
        _direct(address(dual));
        _signed(_single(1, _keys(_once(other))), OWNER_KEY);
        bytes memory upgrade = _single(2, _code(address(onlyFrames), ""));
        bytes memory sig = _sig(OTHER_KEY, account.signedUpdateHash(upgrade, DEADLINE));
        vm.expectRevert(LeanAuth.RotationRequired.selector);
        account.executeWithSignature(upgrade, DEADLINE, sig);
        assertEq(_target(), address(dual));
        assertEq(account.updateNonce(), 2);
        assertFalse(account.isRetired(other));
    }

    function testOnlyTheExactOrderedUpdatesAreAuthorized() public {
        _direct(address(only4337));
        bytes memory keys = _proven(other, OTHER_KEY);
        bytes memory code = _code(address(dual), "");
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
        assertEq(_target(), address(dual));
        assertEq(account.signersHash(), keccak256(abi.encode(_list(other))));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(pair, DEADLINE, signature);
    }

    function testSignedRouteIsUpdateOnlyAndExpiryIsNotPartOfFirstUse() public {
        vm.warp(DEADLINE + 1);
        _direct(address(only4337));
        bytes memory upgrade = _single(1, _code(address(dual), ""));
        bytes memory approval = _sig(OWNER_KEY, account.signedUpdateHash(upgrade, DEADLINE));
        vm.expectRevert(AccountUpdates.Expired.selector);
        account.executeWithSignature(upgrade, DEADLINE, approval);
        bytes memory app = _mark();
        uint256 expiry = block.timestamp + 10;
        bytes memory signedApp = _sig(OWNER_KEY, account.signedUpdateHash(app, expiry));
        vm.expectRevert(AccountUpdates.InvalidUpdates.selector);
        account.executeWithSignature(app, expiry, signedApp);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.updateImplementation(address(dual), "");
        assertEq(marker.hits(), 0);
        assertEq(account.updateNonce(), 1);
    }

    function testApprovalCannotReviveWhenImplementationAndSignersAreRestored() public {
        _direct(address(only4337));
        bytes memory first = _single(1, _code(address(dual), ""));
        bytes memory signature = _sig(OWNER_KEY, account.signedUpdateHash(first, DEADLINE));
        _receipt(_update(first, "", OWNER_KEY), true);
        _signed(_single(2, _code(address(only4337), "")), OWNER_KEY);
        assertEq(_target(), address(only4337));
        assertEq(account.signersHash(), keccak256(abi.encode(_list(owner))));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(first, DEADLINE, signature);
        assertEq(account.updateNonce(), 3);
    }
}
