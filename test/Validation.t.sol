// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {TransportConfigs} from "../src/examples/TransportConfigs.sol";
import {Transport4337} from "../src/examples/transports/Transport4337.sol";
import {BatchExecution} from "../src/examples/BatchExecution.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Marker, AccountSetup} from "./helpers/AccountSetup.sol";
import {DelegationSetup} from "./helpers/DelegationSetup.sol";

abstract contract ValidationSetup is AccountSetup {
    function setUp() public override {
        super.setUp();
        _direct(_aa());
    }

    function _upgrade() internal view returns (bytes memory) {
        return _single(1, _code(nextImplementation, ""));
    }

    function _aa23(uint256 index, bytes memory reason) internal {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, index, "AA23 reverted", reason));
    }

    function _unchanged() internal view {
        assertEq(_target(), implementation);
        assertEq(account.authorityHash(), account.initialAuthority());
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(marker.hits(), 0);
    }
}

contract ValidationPersistenceTest is ValidationSetup, DelegationSetup {
    // Adapted from BunkerAccountEntryPointTest.test_executionRevertRetainsRotation_andBundleRevertRollsBack.
    function testImplementationChangeSurvivesRevertInNewCode() public {
        bytes memory fail = abi.encodeCall(marker.fail, ());
        PackedUserOperation memory op = _update(_upgrade(), _app(fail), OWNER_KEY);
        vm.expectCall(nextImplementation, op.callData, 1);
        vm.expectCall(address(marker), fail, 1);
        vm.expectEmit(true, true, false, true, EP);
        emit IEntryPoint.UserOperationRevertReason(
            ep.getUserOpHash(op), proxy, op.nonce, abi.encodeWithSelector(Marker.Failed.selector)
        );
        _receipt(op, false);
        assertEq(_target(), nextImplementation);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(owner)))));
        assertEq(account.updateNonce(), 2);
    }

    function testApplicationOutOfGasStillCommitsMandatoryUpdate() public {
        bytes memory exhaust = abi.encodeCall(marker.exhaust, ());
        PackedUserOperation memory op = _update(_upgrade(), _app(exhaust), OWNER_KEY);
        vm.expectCall(address(marker), exhaust, 1);
        _receipt(op, false);
        assertEq(_target(), nextImplementation);
        assertEq(account.updateNonce(), 2);
    }

    function testSecondCallRollsBackFirstButNotValidationRotation() public {
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        calls[1] = Execution(address(marker), 0, abi.encodeCall(marker.fail, ()));
        bytes memory cd = abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls)));
        PackedUserOperation memory op = _update(_single(1, _proven(other, OTHER_KEY)), cd, OWNER_KEY);
        vm.expectCall(address(marker), calls[0].callData, 1);
        vm.expectCall(address(marker), calls[1].callData, 1);
        _receipt(op, false);
        assertEq(marker.hits(), 0);
        assertEq(_target(), implementation);
        assertEq(account.updateNonce(), 2);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(other)))));
    }

    function testPairedUpdatePersistsOnApplicationRevert() public {
        _signed(_updates(_proven(other, OTHER_KEY)), OWNER_KEY);
        bytes memory pair = _pair(2, _proven(owner, OWNER_KEY), _code(nextImplementation, ""));
        bytes memory fail = abi.encodeCall(marker.fail, ());
        PackedUserOperation memory op = _update(pair, _app(fail), OTHER_KEY);
        vm.expectCall(address(marker), fail, 1);
        _receipt(op, false);
        assertEq(account.updateNonce(), 4);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(owner)))));
        assertEq(_target(), nextImplementation);
    }

    function testRevertingInitializerUnwindsSignerReplacement() public {
        _signed(_updates(_proven(other, OTHER_KEY)), OWNER_KEY);
        bytes32 beforeUpdate = account.authorityHash();
        bytes memory init = _activate(_ecdsa(owner)); // Cannot activate twice.
        bytes memory pair = _pair(2, _proven(owner, OWNER_KEY), _code(nextImplementation, init));
        PackedUserOperation memory op = _update(pair, _mark(), OTHER_KEY);
        vm.expectCall(address(marker), abi.encodeCall(marker.mark, ()), 0);
        _aa23(0, abi.encodeWithSelector(AccountAuth.AlreadyInitialized.selector));
        _handle(op);
        assertEq(account.authorityHash(), beforeUpdate);
        assertEq(_target(), implementation);
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(marker.hits(), 0);
    }

    function testInitializerCannotChangeTheAgreedAuthority() public {
        // The nested update has a valid proof for the destination at epoch two.
        bytes32 state = keccak256(abi.encode(nextImplementation, uint256(2), _list(_ecdsa(owner))));
        bytes memory init = _provenAt(other, OTHER_KEY, state);
        PackedUserOperation memory op = _update(_single(1, _code(nextImplementation, init)), _mark(), OWNER_KEY);
        _aa23(0, abi.encodeWithSelector(AccountAuth.InvalidImplementation.selector));
        _handle(op);
        _unchanged();
    }

    function testInvalidProofOrChangedFollowupCannotExecute() public {
        bytes memory pair = _pair(1, _proven(other, OWNER_KEY), _code(nextImplementation, ""));
        PackedUserOperation memory op = _update(pair, _mark(), OWNER_KEY);
        _aa23(0, abi.encodeWithSelector(AccountAuth.InvalidProof.selector, uint256(0)));
        _handle(op);
        _unchanged();
        op = _update(_upgrade(), "", OWNER_KEY);
        op.callData = _mark();
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
        _unchanged();
    }

    function testUpdateOnlySkipsExecutionAndCannotReplay() public {
        PackedUserOperation memory op = _update(_upgrade(), "", OWNER_KEY);
        vm.expectCall(nextImplementation, abi.encodePacked(IERC7821.execute.selector), 0);
        _receipt(op, true);
        assertEq(account.updateNonce(), 2);
        assertEq(_target(), nextImplementation);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _handle(op);
        op.nonce = 1;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
        assertEq(ep.getNonce(proxy, 0), 1);
        assertEq(account.updateNonce(), 2);
    }

    function testSameBatchAbiDoesNotGrantEntryPointAccessAfterRemoval() public {
        _switchWithoutEntryPoint(_frames());
    }

    function testDelegationAlsoRequiresEmptyCalldataWhenRemovingEntryPoint() public {
        _deployManager();
        _switchWithoutEntryPoint(TransportConfigs.erc7710(module7710));
    }

    function _switchWithoutEntryPoint(AccountModular.Transport memory remaining) private {
        _manage(_install(remaining));
        bytes32 beforeRemoval = account.authorityHash();
        assertTrue(account.supportsExecutionMode(BASIC));
        bytes memory change = _single(2, _remove(module4337));
        PackedUserOperation memory op = _update(change, _mark(), OWNER_KEY);
        vm.expectCall(address(marker), abi.encodeCall(marker.mark, ()), 0);
        _aa23(0, abi.encodeWithSelector(BatchExecution.InvalidApplication.selector));
        _handle(op);
        assertEq(account.authorityHash(), beforeRemoval);
        assertEq(account.executorFor(EP), module4337);
        assertEq(ep.getNonce(proxy, 0), 0);
        _receipt(_update(change, "", OWNER_KEY), true);
        assertEq(account.executorFor(EP), address(0));
        assertEq(account.transportFor(remaining.selectors[0]), remaining.module);
        assertEq(_target(), implementation);
        assertEq(account.updateNonce(), 3);
    }
}

contract ValidationIsolationTest is ValidationSetup {
    function testEntryPointOnlyAcceptsTheBasicBatchAsApplicationCalldata() public {
        bytes[] memory changes = _updates(_code(nextImplementation, ""));
        bytes memory signatures = _sig(OWNER_KEY, _updateHash(account, changes, DEADLINE));
        bytes memory data = _signedData(changes, DEADLINE, signatures);
        PackedUserOperation memory op = _op(proxy, "", abi.encodeCall(IERC7821.execute, (OPDATA, data)));
        op.signature = _sig(OWNER_KEY, _executionHash(op, account.authorityHash()));
        _aa23(0, abi.encodeWithSelector(BatchExecution.InvalidApplication.selector));
        _handle(op);
        _unchanged();
        // The same approval is still available to the native relay.
        account.execute(OPDATA, data);
        assertEq(_target(), nextImplementation);
        assertEq(account.updateNonce(), 2);
    }

    function testSignedRelayAndValidationApprovalsAreNotInterchangeable() public {
        bytes[] memory change = _updates(_code(nextImplementation, ""));
        bytes memory execution = _single(1, change[0]);
        PackedUserOperation memory op = _op(proxy, "", "");
        bytes32 validation = Transport4337(proxy).validationUpdateHash(ep.getUserOpHash(op), execution);
        bytes memory validationSig = _sig(OWNER_KEY, validation);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _signedData(change, DEADLINE, validationSig));
        bytes memory directSig = _sig(OWNER_KEY, _updateHash(account, change, DEADLINE));
        op.signature = abi.encodePacked(bytes4("BL01"), uint32(execution.length), execution, directSig);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
        _unchanged();
    }

    function testOnlyEntryPointMayDispatchAnAuthorizedCanonicalBatch() public {
        Transport4337 sender = Transport4337(proxy);
        PackedUserOperation memory op = _ordinary();
        bytes32 hash = ep.getUserOpHash(op);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        sender.validateUserOp(op, hash, 0);
        vm.prank(EP);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        sender.execute(BASIC, "");
        op.callData = bytes.concat(op.callData, hex"00");
        op.signature = _sig(OWNER_KEY, _executionHash(op, account.authorityHash()));
        _aa23(0, abi.encodeWithSelector(BatchExecution.InvalidApplication.selector));
        _handle(op);
        _unchanged();
    }

    function relay(bytes[] calldata change, bytes calldata approval) external {
        require(msg.sender == proxy);
        account.execute(OPDATA, _signedData(change, DEADLINE, approval));
    }

    function testPendingExecutionBlocksEvenASignedUpdateFromAnApplication() public {
        bytes[] memory change = _updates(_code(nextImplementation, ""));
        bytes memory approval = _sig(OWNER_KEY, _updateHash(account, change, DEADLINE));
        _expectPendingRevert(abi.encodeCall(this.relay, (change, approval)));
    }

    function simulateSelfCall() external {
        require(msg.sender == proxy);
        // Simulate an authenticated self-call while the real EntryPoint dispatch is pending.
        vm.prank(proxy);
        account.migrate(nextImplementation, "");
    }

    function testPendingDispatchBlocksSelfMigration() public {
        _expectPendingRevert(abi.encodeCall(this.simulateSelfCall, ()));
    }

    function _expectPendingRevert(bytes memory action) private {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(this), 0, action);
        PackedUserOperation memory op = _op(proxy, "", abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls))));
        op.signature = _sig(OWNER_KEY, _executionHash(op, account.authorityHash()));
        vm.expectEmit(true, true, false, true, EP);
        emit IEntryPoint.UserOperationRevertReason(
            ep.getUserOpHash(op), proxy, op.nonce, abi.encodeWithSelector(AccountModular.PendingExecution.selector)
        );
        _receipt(op, false);
        assertEq(account.authorityHash(), account.initialAuthority());
    }

    function testPendingApplicationPreventsLaterSwitch() public {
        PackedUserOperation memory old = _ordinary();
        PackedUserOperation memory change = _op(proxy, "", "");
        change.nonce = 1;
        _authorize(change, _upgrade(), OWNER_KEY);
        _aa23(1, abi.encodeWithSelector(AccountModular.PendingExecution.selector));
        _bundle(old, change);
        _unchanged();
    }

    function testPendingDispatchAfterSwitchBlocksAnotherAuthorizedSwitch() public {
        PackedUserOperation memory pending = _update(_upgrade(), _mark(), OWNER_KEY);
        // Sign the second operation against the genuine post-switch state, then rewind.
        uint256 beforeSwitch = vm.snapshotState();
        _signed(_updates(_code(nextImplementation, "")), OWNER_KEY);
        PackedUserOperation memory next = _op(proxy, "", "");
        next.nonce = 1;
        _authorize(next, _single(2, _code(implementation, "")), OWNER_KEY);
        assertTrue(vm.revertToState(beforeSwitch));
        _aa23(1, abi.encodeWithSelector(AccountModular.PendingExecution.selector));
        _bundle(pending, next);
        _unchanged();
        // Only the absence of pending work changes. The exact same second approval succeeds.
        _bundle(_update(_upgrade(), "", OWNER_KEY), next);
        assertEq(_target(), implementation);
        assertEq(ep.getNonce(proxy, 0), 2);
        assertEq(account.updateNonce(), 3);
    }

    function testNextOperationUsesNewAuthorityAndLaterFailureRollsBackWholeBundle() public {
        _signed(_updates(_proven(other, OTHER_KEY)), OWNER_KEY);
        bytes32 old = account.authorityHash();
        bytes memory pair = _pair(2, _proven(owner, OWNER_KEY), _code(nextImplementation, ""));
        PackedUserOperation memory first = _update(pair, "", OTHER_KEY);
        PackedUserOperation memory second = _op(proxy, "", _mark());
        second.nonce = 1;
        second.signature = _sig(OWNER_KEY, _executionHash(second, old));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
        _bundle(first, second);
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(_target(), implementation);
        assertEq(account.authorityHash(), old);
        assertEq(marker.hits(), 0);
        bytes32 installed = keccak256(abi.encode(nextImplementation, uint256(4), _list(_ecdsa(owner))));
        second.signature = _sig(OWNER_KEY, _executionHash(second, installed));
        _bundle(first, second);
        assertEq(account.authorityHash(), installed);
        assertEq(ep.getNonce(proxy, 0), 2);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), proxy);
    }
}
