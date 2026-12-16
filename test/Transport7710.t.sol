// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincsSigner as Sphincs} from "lean/test/utils/LeanSphincsSigner.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IERC7579Execution, Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {DelegationManager} from "../src/examples/transports/DelegationManager.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {BatchExecution} from "../src/examples/BatchExecution.sol";
import {Transport} from "../src/examples/transports/Transport.sol";
import {TransportConfigs} from "../src/examples/TransportConfigs.sol";
import {Signer} from "../src/auth/Signer.sol";
import {Transport7710} from "../src/examples/transports/Transport7710.sol";
import {AccountSetup, Marker} from "./helpers/AccountSetup.sol";

contract Transport7710Test is AccountSetup {
    bytes32 private constant SINGLE = bytes32(0);
    bytes32 private constant TRY = hex"0001";
    uint256 private constant GAS = 85_000;
    bytes4 private constant EXECUTE = IERC7821.execute.selector;
    bytes4 private constant FROM_EXECUTOR = IERC7579Execution.executeFromExecutor.selector;

    struct Redemption {
        bytes context;
        bytes32 mode;
        bytes execution;
    }

    function setUp() public override {
        _base();
        _setup7710();
        _direct(_delegation());
    }

    function _action(bytes memory data) private view returns (bytes memory) {
        return abi.encodePacked(address(marker), uint256(0), data);
    }

    function _grant(bytes32 mode, bytes memory execution, uint256 gasLimit, bytes memory updates)
        private
        view
        returns (Redemption memory)
    {
        return _permit(mode == BASIC ? EXECUTE : FROM_EXECUTOR, mode, execution, gasLimit, updates);
    }

    function _permit(bytes4 callback, bytes32 mode, bytes memory execution, uint256 gasLimit, bytes memory updates)
        private
        view
        returns (Redemption memory)
    {
        bytes32 digest =
            manager.delegationHash(proxy, address(this), callback, mode, execution, DEADLINE, gasLimit, updates);
        return Redemption(
            abi.encodePacked(proxy, callback, DEADLINE, gasLimit, _sig(OWNER_KEY, digest), updates), mode, execution
        );
    }

    function _updateOnly(bytes memory updates) private view returns (Redemption memory) {
        return _grant(SINGLE, abi.encodePacked(proxy, uint256(0), updates), 0, "");
    }

    function _redeem(Redemption memory r) private {
        bytes[] memory contexts = new bytes[](1);
        bytes32[] memory modes = new bytes32[](1);
        bytes[] memory executions = new bytes[](1);
        (contexts[0], modes[0], executions[0]) = (r.context, r.mode, r.execution);
        manager.redeemDelegations(contexts, modes, executions);
    }

    function _two(Redemption memory a, Redemption memory b) private {
        bytes[] memory contexts = new bytes[](2);
        bytes32[] memory modes = new bytes32[](2);
        bytes[] memory executions = new bytes[](2);
        (contexts[0], modes[0], executions[0]) = (a.context, a.mode, a.execution);
        (contexts[1], modes[1], executions[1]) = (b.context, b.mode, b.execution);
        manager.redeemDelegations(contexts, modes, executions);
    }

    function _unchanged() private view {
        assertEq(_target(), implementation);
        assertEq(account.authorityHash(), account.initialAuthority());
        assertEq(account.updateNonce(), 1);
        assertEq(manager.delegationNonce(proxy), 0);
        assertEq(marker.hits(), 0);
    }

    function testIndependentWalletPermissionAndReplay() public {
        assertEq(EP.code.length, 0);
        assertEq(address(manager), 0x0F5b1D21C1cc7e23E7013E2BFEc54ceC8869D7D8);
        assertEq(module7710, 0xdBf1F2fA419b7d2ef7bF73e195b77f302fe32263);
        assertEq(proxy, issuer.getAddress(_list(_ecdsa(owner)), 0));
        assertEq(DelegationManager.redeemDelegations.selector, bytes4(0xcef6d209));
        assertEq(Transport7710.executeFromExecutor.selector, FROM_EXECUTOR);
        assertEq(account.executorFor(address(manager)), module7710);
        assertEq(account.executorFor(proxy), address(0));
        assertEq(account.transportFor(FROM_EXECUTOR), module7710);
        assertEq(account.transportFor(DelegationManager.redeemDelegations.selector), address(0));
        assertTrue(manager.supportsDelegationMode(FROM_EXECUTOR, SINGLE));
        assertTrue(manager.supportsDelegationMode(FROM_EXECUTOR, TRY));
        assertTrue(manager.supportsDelegationMode(FROM_EXECUTOR, BASIC));
        assertTrue(manager.supportsDelegationMode(EXECUTE, BASIC));
        assertFalse(manager.supportsDelegationMode(EXECUTE, SINGLE));
        assertFalse(manager.supportsDelegationMode(EXECUTE, TRY));
        assertFalse(account.supportsExecutionMode(SINGLE));
        assertFalse(account.supportsExecutionMode(TRY));
        assertTrue(account.supportsExecutionMode(BASIC));
        assertFalse(account.supportsExecutionMode(bytes32(bytes1(0xff))));
        bytes memory execution = _action(abi.encodeCall(marker.mark, ()));
        bytes32 state = keccak256(abi.encode(implementation, uint256(1), _list(_ecdsa(owner))));
        bytes32 typeHash = keccak256(
            "Delegation(address account,bytes32 state,address redeemer,uint256 nonce,bytes4 callback,bytes32 mode,bytes execution,uint256 deadline,uint256 gasLimit,bytes updates)"
        );
        bytes32 digest = _typed(
            address(manager),
            keccak256(
                abi.encode(
                    typeHash,
                    proxy,
                    state,
                    other,
                    uint256(0),
                    FROM_EXECUTOR,
                    SINGLE,
                    keccak256(execution),
                    DEADLINE,
                    GAS,
                    keccak256("")
                )
            )
        );
        assertEq(digest, manager.delegationHash(proxy, other, FROM_EXECUTOR, SINGLE, execution, DEADLINE, GAS, ""));
        Redemption memory r = Redemption(
            abi.encodePacked(proxy, FROM_EXECUTOR, DEADLINE, GAS, _sig(OWNER_KEY, digest)), SINGLE, execution
        );
        vm.expectEmit(true, true, true, true, address(manager));
        emit DelegationManager.Redeemed(digest, proxy, other, address(marker), true);
        vm.prank(other);
        _redeem(r);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), proxy);
        assertEq(manager.delegationNonce(proxy), 1);
        assertEq(account.authorityHash(), state);
        vm.prank(other);
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(r);
        assertEq(marker.hits(), 1);
    }

    function testExternalBatchRequiresRedemptionAndRunsAsTheProxy() public {
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        calls[1] = calls[0];
        bytes memory batch = abi.encode(calls);
        Redemption memory r = _grant(BASIC, batch, 200_000, "");
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.execute(BASIC, batch);
        vm.prank(module7710);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.execute(BASIC, batch);
        vm.prank(EP);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.execute(BASIC, batch);
        vm.expectCall(proxy, abi.encodeCall(account.execute, (BASIC, batch)), 1);
        _redeem(r);
        assertEq(marker.lastCaller(), proxy);
        assertEq(marker.hits(), 2);
        assertEq(manager.delegationNonce(proxy), 1);
        assertEq(account.updateNonce(), 1);
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(r);
    }

    function testProxyHasNoManagerMethodsAndOnlyRegisteredExecutorMayCall() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                AccountModular.SelectorUnavailable.selector, DelegationManager.redeemDelegations.selector
            )
        );
        DelegationManager(proxy).redeemDelegations(new bytes[](0), new bytes32[](0), new bytes[](0));

        bytes memory call = _action(abi.encodeCall(marker.mark, ()));
        vm.expectRevert(Transport.Unauthorized.selector);
        IERC7579Execution(proxy).executeFromExecutor(SINGLE, call);
        vm.prank(proxy);
        vm.expectRevert(Transport.Unauthorized.selector);
        IERC7579Execution(proxy).executeFromExecutor(SINGLE, call);
        _unchanged();

        _setup4337();
        _manage(_install(_aa()));
        vm.prank(EP); // Registered with a different transport.
        vm.expectRevert(Transport.Unauthorized.selector);
        IERC7579Execution(proxy).executeFromExecutor(SINGLE, call);
        assertEq(marker.hits(), 0);
    }

    function testSignedBatchCanChooseEitherCallbackButRelayerCannotSwapThem() public {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        bytes memory batch = abi.encode(calls);
        Redemption memory r = _permit(FROM_EXECUTOR, BASIC, batch, 200_000, "");
        for (uint256 i; i < 4; ++i) {
            r.context[20 + i] = EXECUTE[i];
        }
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(r);
        _unchanged();

        vm.expectCall(proxy, abi.encodeCall(IERC7579Execution.executeFromExecutor, (BASIC, batch)), 1);
        vm.expectCall(proxy, abi.encodeCall(IERC7821.execute, (BASIC, batch)), 1);
        _redeem(_permit(FROM_EXECUTOR, BASIC, batch, 200_000, ""));
        _redeem(_permit(EXECUTE, BASIC, batch, 200_000, ""));
        assertEq(marker.hits(), 2);
        assertEq(marker.lastCaller(), proxy);
        assertEq(manager.delegationNonce(proxy), 2);
        assertEq(account.updateNonce(), 1);
    }

    function testExecuteOnlyRegistrationCanRedeemBatches() public {
        _manage(_remove(module7710));
        AccountModular.Transport memory config = _delegation();
        config.selectors = new bytes4[](0);
        _manage(_install(config));
        assertEq(account.executorFor(address(manager)), module7710);
        assertEq(account.transportFor(FROM_EXECUTOR), address(0));

        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        bytes memory batch = abi.encode(calls);
        Redemption memory denied = _permit(FROM_EXECUTOR, BASIC, batch, 200_000, "");
        vm.expectRevert(DelegationManager.InvalidRoute.selector);
        _redeem(denied);
        _redeem(_permit(EXECUTE, BASIC, batch, 200_000, ""));
        assertEq(manager.delegationNonce(proxy), 1);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), proxy);
    }

    function testPendingUserOpBlocksManagerExecute() public {
        _expectPending(EXECUTE);
    }

    function testPendingUserOpBlocksManagerExecuteFromExecutor() public {
        _expectPending(FROM_EXECUTOR);
    }

    function _expectPending(bytes4 callback) private {
        _setup4337();
        _manage(_install(_aa()));
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        bytes[] memory contexts = new bytes[](1);
        bytes32[] memory modes = new bytes32[](1);
        bytes[] memory executions = new bytes[](1);
        modes[0] = BASIC;
        executions[0] = abi.encode(calls);
        // The proxy itself is the authorized redeemer while its UserOp is executing.
        bytes32 digest = manager.delegationHash(proxy, proxy, callback, BASIC, executions[0], DEADLINE, GAS, "");
        contexts[0] = abi.encodePacked(proxy, callback, DEADLINE, GAS, _sig(OWNER_KEY, digest));
        calls[0] =
            Execution(address(manager), 0, abi.encodeCall(manager.redeemDelegations, (contexts, modes, executions)));
        PackedUserOperation memory op = _op(proxy, "", abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls))));
        op.accountGasLimits = bytes32((uint256(480_000) << 128) | 500_000);
        op.signature = _sig(OWNER_KEY, _executionHash(op, account.authorityHash()));
        vm.expectEmit(true, true, false, true, EP);
        emit IEntryPoint.UserOperationRevertReason(
            ep.getUserOpHash(op), proxy, op.nonce, abi.encodeWithSelector(AccountModular.PendingExecution.selector)
        );
        _receipt(op, false);
        assertEq(manager.delegationNonce(proxy), 0);
        assertEq(marker.hits(), 0);
    }

    function testExecutorReceivesSingleAndBatchReturnDataInOrder() public {
        _redeem(_grant(SINGLE, _action(abi.encodeCall(marker.mark, ())), GAS, ""));
        bytes memory read = abi.encodeWithSignature("hits()");
        vm.prank(address(manager));
        bytes[] memory out = IERC7579Execution(proxy).executeFromExecutor(SINGLE, _action(read));
        assertEq(out.length, 1);
        assertEq(abi.decode(out[0], (uint256)), 1);
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(marker), 0, abi.encodeWithSignature("lastCaller()"));
        calls[1] = Execution(address(marker), 0, read);
        vm.prank(address(manager));
        out = IERC7579Execution(proxy).executeFromExecutor(BASIC, abi.encode(calls));
        assertEq(out.length, 2);
        assertEq(abi.decode(out[0], (address)), proxy);
        assertEq(abi.decode(out[1], (uint256)), 1);
    }

    function testBothCallbacksEnforceApplicationPolicy() public {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(proxy, 0, _single(1, _remove(module7710)));
        bytes memory batch = abi.encode(calls);
        for (uint256 i; i < 2; ++i) {
            bytes4 callback = i == 0 ? EXECUTE : FROM_EXECUTOR;
            Redemption memory r = _permit(callback, BASIC, batch, 200_000, "");
            vm.expectRevert(BatchExecution.InvalidApplication.selector);
            _redeem(r);
            r = _permit(callback, BASIC, abi.encode(new Execution[](0)), 200_000, "");
            vm.expectRevert(BatchExecution.InvalidApplication.selector);
            _redeem(r);
            calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
            r = _permit(callback, BASIC, bytes.concat(abi.encode(calls), hex"00"), 200_000, "");
            vm.expectRevert(BatchExecution.InvalidApplication.selector);
            _redeem(r);
        }
        _unchanged();
    }

    function testRevokingExecutorBlocksBothCallbacksAndFreshRedemptions() public {
        _manage(_remove(module7710));
        bytes memory execution = _action(abi.encodeCall(marker.mark, ()));
        Redemption memory fresh = _grant(TRY, execution, GAS, "");
        vm.expectRevert(DelegationManager.InvalidRoute.selector);
        _redeem(fresh);
        vm.prank(address(manager));
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.execute(BASIC, "");
        vm.prank(address(manager));
        vm.expectRevert(abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, FROM_EXECUTOR));
        IERC7579Execution(proxy).executeFromExecutor(SINGLE, execution);
        assertEq(manager.delegationNonce(proxy), 0);
        assertEq(marker.hits(), 0);
    }

    function testTryCannotHideRemovalOfItsOwnCallback() public {
        bytes memory action = _action(abi.encodeCall(marker.mark, ()));
        Redemption memory r = _grant(TRY, action, GAS, _single(1, _remove(module7710)));
        vm.expectRevert(DelegationManager.InvalidRoute.selector);
        _redeem(r);
        _unchanged();
        assertEq(account.executorFor(address(manager)), module7710);
    }

    function testDistinctManagerDomainAndSignedInstallation() public {
        DelegationManager alternative = new DelegationManager();
        bytes memory action = _action(abi.encodeCall(marker.mark, ()));
        bytes32 digest =
            alternative.delegationHash(proxy, address(this), FROM_EXECUTOR, SINGLE, action, DEADLINE, GAS, "");
        Redemption memory r =
            Redemption(abi.encodePacked(proxy, FROM_EXECUTOR, DEADLINE, GAS, _sig(OWNER_KEY, digest)), SINGLE, action);
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(r);
        _unchanged();
        _manage(_remove(module7710));
        _manage(_install(TransportConfigs.erc7710(module7710, address(alternative))));
        assertEq(account.executorFor(address(manager)), address(0));
        assertEq(account.executorFor(address(alternative)), module7710);
        r = _grant(SINGLE, action, GAS, "");
        vm.expectRevert(DelegationManager.InvalidRoute.selector);
        _redeem(r);
        manager = alternative;
        _redeem(_grant(SINGLE, action, GAS, ""));
        assertEq(marker.lastCaller(), proxy);
        assertEq(marker.hits(), 1);
    }

    function testSharedManagerSeparatesAccountsWithTheSameAuthorityAndNonce() public {
        Signer memory initial = _ecdsa(other);
        bytes memory init =
            abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(_list(initial))), _one(_delegation())));
        bytes memory sig = _sig(OTHER_KEY, _installationHash(address(this), initial, implementation, init));
        address second = issuer.createAccount(_list(initial), 0, _migration(implementation, init), sig);
        AccountModular wallet = AccountModular(payable(second));

        // Align authority hashes so the explicit account field is the only difference between permissions.
        Signer memory next = _ecdsa(owner);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _raw(OWNER_KEY, wallet.keyProofHash(keccak256(abi.encode(_list(next))), 0));
        bytes memory change = _single(1, abi.encodeCall(AccountUpdates.updateSigners, (_list(next), proofs)));
        wallet.executeWithSignature(change, DEADLINE, _sig(OTHER_KEY, wallet.signedUpdateHash(change, DEADLINE)));
        _signed(_single(1, _keys(next)), OWNER_KEY);
        assertEq(account.authorityHash(), wallet.authorityHash());

        bytes memory action = _action(abi.encodeCall(marker.mark, ()));
        bytes32 digest = manager.delegationHash(proxy, address(this), FROM_EXECUTOR, SINGLE, action, DEADLINE, GAS, "");
        Redemption memory r =
            Redemption(abi.encodePacked(second, FROM_EXECUTOR, DEADLINE, GAS, _sig(OWNER_KEY, digest)), SINGLE, action);
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(r);
        _redeem(_grant(SINGLE, action, GAS, ""));
        assertEq(manager.delegationNonce(proxy), 1);
        assertEq(manager.delegationNonce(second), 0);
        assertEq(marker.lastCaller(), proxy);
        digest = manager.delegationHash(second, address(this), FROM_EXECUTOR, SINGLE, action, DEADLINE, GAS, "");
        r.context = abi.encodePacked(second, FROM_EXECUTOR, DEADLINE, GAS, _sig(OWNER_KEY, digest));
        _redeem(r);
        assertEq(manager.delegationNonce(second), 1);
        assertEq(manager.delegationNonce(proxy), 1);
        assertEq(marker.lastCaller(), second);
    }

    function testDelegatedBatchIsAtomicAndCannotCarryAnUpdate() public {
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        calls[1] = Execution(address(marker), 0, abi.encodeCall(marker.fail, ()));
        vm.expectCall(address(marker), calls[0].callData, 2);
        for (uint256 i; i < 2; ++i) {
            Redemption memory failed = _permit(i == 0 ? EXECUTE : FROM_EXECUTOR, BASIC, abi.encode(calls), 200_000, "");
            vm.expectRevert(Marker.Failed.selector);
            _redeem(failed);
            _unchanged();
        }
        Redemption memory r = _grant(BASIC, abi.encode(calls), 200_000, _single(1, _proven(other, OTHER_KEY)));
        vm.expectRevert(DelegationManager.InvalidRedemption.selector);
        _redeem(r);
        _unchanged();
    }

    function testTryFailureKeepsRotationAndConsumesDelegation() public {
        bytes memory updates = _single(1, _proven(other, OTHER_KEY));
        bytes memory execution = _action(abi.encodeCall(marker.fail, ()));
        Redemption memory r = _grant(TRY, execution, GAS, updates);
        bytes32 digest =
            manager.delegationHash(proxy, address(this), FROM_EXECUTOR, TRY, execution, DEADLINE, GAS, updates);
        vm.expectCall(
            proxy,
            abi.encodeCall(
                IERC7579Execution.executeFromExecutor, (SINGLE, abi.encodePacked(proxy, uint256(0), updates))
            ),
            1
        );
        vm.expectCall(proxy, abi.encodeCall(IERC7579Execution.executeFromExecutor, (SINGLE, execution)), 1);
        vm.expectCall(address(marker), abi.encodeCall(marker.fail, ()), 1);
        vm.expectEmit(true, true, true, true, address(manager));
        emit DelegationManager.Redeemed(digest, proxy, address(this), address(marker), false);
        _redeem(r);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(other)))));
        assertEq(account.updateNonce(), 2);
        assertEq(manager.delegationNonce(proxy), 1);
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(r);
    }

    function testSphincsSignatureEndsBeforeMandatoryUpdate() public {
        Sphincs.Key memory key = Sphincs.keygen(keccak256("delegation test"), 5);
        Signer memory custom = Signer(sphincsVerifier, abi.encodePacked(key.pkSeed, key.pkRoot));
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = Sphincs.sign(key, account.keyProofHash(keccak256(abi.encode(_list(custom))), 0), 0);
        _signed(_single(1, abi.encodeCall(AccountUpdates.updateSigners, (_list(custom), proofs))), OWNER_KEY);

        bytes memory updates = _single(2, _proven(owner, OWNER_KEY));
        bytes memory execution = abi.encodePacked(other, uint256(1));
        bytes32 digest =
            manager.delegationHash(proxy, address(this), FROM_EXECUTOR, TRY, execution, DEADLINE, GAS, updates);
        bytes memory signature = _pack(Sphincs.sign(key, digest, 0));
        assertEq(signature.length, 5648);
        bytes memory context = abi.encodePacked(proxy, FROM_EXECUTOR, DEADLINE, GAS, signature, updates);
        uint256 before = other.balance;
        _redeem(Redemption(context, TRY, execution));
        assertEq(other.balance, before + 1);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(owner)))));
        assertEq(account.updateNonce(), 3);
        assertEq(manager.delegationNonce(proxy), 1);
    }

    function testTryOutOfGasKeepsPairedUpdateAndNextTransportWorks() public {
        _setup4337();
        _manage(_install(_aa()));
        bytes memory updates = _pair(2, _proven(other, OTHER_KEY), _code(nextImplementation, ""));
        bytes memory exhaust = abi.encodeCall(marker.exhaust, ());
        Redemption memory r = _grant(TRY, _action(exhaust), GAS, updates);
        bytes32 digest =
            manager.delegationHash(proxy, address(this), FROM_EXECUTOR, TRY, r.execution, DEADLINE, GAS, updates);
        vm.expectCall(address(marker), exhaust, 1);
        vm.expectEmit(true, true, true, true, address(manager));
        emit DelegationManager.Redeemed(digest, proxy, address(this), address(marker), false);
        _redeem(r);
        assertEq(_target(), nextImplementation);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(other)))));
        assertEq(account.updateNonce(), 4);
        assertEq(manager.delegationNonce(proxy), 1);
        _receipt(_update(_single(4, _code(implementation, "")), "", OTHER_KEY), true);
        assertEq(_target(), implementation);
        assertEq(manager.delegationNonce(proxy), 1);
        assertEq(account.updateNonce(), 5);
    }

    function testMandatoryFailureNeverCallsApplication() public {
        bytes memory mark = abi.encodeCall(marker.mark, ());
        bytes memory updates = _single(1, _proven(other, OWNER_KEY));
        Redemption memory r = _grant(TRY, _action(mark), GAS, updates);
        vm.expectCall(address(marker), mark, 0);
        vm.expectRevert(abi.encodeWithSelector(AccountAuth.InvalidProof.selector, uint256(0)));
        _redeem(r);
        _unchanged();
        updates = _pair(1, _proven(other, OTHER_KEY), _code(nextImplementation, _activate(_ecdsa(other))));
        r = _grant(TRY, _action(mark), GAS, updates);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        _redeem(r);
        _unchanged();
    }

    function testDefaultExecutionRevertsAndTryConsumes() public {
        bytes memory execution = _action(abi.encodeCall(marker.fail, ()));
        Redemption memory r = _grant(SINGLE, execution, GAS, "");
        vm.expectRevert(Marker.Failed.selector);
        _redeem(r);
        _unchanged();
        _redeem(_grant(TRY, execution, GAS, ""));
        assertEq(manager.delegationNonce(proxy), 1);
        assertEq(account.updateNonce(), 1);
    }

    function testUpdateOnlyThenOnlyNewAuthorityCanDelegate() public {
        _redeem(_updateOnly(_single(1, _proven(other, OTHER_KEY))));
        bytes memory execution = _action(abi.encodeCall(marker.mark, ()));
        Redemption memory r = _grant(SINGLE, execution, GAS, "");
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(r);
        bytes32 digest =
            manager.delegationHash(proxy, address(this), FROM_EXECUTOR, SINGLE, execution, DEADLINE, GAS, "");
        r.context = abi.encodePacked(proxy, FROM_EXECUTOR, DEADLINE, GAS, _sig(OTHER_KEY, digest));
        _redeem(r);
        assertEq(marker.hits(), 1);
        assertEq(manager.delegationNonce(proxy), 2);
        assertEq(account.updateNonce(), 2);
    }

    function testSecondRedemptionFailureRollsBackFirst() public {
        bytes memory mark = abi.encodeCall(marker.mark, ());
        Redemption memory first = _grant(TRY, _action(mark), GAS, _single(1, _proven(other, OTHER_KEY)));
        vm.expectCall(address(marker), mark, 1);
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _two(first, first);
        _unchanged();
    }

    function testCannotContinueUnderPreviousImplementation() public {
        Redemption memory first = _updateOnly(_single(1, _code(nextImplementation, "")));
        Redemption memory second = _grant(SINGLE, _action(abi.encodeCall(marker.mark, ())), GAS, "");
        vm.expectRevert(DelegationManager.InvalidRoute.selector);
        _two(first, second);
        _unchanged();
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _two(second, first);
        _unchanged();
    }

    function testBatchUsesSuccessiveNoncesAndAuthorities() public {
        Redemption memory first = _updateOnly(_single(1, _proven(other, OTHER_KEY)));
        // Sign the second tuple against the state the first one will produce.
        uint256 before = vm.snapshotState();
        _redeem(first);
        bytes memory execution = _action(abi.encodeCall(marker.mark, ()));
        bytes32 digest =
            manager.delegationHash(proxy, address(this), FROM_EXECUTOR, SINGLE, execution, DEADLINE, GAS, "");
        Redemption memory next = Redemption(
            abi.encodePacked(proxy, FROM_EXECUTOR, DEADLINE, GAS, _sig(OTHER_KEY, digest)), SINGLE, execution
        );
        assertTrue(vm.revertToState(before));
        _two(first, next);
        assertEq(marker.hits(), 1);
        assertEq(manager.delegationNonce(proxy), 2);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(other)))));
    }

    function testBindsCallerChainDeadlineGasModeExecutionAndUpdates() public {
        bytes memory mark = _action(abi.encodeCall(marker.mark, ()));
        bytes memory change = _single(1, _proven(other, OTHER_KEY));
        Redemption memory r = _grant(TRY, mark, GAS, change);
        vm.prank(other);
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(r);
        uint256 chain = block.chainid;
        vm.chainId(chain + 1);
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(r);
        vm.chainId(chain);
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(Redemption(r.context, SINGLE, mark));
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(Redemption(r.context, TRY, bytes.concat(mark, hex"00")));
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(Redemption(bytes.concat(r.context, hex"00"), TRY, mark));
        r.context[87] ^= 0x01; // gas limit
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(r);
        r.context[87] ^= 0x01;
        r.context[55] ^= 0x01; // deadline
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(r);
        r.context[55] ^= 0x01;
        vm.warp(DEADLINE + 1);
        vm.expectRevert(DelegationManager.Expired.selector);
        _redeem(r);
        _unchanged();
    }

    function testRejectsUnsupportedModesMalformedTuplesAndArbitrarySelfCalls() public {
        vm.expectRevert(DelegationManager.InvalidRedemption.selector);
        manager.redeemDelegations(new bytes[](1), new bytes32[](0), new bytes[](1));
        bytes memory mark = _action(abi.encodeCall(marker.mark, ()));
        Redemption memory r = _grant(SINGLE, mark, GAS, "");
        vm.expectRevert(DelegationManager.InvalidRedemption.selector);
        _redeem(Redemption(r.context, bytes32(bytes1(0xff)), mark));
        vm.expectRevert(DelegationManager.InvalidRedemption.selector);
        _redeem(Redemption(r.context, SINGLE, new bytes(51)));
        vm.expectRevert(DelegationManager.InvalidRedemption.selector);
        _redeem(Redemption(new bytes(89), SINGLE, mark));
        vm.expectRevert(DelegationManager.InvalidRedemption.selector);
        _redeem(Redemption(abi.encodePacked(proxy, FROM_EXECUTOR, DEADLINE, GAS, uint16(65)), SINGLE, mark));
        r = _permit(EXECUTE, SINGLE, mark, GAS, "");
        vm.expectRevert(DelegationManager.InvalidRedemption.selector);
        _redeem(r);
        r = _grant(SINGLE, abi.encodePacked(proxy, uint256(1), _single(1, _remove(module7710))), 0, "");
        vm.expectRevert(Transport.InvalidUpdates.selector);
        _redeem(r);
        r = _updateOnly(abi.encodeCall(AccountUpdates.signerHash, ()));
        vm.expectRevert(AccountUpdates.InvalidUpdates.selector);
        _redeem(r);
        r = _grant(SINGLE, mark, GAS, _single(1, _proven(other, OTHER_KEY)));
        vm.expectRevert(DelegationManager.InvalidRedemption.selector);
        _redeem(r);
        _unchanged();
    }

    function testDirectApprovalAndDelegationCannotSubstituteForEachOther() public {
        bytes memory change = _single(1, _proven(other, OTHER_KEY));
        bytes memory execution = abi.encodePacked(proxy, uint256(0), change);
        bytes memory direct = _sig(OWNER_KEY, account.signedUpdateHash(change, DEADLINE));
        bytes memory delegated = _sig(
            OWNER_KEY, manager.delegationHash(proxy, address(this), FROM_EXECUTOR, SINGLE, execution, DEADLINE, 0, "")
        );
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(change, DEADLINE, delegated);
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(Redemption(abi.encodePacked(proxy, FROM_EXECUTOR, DEADLINE, uint256(0), direct), SINGLE, execution));
        _unchanged();
    }

    function testApprovalStaysStaleAfterRemovingAndRestoringTransport() public {
        Redemption memory stale = _grant(SINGLE, _action(abi.encodeCall(marker.mark, ())), GAS, "");
        _manage(_remove(module7710));
        _manage(_install(_delegation()));
        assertEq(_target(), implementation);
        assertEq(manager.delegationNonce(proxy), 0);
        assertEq(account.updateNonce(), 3);
        vm.expectRevert(DelegationManager.InvalidSignature.selector);
        _redeem(stale);
        _redeem(_grant(SINGLE, stale.execution, GAS, ""));
        assertEq(marker.hits(), 1);
    }

    function testInsufficientOuterGasUnwindsUpdate() public {
        bytes memory mark = abi.encodeCall(marker.mark, ());
        Redemption memory r = _grant(TRY, _action(mark), 1_000_000, _single(1, _proven(other, OTHER_KEY)));
        vm.expectCall(address(marker), mark, 0);
        vm.expectRevert(DelegationManager.InsufficientOuterGas.selector);
        this.redeemThenRevert{gas: 500_000}(r);
        _unchanged();
    }

    error AfterHookFailed();

    function redeemThenRevert(Redemption calldata r) external {
        _redeem(r);
        revert AfterHookFailed();
    }

    function testRevertingOuterHookUnwindsUpdateAndApplication() public {
        bytes memory mark = abi.encodeCall(marker.mark, ());
        Redemption memory r = _grant(TRY, _action(mark), GAS, _single(1, _proven(other, OTHER_KEY)));
        vm.expectCall(address(marker), mark, 1);
        vm.expectRevert(AfterHookFailed.selector);
        this.redeemThenRevert(r);
        _unchanged();
    }
}
