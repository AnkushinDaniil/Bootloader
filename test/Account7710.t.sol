// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincsSigner as Sphincs} from "lean/test/utils/LeanSphincsSigner.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {AccountAuth} from "../src/AccountAuth.sol";
import {AccountUpdates} from "../src/AccountUpdates.sol";
import {DELEGATION_NONCE_SLOT} from "../src/Constants.sol";
import {Signer} from "../src/Signer.sol";
import {Account7710} from "../src/transports/Account7710.sol";
import {AccountSetup, Marker} from "./AccountSetup.sol";

contract Account7710Test is AccountSetup {
    bytes32 private constant SINGLE = bytes32(0);
    bytes32 private constant TRY = hex"0001";
    uint256 private constant GAS = 85_000;
    Account7710 private manager;
    address private implementation;

    struct Redemption {
        bytes context;
        bytes32 mode;
        bytes execution;
    }

    function setUp() public override {
        _base();
        implementation = _deploy("Account7710.sol:Account7710", abi.encode(issuer));
        _direct(implementation);
        manager = Account7710(payable(proxy));
    }

    function _action(bytes memory data) private view returns (bytes memory) {
        return abi.encodePacked(address(marker), uint256(0), data);
    }

    function _grant(bytes32 mode, bytes memory execution, uint256 gasLimit, bytes memory updates)
        private
        view
        returns (Redemption memory)
    {
        bytes32 digest = manager.delegationHash(address(this), mode, execution, DEADLINE, gasLimit, updates);
        return Redemption(abi.encodePacked(DEADLINE, gasLimit, _sig(OWNER_KEY, digest), updates), mode, execution);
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
        assertEq(manager.delegationNonce(), 0);
        assertEq(marker.hits(), 0);
    }

    function testIndependentWalletPermissionAndReplay() public {
        assertEq(EP.code.length, 0);
        assertEq(implementation, 0x5CA8D50543CCAa22F4AF57bc175d3eb222c2e98D);
        assertEq(proxy, issuer.getAddress(_ecdsa(owner)));
        assertEq(Account7710.redeemDelegations.selector, bytes4(0xcef6d209));
        assertTrue(manager.supportsDelegationMode(SINGLE));
        assertTrue(manager.supportsDelegationMode(TRY));
        assertTrue(manager.supportsDelegationMode(BASIC));
        assertFalse(manager.supportsExecutionMode(SINGLE));
        assertFalse(manager.supportsExecutionMode(TRY));
        assertTrue(manager.supportsExecutionMode(BASIC));
        assertFalse(manager.supportsExecutionMode(bytes32(bytes1(0xff))));
        bytes memory execution = _action(abi.encodeCall(marker.mark, ()));
        bytes32 state = keccak256(abi.encode(implementation, uint256(1), _ecdsa(owner)));
        bytes32 typeHash = keccak256(
            "Delegation(bytes32 state,address redeemer,uint256 nonce,bytes32 mode,bytes execution,uint256 deadline,uint256 gasLimit,bytes updates)"
        );
        bytes32 digest = _typed(
            proxy,
            keccak256(
                abi.encode(
                    typeHash, state, other, uint256(0), SINGLE, keccak256(execution), DEADLINE, GAS, keccak256("")
                )
            )
        );
        assertEq(digest, manager.delegationHash(other, SINGLE, execution, DEADLINE, GAS, ""));
        Redemption memory r = Redemption(abi.encodePacked(DEADLINE, GAS, _sig(OWNER_KEY, digest)), SINGLE, execution);
        vm.expectEmit(true, true, true, true, proxy);
        emit Account7710.Redeemed(digest, other, address(marker), true);
        vm.prank(other);
        _redeem(r);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), proxy);
        assertEq(manager.delegationNonce(), 1);
        assertEq(uint256(vm.load(proxy, DELEGATION_NONCE_SLOT)), 1);
        assertEq(account.authorityHash(), state);
        vm.prank(other);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _redeem(r);
        assertEq(marker.hits(), 1);
    }

    function testBatchRequiresRedemptionAndRunsAsTheProxy() public {
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        calls[1] = calls[0];
        bytes memory batch = abi.encode(calls);
        Redemption memory r = _grant(BASIC, batch, 200_000, "");
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        manager.execute(BASIC, batch);
        vm.prank(proxy);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        manager.execute(BASIC, batch);
        vm.prank(EP);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        manager.execute(BASIC, batch);
        vm.expectCall(proxy, abi.encodeCall(manager.execute, (BASIC, batch)), 1);
        _redeem(r);
        assertEq(marker.lastCaller(), proxy);
        assertEq(marker.hits(), 2);
        assertEq(manager.delegationNonce(), 1);
        assertEq(account.updateNonce(), 1);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _redeem(r);
    }

    function testDelegatedBatchIsAtomicAndCannotCarryAnUpdate() public {
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        calls[1] = Execution(address(marker), 0, abi.encodeCall(marker.fail, ()));
        Redemption memory r = _grant(BASIC, abi.encode(calls), 200_000, "");
        vm.expectCall(address(marker), calls[0].callData, 1);
        vm.expectRevert(Marker.Failed.selector);
        _redeem(r);
        _unchanged();
        r = _grant(BASIC, abi.encode(calls), 200_000, _single(1, _proven(other, OTHER_KEY)));
        vm.expectRevert(Account7710.InvalidRedemption.selector);
        _redeem(r);
        _unchanged();
    }

    function testTryFailureKeepsRotationAndConsumesDelegation() public {
        bytes memory updates = _single(1, _proven(other, OTHER_KEY));
        bytes memory execution = _action(abi.encodeCall(marker.fail, ()));
        Redemption memory r = _grant(TRY, execution, GAS, updates);
        bytes32 digest = manager.delegationHash(address(this), TRY, execution, DEADLINE, GAS, updates);
        vm.expectCall(address(marker), abi.encodeCall(marker.fail, ()), 1);
        vm.expectEmit(true, true, true, true, proxy);
        emit Account7710.Redeemed(digest, address(this), address(marker), false);
        _redeem(r);
        assertEq(account.signerHash(), keccak256(abi.encode(_ecdsa(other))));
        assertEq(account.updateNonce(), 2);
        assertEq(manager.delegationNonce(), 1);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _redeem(r);
    }

    function testSphincsSignatureEndsBeforeMandatoryUpdate() public {
        Sphincs.Key memory key = Sphincs.keygen(keccak256("delegation test"), 5);
        Signer memory custom = Signer(sphincsVerifier, abi.encodePacked(key.pkSeed, key.pkRoot));
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = Sphincs.sign(key, account.keyProofHash(keccak256(abi.encode(custom)), 0), 0);
        _signed(_single(1, bytes.concat(_keys(custom), abi.encode(proofs))), OWNER_KEY);

        bytes memory updates = _single(2, _proven(owner, OWNER_KEY));
        bytes memory execution = abi.encodePacked(other, uint256(1));
        bytes32 digest = manager.delegationHash(address(this), TRY, execution, DEADLINE, GAS, updates);
        bytes memory signature = _pack(Sphincs.sign(key, digest, 0));
        assertEq(signature.length, 5648);
        bytes memory context = abi.encodePacked(DEADLINE, GAS, signature, updates);
        uint256 before = other.balance;
        _redeem(Redemption(context, TRY, execution));
        assertEq(other.balance, before + 1);
        assertEq(account.signerHash(), keccak256(abi.encode(_ecdsa(owner))));
        assertEq(account.updateNonce(), 3);
        assertEq(manager.delegationNonce(), 1);
    }

    function testTryOutOfGasKeepsPairedUpdateAndNextTransportWorks() public {
        _setup4337();
        bytes memory updates = _pair(1, _proven(other, OTHER_KEY), _code(address(only4337), ""));
        bytes memory exhaust = abi.encodeCall(marker.exhaust, ());
        Redemption memory r = _grant(TRY, _action(exhaust), GAS, updates);
        bytes32 digest = manager.delegationHash(address(this), TRY, r.execution, DEADLINE, GAS, updates);
        vm.expectCall(address(marker), exhaust, 1);
        vm.expectEmit(true, true, true, true, proxy);
        emit Account7710.Redeemed(digest, address(this), address(marker), false);
        _redeem(r);
        assertEq(_target(), address(only4337));
        assertEq(account.signerHash(), keccak256(abi.encode(_ecdsa(other))));
        assertEq(account.updateNonce(), 3);
        assertEq(uint256(vm.load(proxy, DELEGATION_NONCE_SLOT)), 1);
        _receipt(_update(_single(3, _code(implementation, "")), "", OTHER_KEY), true);
        assertEq(_target(), implementation);
        assertEq(manager.delegationNonce(), 1);
        assertEq(account.updateNonce(), 4);
    }

    function testMandatoryFailureNeverCallsApplication() public {
        _setup4337();
        bytes memory mark = abi.encodeCall(marker.mark, ());
        bytes memory updates = _single(1, _proven(other, OWNER_KEY));
        Redemption memory r = _grant(TRY, _action(mark), GAS, updates);
        vm.expectCall(address(marker), mark, 0);
        vm.expectRevert(abi.encodeWithSelector(AccountUpdates.InvalidProof.selector, uint256(0)));
        _redeem(r);
        _unchanged();
        updates = _pair(1, _proven(other, OTHER_KEY), _code(address(only4337), _activate(_ecdsa(other))));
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
        assertEq(manager.delegationNonce(), 1);
        assertEq(account.updateNonce(), 1);
    }

    function testUpdateOnlyThenOnlyNewAuthorityCanDelegate() public {
        _redeem(_updateOnly(_single(1, _proven(other, OTHER_KEY))));
        bytes memory execution = _action(abi.encodeCall(marker.mark, ()));
        Redemption memory r = _grant(SINGLE, execution, GAS, "");
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _redeem(r);
        bytes32 digest = manager.delegationHash(address(this), SINGLE, execution, DEADLINE, GAS, "");
        r.context = abi.encodePacked(DEADLINE, GAS, _sig(OTHER_KEY, digest));
        _redeem(r);
        assertEq(marker.hits(), 1);
        assertEq(manager.delegationNonce(), 2);
        assertEq(account.updateNonce(), 2);
    }

    function testSecondRedemptionFailureRollsBackFirst() public {
        bytes memory mark = abi.encodeCall(marker.mark, ());
        Redemption memory first = _grant(TRY, _action(mark), GAS, _single(1, _proven(other, OTHER_KEY)));
        vm.expectCall(address(marker), mark, 1);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _two(first, first);
        _unchanged();
    }

    function testCannotContinueUnderPreviousImplementation() public {
        _setup4337();
        Redemption memory first = _updateOnly(_single(1, _code(address(only4337), "")));
        Redemption memory second = _grant(SINGLE, _action(abi.encodeCall(marker.mark, ())), GAS, "");
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        _two(first, second);
        _unchanged();
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _two(second, first);
        _unchanged();
    }

    function testBatchUsesSuccessiveNoncesAndAuthorities() public {
        Redemption memory first = _updateOnly(_single(1, _proven(other, OTHER_KEY)));
        // Sign the second tuple against the state the first one will produce.
        uint256 before = vm.snapshotState();
        _redeem(first);
        bytes memory execution = _action(abi.encodeCall(marker.mark, ()));
        bytes32 digest = manager.delegationHash(address(this), SINGLE, execution, DEADLINE, GAS, "");
        Redemption memory next = Redemption(abi.encodePacked(DEADLINE, GAS, _sig(OTHER_KEY, digest)), SINGLE, execution);
        assertTrue(vm.revertToState(before));
        _two(first, next);
        assertEq(marker.hits(), 1);
        assertEq(manager.delegationNonce(), 2);
        assertEq(account.signerHash(), keccak256(abi.encode(_ecdsa(other))));
    }

    function testBindsCallerChainDeadlineGasModeExecutionAndUpdates() public {
        bytes memory mark = _action(abi.encodeCall(marker.mark, ()));
        bytes memory change = _single(1, _proven(other, OTHER_KEY));
        Redemption memory r = _grant(TRY, mark, GAS, change);
        vm.prank(other);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _redeem(r);
        uint256 chain = block.chainid;
        vm.chainId(chain + 1);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _redeem(r);
        vm.chainId(chain);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _redeem(Redemption(r.context, SINGLE, mark));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _redeem(Redemption(r.context, TRY, bytes.concat(mark, hex"00")));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _redeem(Redemption(bytes.concat(r.context, hex"00"), TRY, mark));
        r.context[63] ^= 0x01; // gas limit
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _redeem(r);
        r.context[63] ^= 0x01;
        r.context[31] ^= 0x01; // deadline
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _redeem(r);
        r.context[31] ^= 0x01;
        vm.warp(DEADLINE + 1);
        vm.expectRevert(AccountUpdates.Expired.selector);
        _redeem(r);
        _unchanged();
    }

    function testRejectsUnsupportedModesMalformedTuplesAndArbitrarySelfCalls() public {
        vm.expectRevert(Account7710.InvalidRedemption.selector);
        manager.redeemDelegations(new bytes[](1), new bytes32[](0), new bytes[](1));
        bytes memory mark = _action(abi.encodeCall(marker.mark, ()));
        Redemption memory r = _grant(SINGLE, mark, GAS, "");
        vm.expectRevert(Account7710.InvalidRedemption.selector);
        _redeem(Redemption(r.context, bytes32(bytes1(0xff)), mark));
        vm.expectRevert(Account7710.InvalidRedemption.selector);
        _redeem(Redemption(r.context, SINGLE, new bytes(51)));
        vm.expectRevert(Account7710.InvalidRedemption.selector);
        _redeem(Redemption(new bytes(65), SINGLE, mark));
        vm.expectRevert(Account7710.InvalidRedemption.selector);
        _redeem(Redemption(abi.encodePacked(DEADLINE, GAS, uint16(65)), SINGLE, mark));
        r = _updateOnly(abi.encodeCall(AccountUpdates.signerHash, ()));
        vm.expectRevert(AccountUpdates.InvalidUpdates.selector);
        _redeem(r);
        r = _grant(SINGLE, mark, GAS, _single(1, _proven(other, OTHER_KEY)));
        vm.expectRevert(Account7710.InvalidRedemption.selector);
        _redeem(r);
        _unchanged();
    }

    function testDirectApprovalAndDelegationCannotSubstituteForEachOther() public {
        bytes memory change = _single(1, _proven(other, OTHER_KEY));
        bytes memory execution = abi.encodePacked(proxy, uint256(0), change);
        bytes memory direct = _sig(OWNER_KEY, account.signedUpdateHash(change, DEADLINE));
        bytes memory delegated =
            _sig(OWNER_KEY, manager.delegationHash(address(this), SINGLE, execution, DEADLINE, 0, ""));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(change, DEADLINE, delegated);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _redeem(Redemption(abi.encodePacked(DEADLINE, uint256(0), direct), SINGLE, execution));
        _unchanged();
    }

    function testApprovalStaysStaleAfterRemovingAndRestoringTransport() public {
        Redemption memory stale = _grant(SINGLE, _action(abi.encodeCall(marker.mark, ())), GAS, "");
        _setup4337();
        _signed(_single(1, _code(address(only4337), "")), OWNER_KEY);
        _receipt(_update(_single(2, _code(implementation, "")), "", OWNER_KEY), true);
        assertEq(_target(), implementation);
        assertEq(manager.delegationNonce(), 0);
        assertEq(account.updateNonce(), 3);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        _redeem(stale);
        _redeem(_grant(SINGLE, stale.execution, GAS, ""));
        assertEq(marker.hits(), 1);
    }

    function testInsufficientOuterGasUnwindsUpdate() public {
        bytes memory mark = abi.encodeCall(marker.mark, ());
        Redemption memory r = _grant(TRY, _action(mark), 1_000_000, _single(1, _proven(other, OTHER_KEY)));
        vm.expectCall(address(marker), mark, 0);
        vm.expectRevert(Account7710.InsufficientOuterGas.selector);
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
