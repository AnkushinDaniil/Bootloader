// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {TestPaymasterAcceptAll} from "account-abstraction/test/TestPaymasterAcceptAll.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {LeanSphincsSigner as PQ} from "lean/test/utils/LeanSphincsSigner.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {Account7702} from "../src/examples/Account7702.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Signer, SignerLib} from "../src/auth/Signer.sol";
import {Transport4337} from "../src/examples/transports/Transport4337.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

/// @dev Forwarding to Account7702 from another real designation must not pass its context check.
contract WrongDelegate {
    address private immutable target;

    constructor(address delegate) {
        target = delegate;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        (bool ok, bytes memory data) = target.delegatecall(input);
        if (!ok) {
            assembly ("memory-safe") { revert(add(data, 32), mload(data)) }
        }
        return data;
    }
}

/// @dev Mirrors lean-account PR #8 SponsoredSetup with this wallet's modular transport and signing digest.
/// Foundry executes real EIP-7702 designations on Prague. The project still compiles for Cancun.
contract SponsoredSetupTest is AccountSetup {
    Account7702 private delegate;
    Account7702 private wallet;
    TestPaymasterAcceptAll private paymaster;
    address private creator;

    function setUp() public override {
        vm.setEvmVersion("prague");
        _base();
        _setup4337();
        creator = address(ep.senderCreator());
        delegate = Account7702(payable(_deploy("Account7702.sol:Account7702", abi.encode(module4337))));
        wallet = Account7702(payable(owner));
        paymaster = new TestPaymasterAcceptAll(ep);
        paymaster.deposit{value: 1 ether}();
    }

    function _setupProof(Signer[] memory initial) private view returns (bytes memory) {
        return _raw(OWNER_KEY, delegate.sponsoredSetupHash(owner, initial));
    }

    function _state(Signer[] memory initial, uint256 nonce) private view returns (bytes32) {
        return keccak256(abi.encode(address(delegate), nonce, initial));
    }

    function _sponsored(Signer[] memory initial, bytes memory authorization)
        private
        view
        returns (PackedUserOperation memory op, bytes32 digest)
    {
        bytes memory init = abi.encodeCall(Account7702.initializeSponsored4337, (initial, authorization));
        // Before attaching the delegation, use the address EntryPoint will substitute for the marker.
        op = _op(owner, abi.encodePacked(address(delegate), init), _mark());
        op.accountGasLimits = bytes32((uint256(499_999) << 128) | 250_000);
        op.preVerificationGas = 450_000;
        op.paymasterAndData = abi.encodePacked(address(paymaster), uint128(100_000), uint128(0));
        digest = _executionHash(op, _state(initial, 0));
        op.initCode = abi.encodePacked(bytes20(hex"7702"), init);
    }

    function _initialized(Signer[] memory initial) private view {
        assertEq(owner.code, abi.encodePacked(hex"ef0100", address(delegate)));
        assertEq(vm.load(owner, ERC1967Utils.IMPLEMENTATION_SLOT), 0);
        assertEq(delegate.implementation(), address(delegate));
        assertEq(wallet.implementation(), address(delegate));
        assertEq(wallet.updateNonce(), 0);
        assertEq(wallet.authorityHash(), _state(initial, 0));
        assertEq(wallet.initialAuthority(), wallet.authorityHash());
        assertEq(abi.encode(wallet.signers()), abi.encode(initial));
        assertEq(wallet.executorFor(EP), module4337);
        assertEq(abi.encode(wallet.transport(module4337)), abi.encode(_aa()));
        assertEq(address(Transport4337(owner).entryPoint()), EP);
        assertEq(proxy.code.length, 0);
    }

    function _empty() private view {
        assertEq(wallet.signers().length, 0);
        assertEq(wallet.initialAuthority(), 0);
        assertEq(wallet.executorFor(EP), address(0));
        assertEq(wallet.updateNonce(), 0);
        assertEq(ep.getNonce(owner, 0), 0);
        assertEq(marker.hits(), 0);
        assertEq(paymaster.getDeposit(), 1 ether);
    }

    function testSponsoredSetupHashMatchesIndependentEthersVector() public {
        vm.chainId(31337);
        Signer[] memory list = new Signer[](2);
        list[0] = _ecdsa(owner);
        list[1] = Signer(sphincsVerifier, hex"111111111111111111111111111111111111111111111111111111111111111111111111");
        assertEq(address(delegate), 0xd0F732E9829c56119C03B456a6B85fd4B157AFE1);
        assertEq(
            delegate.sponsoredSetupHash(owner, list), 0x7db4495872e60b473550acc24bf3d485da5ce1121cbcd9b1a1cd995f932f0021
        );
    }

    function testZeroBalanceSponsoredDelegationAndFirstUserOp() public {
        Signer[] memory initial = _list(_ecdsa(other));
        bytes memory approval = _setupProof(initial);
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(initial, approval);
        op.signature = _sig(OTHER_KEY, digest);
        assertEq(owner.balance, 0);
        assertEq(owner.code.length, 0);
        vm.signAndAttachDelegation(address(delegate), OWNER_KEY);
        assertEq(_executionHash(op, _state(initial, 0)), digest);
        emit log_named_uint("Sponsored ECDSA UserOperationEvent.actualGasUsed", _receipt(op, true));
        assertEq(marker.lastCaller(), owner);
        assertEq(owner.balance, 0);
        assertLt(paymaster.getDeposit(), 1 ether);
        _initialized(initial);
        vm.prank(creator);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        wallet.initializeSponsored4337(initial, approval);
        vm.prank(owner);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        wallet.initialize4337(initial);
    }

    function testZeroBalanceSponsoredIndependentHybridKeys() public {
        PQ.Key memory pq = PQ.keygen(keccak256("incoming PQ"), 5);
        Signer[] memory initial = new Signer[](2);
        initial[0] = _ecdsa(other);
        initial[1] = Signer(sphincsVerifier, abi.encodePacked(pq.pkSeed, pq.pkRoot));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(initial, _setupProof(initial));
        op.signature = bytes.concat(_sig(OTHER_KEY, digest), _pack(PQ.sign(pq, digest, 0)));
        assertLe(abi.encode(op).length, 8192);
        vm.signAndAttachDelegation(address(delegate), OWNER_KEY);
        emit log_named_uint("Sponsored hybrid UserOperationEvent.actualGasUsed", _receipt(op, true));
        assertEq(marker.lastCaller(), owner);
        assertEq(owner.balance, 0);
        assertLt(paymaster.getDeposit(), 1 ether);
        _initialized(initial);
    }

    function testSponsorCannotSubstituteIncomingKeys() public {
        Signer[] memory incoming = _list(_ecdsa(other));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(incoming, _setupProof(_list(_ecdsa(owner))));
        op.signature = _sig(OTHER_KEY, digest);
        vm.signAndAttachDelegation(address(delegate), OWNER_KEY);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA13 EIP7702 sender init failed",
                abi.encodeWithSelector(Account7702.InvalidAuthorization.selector)
            )
        );
        _handle(op);
        _empty();
    }

    function testIncomingSignersMustApproveFirstActionUsingTransportDigest() public {
        Signer[] memory initial = _list(_ecdsa(other));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(initial, _setupProof(initial));
        vm.signAndAttachDelegation(address(delegate), OWNER_KEY);
        op.signature = _sig(OWNER_KEY, digest);
        _rejectSignature(op);
        op.signature = _sig(OTHER_KEY, ep.getUserOpHash(op));
        _rejectSignature(op);
        op.signature = _sig(OTHER_KEY, digest);
        op.callData = _app(abi.encodeCall(marker.fail, ()));
        _rejectSignature(op);
        op.callData = _mark();
        _receipt(op, true);
        _initialized(initial);
    }

    function _rejectSignature(PackedUserOperation memory op) private {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
        _empty();
    }

    function testSelfSetupOnlyOnceAndNewSignerCanRotateAndExecute() public {
        Signer[] memory initial = _list(_ecdsa(other));
        vm.signAndAttachDelegation(address(delegate), OWNER_KEY);
        vm.expectRevert(Account7702.NotInitializer.selector);
        wallet.initialize4337(initial);
        vm.prank(owner);
        vm.expectRevert(SignerLib.NoSigners.selector);
        wallet.initialize4337(new Signer[](0));
        _empty();
        vm.prank(owner, owner);
        wallet.initialize4337(initial);
        _initialized(initial);
        vm.prank(owner);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        wallet.initialize4337(initial);

        uint256 newKey = 0x777;
        Signer[] memory next = _list(_ecdsa(vm.addr(newKey)));
        bytes32 proofHash = wallet.keyProofHash(keccak256(abi.encode(next)), 0);
        bytes[] memory updates = _updates(abi.encodeCall(wallet.setSigners, (next, _proofs(_raw(newKey, proofHash)))));
        bytes memory sig = _sig(OTHER_KEY, _updateHash(wallet, updates, DEADLINE));
        wallet.execute(OPDATA, _signedData(updates, DEADLINE, sig));
        assertEq(wallet.authorityHash(), _state(next, 1));
        assertEq(wallet.initialAuthority(), _state(initial, 0));
        PackedUserOperation memory op = _op(owner, "", _mark());
        op.paymasterAndData = abi.encodePacked(address(paymaster), uint128(100_000), uint128(0));
        op.signature = _sig(newKey, _executionHash(op, _state(next, 1)));
        _receipt(op, true);
        assertEq(marker.lastCaller(), owner);
        assertEq(owner.balance, 0);
        assertEq(wallet.implementation(), address(delegate));
    }

    function _rejectSetup(Account7702 target) private {
        Signer[] memory initial = _list(_ecdsa(other));
        bytes memory authorization = _setupProof(initial);
        vm.prank(address(target));
        vm.expectRevert(Account7702.NotInitializer.selector);
        target.initialize4337(initial);
        vm.prank(creator);
        vm.expectRevert(Account7702.NotInitializer.selector);
        target.initializeSponsored4337(initial, authorization);
    }

    function testRejectImplementationProxyAndForwardingDelegate() public {
        _rejectSetup(delegate);
        _rejectSetup(Account7702(payable(address(new ERC1967Proxy(address(delegate), "")))));
        vm.signAndAttachDelegation(address(new WrongDelegate(address(delegate))), OWNER_KEY);
        _rejectSetup(wallet);
        _empty();
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        delegate.proxiableUUID();
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        delegate.checkSigners(_list(_ecdsa(other)));
    }

    function testSponsoredProofBindsChainEOADelegateAndOrderAndRequiresSenderCreator() public {
        Signer[] memory list = new Signer[](2);
        list[0] = _ecdsa(owner);
        list[1] = _ecdsa(other);
        bytes memory approval = _setupProof(list);
        bytes memory differentEOA = _raw(OWNER_KEY, delegate.sponsoredSetupHash(other, list));
        Account7702 alternative = Account7702(
            payable(_deployCode(
                    bytes.concat(vm.getCode("Account7702.sol:Account7702"), abi.encode(module4337)), bytes32(uint256(1))
                ))
        );
        bytes memory differentDelegate = _raw(OWNER_KEY, alternative.sponsoredSetupHash(owner, list));
        vm.signAndAttachDelegation(address(delegate), OWNER_KEY);
        vm.expectRevert(Account7702.NotInitializer.selector);
        wallet.initializeSponsored4337(list, approval);
        vm.startPrank(creator);
        vm.expectRevert(Account7702.InvalidAuthorization.selector);
        wallet.initializeSponsored4337(list, differentEOA);
        vm.expectRevert(Account7702.InvalidAuthorization.selector);
        wallet.initializeSponsored4337(list, differentDelegate);
        vm.expectRevert(Account7702.InvalidAuthorization.selector);
        wallet.initializeSponsored4337(list, "");
        uint256 chain = block.chainid;
        vm.chainId(chain + 1);
        vm.expectRevert(Account7702.InvalidAuthorization.selector);
        wallet.initializeSponsored4337(list, approval);
        vm.chainId(chain);
        (list[0], list[1]) = (list[1], list[0]);
        vm.expectRevert(Account7702.InvalidAuthorization.selector);
        wallet.initializeSponsored4337(list, approval);
        vm.stopPrank();
        _empty();
    }

    function testFixedFirstRouteRetainsCollisionRemovalAndReinstallationSemantics() public {
        vm.signAndAttachDelegation(address(delegate), OWNER_KEY);
        vm.prank(owner);
        wallet.initialize4337(_list(_ecdsa(other)));
        AccountModular.Transport memory route = _aa();
        bytes4[] memory selectors = new bytes4[](1);
        vm.startPrank(owner);
        for (uint256 i; i < route.selectors.length; ++i) {
            selectors[0] = route.selectors[i];
            assertEq(wallet.transportFor(selectors[0]), module4337);
            vm.expectRevert(abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, selectors[0]));
            wallet.installTransport(AccountModular.Transport(address(marker), selectors, address(0)));
        }
        selectors[0] = Account7702.initializeSponsored4337.selector;
        vm.expectRevert(abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, selectors[0]));
        wallet.installTransport(AccountModular.Transport(address(marker), selectors, address(0)));
        wallet.removeTransport(module4337);
        for (uint256 i; i < route.selectors.length; ++i) {
            assertEq(wallet.transportFor(route.selectors[i]), address(0));
        }
        assertEq(wallet.executorFor(EP), address(0));
        selectors[0] = Transport4337.entryPoint.selector;
        wallet.installTransport(AccountModular.Transport(module4337, selectors, address(0)));
        assertEq(address(Transport4337(owner).entryPoint()), EP);
        assertEq(wallet.transportFor(Transport4337.validateUserOp.selector), address(0));
        wallet.removeTransport(module4337);
        wallet.installTransport(route);
        vm.stopPrank();
        assertEq(wallet.updateNonce(), 4);
        assertEq(abi.encode(wallet.transport(module4337)), abi.encode(route));
        assertEq(wallet.executorFor(EP), module4337);
        assertEq(vm.load(owner, ERC1967Utils.IMPLEMENTATION_SLOT), 0);
    }

    function testMissingTransportRollsBackSelfSetupAndCanRetry() public {
        vm.signAndAttachDelegation(address(delegate), OWNER_KEY);
        Signer[] memory initial = _list(_ecdsa(other));
        bytes memory code = module4337.code;
        vm.etch(module4337, "");
        vm.prank(owner);
        vm.expectRevert(AccountModular.InvalidTransport.selector);
        wallet.initialize4337(initial);
        _empty();
        vm.etch(module4337, code);
        vm.prank(owner);
        wallet.initialize4337(initial);
        _initialized(initial);
    }

    function testDelegationWithStaleSlotCannotInitializeOrBecomeAProxy() public {
        vm.signAndAttachDelegation(address(delegate), OWNER_KEY);
        bytes32 stale = bytes32(uint256(uint160(address(delegate))));
        vm.store(owner, ERC1967Utils.IMPLEMENTATION_SLOT, stale);
        _rejectSetup(wallet);
        _empty();
        vm.store(owner, ERC1967Utils.IMPLEMENTATION_SLOT, 0);
        vm.prank(owner);
        wallet.initialize4337(_list(_ecdsa(other)));
        // Simulate storage left by a different delegation, even one pointing at this implementation.
        vm.store(owner, ERC1967Utils.IMPLEMENTATION_SLOT, stale);
        vm.prank(owner);
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        wallet.migrate(implementation, "");
        assertEq(wallet.updateNonce(), 0);
        assertEq(vm.load(owner, ERC1967Utils.IMPLEMENTATION_SLOT), stale);
    }

    function testProxyMigrationUnavailableForDirectSignedAndValidationUpdates() public {
        Signer[] memory initial = _list(_ecdsa(other));
        vm.signAndAttachDelegation(address(delegate), OWNER_KEY);
        vm.prank(owner);
        wallet.initialize4337(initial);
        vm.prank(owner);
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        wallet.migrate(implementation, "");
        bytes[] memory updates = _updates(_code(implementation, ""));
        bytes memory sig = _sig(OTHER_KEY, _updateHash(wallet, updates, DEADLINE));
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        wallet.execute(OPDATA, _signedData(updates, DEADLINE, sig));

        PackedUserOperation memory op = _op(owner, "", "");
        op.paymasterAndData = abi.encodePacked(address(paymaster), uint128(100_000), uint128(0));
        bytes memory change = _single(0, updates[0]);
        bytes32 digest = Transport4337(owner).validationUpdateHash(ep.getUserOpHash(op), change);
        op.signature = abi.encodePacked(bytes4("BL01"), uint32(change.length), change, _sig(OTHER_KEY, digest));
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(AccountAuth.InvalidImplementation.selector)
            )
        );
        _handle(op);
        assertEq(ep.getNonce(owner, 0), 0);
        _initialized(initial);
    }
}
