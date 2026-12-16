// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Signer, SignerLib} from "../src/auth/Signer.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {TransportFrames} from "../src/examples/transports/frames/TransportFrames.sol";
import {FactoryAdapter} from "../src/examples/transports/FactoryAdapters.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract DeploymentTest is AccountSetup {
    function _empty() private view {
        assertEq(proxy.code.length, 0);
        assertEq(vm.getNonce(proxy), 0);
        assertEq(_target(), address(0));
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(marker.hits(), 0);
    }

    function testDeterministicDeploymentVectors() public view {
        // Independently computed with ethers for src/examples/vectors.json.
        assertEq(address(issuer), 0xF25D93bF4Af132a5337255FB34Df576e9C90b7a5);
        assertEq(implementation, 0xD3e09A01871F33e0AAA355198AE26A7f6bc49fc9);
        assertEq(address(adapter4337), 0xc3Cafd7740143371C0a8E94Aa774E6B3EF642172);
        assertEq(address(adapterFrames), 0x2730b8Af767Fe818012c565b3866326500c80Ace);
        assertEq(module4337, 0x9242697c19dFAFa8035E491f23A534bc27e0834E);
        assertEq(moduleFrames, 0x8E41a0e3A4038B5b03C57300b6c1BecfF2C57d67);
        assertEq(address(claims), 0x9c49331b1c3F7A71080dBcbBf054e1010C734A7f);
        assertEq(address(core), 0xA298e062e67757798b03500508897322B3Dd8F9F);
        assertEq(address(ecdsaVerifier), 0x2d2ABc8a36110D6fF80C1574143A31350F831e73);
        assertEq(address(sphincsVerifier), 0xc926c2a8ca99dC037e3664e25018b3E6fe7c5A13);
        assertEq(proxy, 0x927b911455771206e984C52CafcEE60d2A826fbA);
        Signer memory pq =
            Signer(sphincsVerifier, hex"111111111111111111111111111111111111111111111111111111111111111111111111");
        assertEq(issuer.getAddress(_list(pq)), 0x7479A60Dc4F0Fa146dC38d409c7C11760a03bb31);
        Signer[] memory hybrid = new Signer[](2);
        hybrid[0] = _ecdsa(owner);
        hybrid[1] = pq;
        assertEq(issuer.getAddress(hybrid), 0x50A74eC1944E9F87C2C1d5275C2422D758A21d4F);
        (hybrid[0], hybrid[1]) = (hybrid[1], hybrid[0]);
        assertEq(issuer.getAddress(hybrid), 0x2C15AC2be061cC7269463FB4d498bF2973Aa6Af5);
    }

    function testCreate2InputsAreExactlyProxyCoreAndInitialList() public {
        Signer memory initial = _ecdsa(owner);
        bytes memory init = bytes.concat(
            vm.getCode("ERC1967Proxy.sol:ERC1967Proxy"),
            abi.encode(address(core), abi.encodeCall(Bootloader.initializeBootloader, _list(initial)))
        );
        assertEq(proxy, vm.computeCreate2Address(0, keccak256(init), address(issuer)));
        assertNotEq(proxy, issuer.getAddress(_list(_ecdsa(other))));
        assertNotEq(proxy, issuer.getAddress(_list(Signer(sphincsVerifier, abi.encodePacked(owner)))));
        vm.etch(address(ecdsaVerifier), "");
        vm.expectRevert(abi.encodeWithSelector(SignerLib.NotAVerifier.selector, ecdsaVerifier));
        issuer.getAddress(_list(initial));
    }

    function testOnlyIssuerCreatesAndOnlySenderStorageChangesOnBothRoutes() public {
        uint256 before = vm.snapshotState();
        _traceInstallation(adapter4337, address(ep.senderCreator()), _setup(_one(_aa())));
        assertTrue(vm.revertToState(before));
        _traceInstallation(adapterFrames, FRAME_CALLER, _setup(_one(_frames())));
    }

    function _traceInstallation(FactoryAdapter adapter, address caller, bytes memory setup) private {
        Signer memory initial = _ecdsa(owner);
        address target = implementation;
        bytes memory signature = _approval(address(adapter), target, setup);
        bytes[] memory calls = _migration(target, setup);
        bytes[3] memory expected = [
            abi.encodeCall(Bootloader.initializeBootloader, _list(initial)),
            abi.encodeCall(Bootloader.executeWithSignature, (address(adapter), calls, signature)),
            calls[0]
        ];
        vm.startStateDiffRecording();
        vm.prank(caller);
        address deployed = adapter.createAccount(_list(initial), calls, signature);
        VmSafe.AccountAccess[] memory trace = vm.stopAndReturnStateDiff();
        assertEq(deployed, proxy);
        uint256 creations;
        uint256 bootCalls;
        for (uint256 i; i < trace.length; ++i) {
            VmSafe.AccountAccess memory entry = trace[i];
            if (entry.kind == VmSafe.AccountAccessKind.DelegateCall && entry.account == address(core)) {
                assertEq(entry.data, expected[bootCalls]);
                ++bootCalls;
            }
            if (entry.kind == VmSafe.AccountAccessKind.Create) {
                assertEq(entry.accessor, address(issuer));
                assertEq(entry.account, proxy);
                ++creations;
            }
            for (uint256 j; j < entry.storageAccesses.length; ++j) {
                assertEq(entry.storageAccesses[j].account, proxy);
            }
        }
        assertEq(creations, 1);
        assertEq(bootCalls, expected.length);
    }

    function testAdaptersAreRestrictedAndCannotSubstituteForEachOther() public {
        Signer memory initial = _ecdsa(owner);
        address target = implementation;
        bytes memory setup = _activate(initial);
        bytes memory signature = _approval(address(adapter4337), target, setup);
        address creator = address(ep.senderCreator());
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAccount(_list(initial), _migration(target, setup), signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAccount(_list(initial), _migration(target, setup), signature);
        vm.prank(creator);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapterFrames.createAccount(_list(initial), _migration(target, setup), signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        adapterFrames.createAccount(_list(initial), _migration(target, setup), signature);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), _migration(target, setup), signature);
        _empty();
    }

    function testProxyAuthenticatesSignerDestinationInitBytesChainAndRelay() public {
        Signer memory initial = _ecdsa(owner);
        address target = implementation;
        bytes memory setup = _activate(initial);
        bytes memory approval = _approval(address(this), target, setup);
        bytes memory wrongKey = _sig(OTHER_KEY, _installationHash(address(this), initial, target, setup));
        bytes memory changedInit = bytes.concat(setup, hex"00");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), _migration(target, setup), "");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), _migration(target, setup), wrongKey);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), _migration(nextImplementation, setup), approval);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), _migration(target, changedInit), approval);
        vm.prank(other);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), _migration(target, setup), approval);
        vm.chainId(block.chainid + 1);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), _migration(target, setup), approval);
        _empty();
    }

    function _rejectSetup(address target, bytes memory initData, bytes4 reason) private {
        Signer memory initial = _ecdsa(owner);
        bytes memory approval = _approval(address(this), target, initData);
        vm.expectRevert(reason);
        issuer.createAccount(_list(initial), _migration(target, initData), approval);
        _empty();
    }

    function testMissingWrongOrRevertingSetupRollsBackCreation() public {
        _rejectSetup(implementation, "", Bootloader.InvalidSetup.selector);
        _rejectSetup(implementation, _activate(_ecdsa(other)), AccountUpdates.InvalidSetup.selector);
        _rejectSetup(address(core), _activate(_ecdsa(owner)), AccountAuth.InvalidImplementation.selector);
        _rejectSetup(implementation, _keys(_ecdsa(owner)), AccountUpdates.Unauthorized.selector);
        _rejectSetup(implementation, _mark(), AccountUpdates.Unauthorized.selector);
        _direct(_aa());
    }

    function testImplementationItselfCannotBeInitializedOrUsedForExecution() public {
        Signer memory initial = _ecdsa(owner);
        bytes memory initData = _activate(initial);
        bytes memory approval = _approval(address(this), implementation, initData);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.initializeBootloader(_list(initial));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.setSigners(_list(initial), _proofs(""));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.migrate(implementation, initData);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.executeWithSignature(address(this), _migration(implementation, initData), approval);
        _empty();
    }

    function testInstalledCodeIsIndependentOfTheBootloader() public {
        _direct(_aa());
        vm.etch(address(core), "");
        _receipt(_update(_single(1, _code(nextImplementation, "")), "", OWNER_KEY), true);
        _manage(_install(_frames()));
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), moduleFrames);
        assertEq(_target(), nextImplementation);
        assertEq(account.updateNonce(), 3);
    }

    function testNeitherReplayNorNewSetupResetsAnExistingAccount() public {
        Signer memory initial = _ecdsa(owner);
        address target = implementation;
        bytes memory setup = _activate(initial);
        bytes memory approval = _approval(address(this), target, setup);
        assertEq(issuer.createAccount(_list(initial), _migration(target, setup), approval), proxy);
        bytes32 original = account.initialAuthority();
        _signed(_single(1, _code(nextImplementation, "")), OWNER_KEY);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        issuer.createAccount(_list(initial), _migration(target, setup), approval);
        bytes memory aa = _approval(address(adapter4337), target, setup);
        vm.prank(address(ep.senderCreator()));
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        adapter4337.createAccount(_list(initial), _migration(target, setup), aa);
        bytes memory frames = _approval(address(adapterFrames), target, setup);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        adapterFrames.createAccount(_list(initial), _migration(target, setup), frames);
        vm.prank(proxy);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        account.activate(keccak256(abi.encode(_list(initial))), _one(_aa()));
        assertEq(_target(), nextImplementation);
        assertEq(account.initialAuthority(), original);
        assertEq(account.updateNonce(), 2);
    }

    function testEntryPointRollsBackBadSetupAndBadSecondApproval() public {
        Signer memory initial = _ecdsa(owner);
        bytes memory invalid = _activate(_ecdsa(other));
        bytes memory signature = _approval(address(adapter4337), implementation, invalid);
        bytes memory initCode = abi.encodePacked(
            address(adapter4337),
            abi.encodeCall(
                FactoryAdapter.createAccount, (_list(initial), _migration(implementation, invalid), signature)
            )
        );
        PackedUserOperation memory bad = _op(proxy, initCode, _mark());
        bytes32 state = keccak256(abi.encode(implementation, uint256(1), _list(initial)));
        bad.signature = _sig(OWNER_KEY, _executionHash(bad, state));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA13 initCode failed or OOG"));
        _handle(bad);
        _empty();
        bad = _firstOp();
        bad.signature = _sig(OTHER_KEY, _executionHash(bad, state));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(bad);
        _empty();
    }

    function testInitCodeCannotBeUsedToResetWithFreshUserOpNonce() public {
        PackedUserOperation memory first = _firstOp();
        _receipt(first, true);
        _signed(_single(1, _code(nextImplementation, "")), OWNER_KEY);
        // v0.9 skips initCode for a deployed sender. Its current authority still has to sign.
        first.nonce = 1;
        bytes32 oldState = account.initialAuthority();
        first.signature = _sig(OWNER_KEY, _executionHash(first, oldState));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(first);
        assertEq(_target(), nextImplementation);
        assertEq(account.updateNonce(), 2);
        assertEq(ep.getNonce(proxy, 0), 1);
        assertEq(marker.hits(), 1);
    }
}
