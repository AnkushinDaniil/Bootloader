// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Signer} from "../src/auth/Signer.sol";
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
        assertEq(address(issuer), 0x7B29F1a15203129B95b0aB025243580BB6456A60);
        assertEq(implementation, 0xa312A67B7d6e17945C81bc9F2178D4C2a474cC6E);
        assertEq(address(adapter4337), 0x52e094FfCE65CA77A7b1a967a104EE95046C21Aa);
        assertEq(address(adapterFrames), 0x075b40b199F6FE3378af76B81CCfC65b61F7aC07);
        assertEq(module4337, 0x4aE5F4Da53391415f0d7d0cc86774E603B39154b);
        assertEq(moduleFrames, 0x29475AAAe0bfEf6b05b26D48Cdafa63F03105F48);
        assertEq(address(claims), 0xA67c9E6074dCBa2064138E7F0fA954B5De0A1BFd);
        assertEq(address(core), 0xf9ced5BC4def704C276fb6B701188A1c9098881e);
        assertEq(address(ecdsaVerifier), 0x2d2ABc8a36110D6fF80C1574143A31350F831e73);
        assertEq(address(sphincsVerifier), 0xc926c2a8ca99dC037e3664e25018b3E6fe7c5A13);
        assertEq(proxy, 0xa357B7b4Ec7B8D416CD6161D7D459f6844702e76);
        Signer memory pq =
            Signer(sphincsVerifier, hex"111111111111111111111111111111111111111111111111111111111111111111111111");
        assertEq(issuer.getAddress(pq), 0x5379b5231871F55028b90C8317a2d9709924D076);
    }

    function testCreate2InputsAreExactlyProxyCoreAndInitialPair() public {
        Signer memory initial = _ecdsa(owner);
        bytes memory init = bytes.concat(
            vm.getCode("ERC1967Proxy.sol:ERC1967Proxy"),
            abi.encode(address(core), abi.encodeCall(Bootloader.initialize, initial))
        );
        assertEq(proxy, vm.computeCreate2Address(0, keccak256(init), address(issuer)));
        assertNotEq(proxy, issuer.getAddress(_ecdsa(other)));
        assertNotEq(proxy, issuer.getAddress(Signer(sphincsVerifier, abi.encodePacked(owner))));
        vm.etch(address(ecdsaVerifier), "");
        assertEq(issuer.getAddress(initial), proxy);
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
            abi.encodeCall(Bootloader.initialize, initial),
            abi.encodeCall(Bootloader.executeWithSignature, (address(adapter), calls, signature)),
            calls[0]
        ];
        vm.startStateDiffRecording();
        vm.prank(caller);
        address deployed = adapter.createAccount(initial, calls, signature);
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
        adapter4337.createAccount(initial, _migration(target, setup), signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAccount(initial, _migration(target, setup), signature);
        vm.prank(creator);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapterFrames.createAccount(initial, _migration(target, setup), signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        adapterFrames.createAccount(initial, _migration(target, setup), signature);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(initial, _migration(target, setup), signature);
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
        issuer.createAccount(initial, _migration(target, setup), "");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(initial, _migration(target, setup), wrongKey);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(initial, _migration(nextImplementation, setup), approval);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(initial, _migration(target, changedInit), approval);
        vm.prank(other);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(initial, _migration(target, setup), approval);
        vm.chainId(block.chainid + 1);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(initial, _migration(target, setup), approval);
        _empty();
    }

    function _rejectSetup(address target, bytes memory initData, bytes4 reason) private {
        Signer memory initial = _ecdsa(owner);
        bytes memory approval = _approval(address(this), target, initData);
        vm.expectRevert(reason);
        issuer.createAccount(initial, _migration(target, initData), approval);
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
        core.initialize(initial);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.setSigner(initial, "");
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
        assertEq(issuer.createAccount(initial, _migration(target, setup), approval), proxy);
        bytes32 original = account.initialAuthority();
        _signed(_single(1, _code(nextImplementation, "")), OWNER_KEY);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        issuer.createAccount(initial, _migration(target, setup), approval);
        bytes memory aa = _approval(address(adapter4337), target, setup);
        vm.prank(address(ep.senderCreator()));
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        adapter4337.createAccount(initial, _migration(target, setup), aa);
        bytes memory frames = _approval(address(adapterFrames), target, setup);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        adapterFrames.createAccount(initial, _migration(target, setup), frames);
        vm.prank(proxy);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        account.activate(keccak256(abi.encode(initial)), _one(_aa()));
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
            abi.encodeCall(FactoryAdapter.createAccount, (initial, _migration(implementation, invalid), signature))
        );
        PackedUserOperation memory bad = _op(proxy, initCode, _mark());
        bytes32 state = keccak256(abi.encode(implementation, uint256(1), initial));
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
