// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanAuth} from "../../src/LeanAuth.sol";
import {Signer} from "../../src/Signer.sol";
import {CanonicalBootloader} from "../../src/core/CanonicalBootloader.sol";
import {AccountUpdates} from "../../src/core/AccountUpdates.sol";
import {FactoryAdapter} from "../../src/transports/FactoryAdapters.sol";
import {PrototypeSetup} from "./PrototypeSetup.sol";

contract CanonicalDeploymentTest is PrototypeSetup {
    function _empty() private view {
        assertEq(proxy.code.length, 0);
        assertEq(vm.getNonce(proxy), 0);
        assertEq(_target(), address(0));
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(marker.hits(), 0);
    }

    function testFrozenCanonicalVectorAndChangeFromIntegratedBuild() public view {
        // Independent ethers CREATE/CREATE2 calculation. The baseline vector remains in Identity.t.sol.
        assertEq(
            keccak256(vm.getCode("CanonicalDeployer.sol:CanonicalDeployer")),
            0x4ac035d58e660c26120af6d618f623f874bae851b36cb05664351721d7bbc590
        );
        assertEq(address(issuer), 0xf575d47b0E39b97379d8d325542bE410B06254Cf);
        assertEq(address(core), 0xC5bA6daDB45e66C1B26A8fF79fec0570A5B3753D);
        assertEq(address(core.ecdsaVerifier()), 0x633237E1442f77324572b5fF210659334Bf99f27);
        assertEq(address(core.oneTime()), 0xa5C459AEff18b33096054094ff5fEb61eD87d377);
        assertEq(address(core.leanSphincsVerifier()), 0x48d535FFDB8fF9d1Bb45b1283F3528483CeB3516);
        assertEq(proxy, 0xe8017a0d81939c174FfC7793F79e4a05B63Ffa55);
        Signer[] memory pq = new Signer[](1);
        pq[0] = Signer(
            IERC7913SignatureVerifier(0x6b2d75503CE9eFFD23ae138264ae6432FAB0EA75),
            hex"111111111111111111111111111111111111111111111111111111111111111111111111"
        );
        assertEq(issuer.getAddress(pq), 0x3511B26166FBBc58cB8E49F2ee8899147CC52971);
        pq[0].verifier = core.leanSphincsVerifier();
        assertEq(issuer.getAddress(pq), 0x5429C416C4130516FF37b325518af49BBD7Fa7a6);
    }

    function testCreate2InputsAreExactlyProxyCoreAndInitialList() public {
        Signer[] memory list = _list(owner);
        bytes memory init = bytes.concat(
            vm.getCode("ERC1967Proxy.sol:ERC1967Proxy"),
            abi.encode(address(core), abi.encodeCall(CanonicalBootloader.initialize, list))
        );
        assertEq(proxy, vm.computeCreate2Address(0, keccak256(init), address(issuer)));
        assertNotEq(proxy, issuer.getAddress(_list(other)));
        assertNotEq(proxy, issuer.getAddress(_once(owner)));
        vm.etch(address(core.ecdsaVerifier()), "");
        assertEq(issuer.getAddress(list), proxy);
    }

    function testOnlyIssuerCreatesAndOnlySenderStorageChangesOnBothRoutes() public {
        uint256 before = vm.snapshotState();
        _traceInstallation(adapter4337, address(ep.senderCreator()), address(only4337));
        assertTrue(vm.revertToState(before));
        _traceInstallation(adapterFrames, FRAME_CALLER, address(onlyFrames));
    }

    function _traceInstallation(FactoryAdapter adapter, address caller, address target) private {
        Signer[] memory initial = _list(owner);
        bytes memory setup = _setup(target);
        bytes memory signature = _approval(address(adapter), setup);
        vm.startStateDiffRecording();
        vm.prank(caller);
        address deployed = adapter.createAccount(initial, setup, signature);
        VmSafe.AccountAccess[] memory trace = vm.stopAndReturnStateDiff();
        assertEq(deployed, proxy);
        uint256 creations;
        for (uint256 i; i < trace.length; ++i) {
            VmSafe.AccountAccess memory entry = trace[i];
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
    }

    function testAdaptersAreRestrictedAndCannotSubstituteForEachOther() public {
        Signer[] memory list = _list(owner);
        bytes memory setup = _setup(address(only4337));
        bytes memory signature = _approval(address(adapter4337), setup);
        address creator = address(ep.senderCreator());
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAccount(list, setup, signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAccount(list, setup, signature);
        vm.prank(creator);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapterFrames.createAccount(list, setup, signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        adapterFrames.createAccount(list, setup, signature);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        issuer.createAndMigrate(list, setup, signature);
        _empty();
    }

    function testProxyAuthenticatesSignerDestinationInitBytesChainAndRelay() public {
        Signer[] memory list = _list(owner);
        bytes memory setup = _setup(address(only4337));
        bytes memory approval = _approval(address(this), setup);
        bytes memory wrongKey = _sig(OTHER_KEY, _installationHash(address(this), list, setup));
        bytes memory changedDestination = _setup(address(dual));
        bytes memory changedInit = _single(0, _code(address(only4337), bytes.concat(_activate(list), hex"00")));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        issuer.createAndMigrate(list, setup, wrongKey);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        issuer.createAndMigrate(list, changedDestination, approval);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        issuer.createAndMigrate(list, changedInit, approval);
        vm.prank(other);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        issuer.createAndMigrate(list, setup, approval);
        vm.chainId(block.chainid + 1);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        issuer.createAndMigrate(list, setup, approval);
        _empty();
    }

    function _rejectSetup(bytes memory setup, bytes4 reason) private {
        Signer[] memory list = _list(owner);
        bytes memory signed = _approval(address(this), setup);
        vm.expectRevert(reason);
        issuer.createAndMigrate(list, setup, signed);
        _empty();
    }

    function testMissingWrongOrRevertingSetupRollsBackCreation() public {
        _rejectSetup(_single(0, _code(address(only4337), "")), AccountUpdates.InvalidSetup.selector);
        _rejectSetup(
            _single(0, _code(address(only4337), _activate(_list(other)))), AccountUpdates.InvalidSetup.selector
        );
        _rejectSetup(
            _single(0, abi.encodeCall(AccountUpdates.updateSigners, _list(owner))), AccountUpdates.InvalidSetup.selector
        );
        _rejectSetup(_single(0, _code(address(core), "")), AccountUpdates.InvalidImplementation.selector);
        _rejectSetup(_single(1, _code(address(dual), "")), AccountUpdates.BadNonce.selector);
        _rejectSetup(_mark(), AccountUpdates.InvalidUpdates.selector);
        _direct(address(only4337));
    }

    function testNeitherReplayNorNewSetupResetsAnExistingAccount() public {
        Signer[] memory list = _list(owner);
        bytes memory setup = _setup(address(only4337));
        bytes memory approval = _approval(address(this), setup);
        bytes memory frames = _approval(address(adapterFrames), setup);
        bytes memory aa = _approval(address(adapter4337), setup);
        address creator = address(ep.senderCreator());
        assertEq(issuer.createAndMigrate(list, setup, approval), proxy);
        bytes32 original = account.initialAuthority();
        _signed(_single(1, _code(address(dual), "")), OWNER_KEY);
        vm.expectRevert(LeanAuth.AlreadyInitialized.selector);
        issuer.createAndMigrate(list, setup, approval);
        vm.prank(creator);
        vm.expectRevert(LeanAuth.AlreadyInitialized.selector);
        adapter4337.createAccount(list, setup, aa);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(LeanAuth.AlreadyInitialized.selector);
        adapterFrames.createAccount(list, setup, frames);
        vm.prank(proxy);
        vm.expectRevert(LeanAuth.AlreadyInitialized.selector);
        account.activate(keccak256(abi.encode(list)));
        assertEq(_target(), address(dual));
        assertEq(account.initialAuthority(), original);
        assertEq(account.updateNonce(), 2);
    }

    function testEntryPointRollsBackBadSetupAndBadSecondApproval() public {
        Signer[] memory list = _list(owner);
        bytes memory invalid = _single(0, _code(address(only4337), _activate(_list(other))));
        bytes memory signature = _approval(address(adapter4337), invalid);
        bytes memory initCode = abi.encodePacked(
            address(adapter4337), abi.encodeCall(FactoryAdapter.createAccount, (list, invalid, signature))
        );
        PackedUserOperation memory bad = _op(proxy, initCode, _mark());
        bytes32 state = keccak256(abi.encode(address(only4337), uint256(1), list));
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
        _signed(_single(1, _code(address(dual), "")), OWNER_KEY);
        // v0.9 skips initCode for a deployed sender. Its current authority still has to sign.
        first.nonce = 1;
        bytes32 oldState = account.initialAuthority();
        first.signature = _sig(OWNER_KEY, _executionHash(first, oldState));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(first);
        assertEq(_target(), address(dual));
        assertEq(account.updateNonce(), 2);
        assertEq(ep.getNonce(proxy, 0), 1);
        assertEq(marker.hits(), 1);
    }
}
