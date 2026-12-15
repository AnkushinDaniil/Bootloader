// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {AccountAuth} from "../src/AccountAuth.sol";
import {Signer} from "../src/Signer.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {AccountUpdates} from "../src/AccountUpdates.sol";
import {FactoryAdapter} from "../src/transports/FactoryAdapters.sol";
import {AccountSetup} from "./AccountSetup.sol";

contract DeploymentTest is AccountSetup {
    function _empty() private view {
        assertEq(proxy.code.length, 0);
        assertEq(vm.getNonce(proxy), 0);
        assertEq(_target(), address(0));
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(marker.hits(), 0);
    }

    function testFrozenFactoryAndSignerVectors() public view {
        // Independent ethers CREATE/CREATE2 calculation. The original fixture is pinned at 22cc120f.
        assertEq(
            keccak256(vm.getCode("BootloaderFactory.sol:BootloaderFactory")),
            0x550799b8b8ded897e8968b7a8dc0761b37107ec0037eeae528e4231b92c6ea82
        );
        assertEq(address(issuer), 0x125542Ddcc3dA94Bf59D76cf1184A12F50616cFb);
        assertEq(address(core), 0x7125Ba47975E096DD794582AD375598d95bF58E8);
        assertEq(address(ecdsaVerifier), 0x2d2ABc8a36110D6fF80C1574143A31350F831e73);
        assertEq(address(sphincsVerifier), 0xc926c2a8ca99dC037e3664e25018b3E6fe7c5A13);
        assertEq(proxy, 0x15F278142BF725A5586ba218f7B2c0fD9e6230b8);
        Signer memory pq = Signer(
            IERC7913SignatureVerifier(0x6b2d75503CE9eFFD23ae138264ae6432FAB0EA75),
            hex"111111111111111111111111111111111111111111111111111111111111111111111111"
        );
        assertEq(issuer.getAddress(pq), 0x3CD11cAefB9bA10256E1961d6bd51e89F231D9D1);
        pq.verifier = sphincsVerifier;
        assertEq(issuer.getAddress(pq), 0xcCDa5a90Caade400713105500A5Ae89acbe0C0d3);
    }

    function testCreate2InputsAreExactlyProxyCoreAndInitialPair() public {
        Signer memory initial = _ecdsa(owner);
        bytes memory init = bytes.concat(
            vm.getCode("ERC1967Proxy.sol:ERC1967Proxy"),
            abi.encode(address(core), abi.encodeCall(Bootloader.setSigner, initial))
        );
        assertEq(keccak256(init), 0xb544a8656af1d4416bca5f5e7855c2ceae6bb17d16cb1420fba51e494198cbdb);
        assertEq(proxy, vm.computeCreate2Address(0, keccak256(init), address(issuer)));
        assertNotEq(proxy, issuer.getAddress(_ecdsa(other)));
        assertNotEq(proxy, issuer.getAddress(Signer(sphincsVerifier, abi.encodePacked(owner))));
        vm.etch(address(ecdsaVerifier), "");
        assertEq(issuer.getAddress(initial), proxy);
    }

    function testOnlyIssuerCreatesAndOnlySenderStorageChangesOnBothRoutes() public {
        uint256 before = vm.snapshotState();
        _traceInstallation(adapter4337, address(ep.senderCreator()), address(only4337));
        assertTrue(vm.revertToState(before));
        _traceInstallation(adapterFrames, FRAME_CALLER, address(onlyFrames));
    }

    function _traceInstallation(FactoryAdapter adapter, address caller, address target) private {
        Signer memory initial = _ecdsa(owner);
        bytes memory setup = _activate(initial);
        bytes memory signature = _approval(address(adapter), target, setup);
        bytes memory setupCall = abi.encodeCall(Bootloader.setSigner, initial);
        bytes memory migrateCall = abi.encodeCall(Bootloader.migrate, (address(adapter), target, setup, signature));
        vm.startStateDiffRecording();
        vm.prank(caller);
        address deployed = adapter.createAccount(initial, target, setup, signature);
        VmSafe.AccountAccess[] memory trace = vm.stopAndReturnStateDiff();
        assertEq(deployed, proxy);
        uint256 creations;
        uint256 bootCalls;
        for (uint256 i; i < trace.length; ++i) {
            VmSafe.AccountAccess memory entry = trace[i];
            if (entry.kind == VmSafe.AccountAccessKind.DelegateCall && entry.account == address(core)) {
                assertEq(entry.data, bootCalls == 0 ? setupCall : migrateCall);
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
        assertEq(bootCalls, 2);
    }

    function testAdaptersAreRestrictedAndCannotSubstituteForEachOther() public {
        Signer memory initial = _ecdsa(owner);
        address target = address(only4337);
        bytes memory setup = _activate(initial);
        bytes memory signature = _approval(address(adapter4337), target, setup);
        address creator = address(ep.senderCreator());
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAccount(initial, target, setup, signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAccount(initial, target, setup, signature);
        vm.prank(creator);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapterFrames.createAccount(initial, target, setup, signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        adapterFrames.createAccount(initial, target, setup, signature);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(initial, target, setup, signature);
        _empty();
    }

    function testProxyAuthenticatesSignerDestinationInitBytesChainAndRelay() public {
        Signer memory initial = _ecdsa(owner);
        address target = address(only4337);
        bytes memory setup = _activate(initial);
        bytes memory approval = _approval(address(this), target, setup);
        bytes memory wrongKey = _sig(OTHER_KEY, _installationHash(address(this), initial, target, setup));
        bytes memory changedInit = bytes.concat(setup, hex"00");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(initial, target, setup, "");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(initial, target, setup, wrongKey);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(initial, address(dual), setup, approval);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(initial, target, changedInit, approval);
        vm.prank(other);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(initial, target, setup, approval);
        vm.chainId(block.chainid + 1);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(initial, target, setup, approval);
        _empty();
    }

    function _rejectSetup(address target, bytes memory initData, bytes4 reason) private {
        Signer memory initial = _ecdsa(owner);
        bytes memory approval = _approval(address(this), target, initData);
        vm.expectRevert(reason);
        issuer.createAndMigrate(initial, target, initData, approval);
        _empty();
    }

    function testMissingWrongOrRevertingSetupRollsBackCreation() public {
        _rejectSetup(address(only4337), "", Bootloader.InvalidSetup.selector);
        _rejectSetup(address(only4337), _activate(_ecdsa(other)), AccountUpdates.InvalidSetup.selector);
        _rejectSetup(address(core), _activate(_ecdsa(owner)), AccountAuth.InvalidImplementation.selector);
        _rejectSetup(address(only4337), _keys(_ecdsa(owner)), AccountUpdates.Unauthorized.selector);
        _rejectSetup(address(only4337), _mark(), AccountUpdates.Unauthorized.selector);
        _direct(address(only4337));
    }

    function testOnlyFactoryCanDeliverSetupAndMigration() public {
        Signer memory initial = _ecdsa(owner);
        bytes memory initData = _activate(initial);
        bytes memory approval = _approval(address(this), address(only4337), initData);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.setSigner(initial);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.migrate(address(this), address(only4337), initData, approval);
        _empty();
    }

    function testInstalledCodeIsIndependentOfTheBootloader() public {
        _direct(address(only4337));
        vm.etch(address(core), "");
        _receipt(_update(_single(1, _code(address(dual), "")), "", OWNER_KEY), true);
        _signed(_single(2, _code(address(onlyFrames), "")), OWNER_KEY);
        assertEq(_target(), address(onlyFrames));
        assertEq(account.updateNonce(), 3);
    }

    function testNeitherReplayNorNewSetupResetsAnExistingAccount() public {
        Signer memory initial = _ecdsa(owner);
        address target = address(only4337);
        bytes memory setup = _activate(initial);
        bytes memory approval = _approval(address(this), target, setup);
        assertEq(issuer.createAndMigrate(initial, target, setup, approval), proxy);
        bytes32 original = account.initialAuthority();
        _signed(_single(1, _code(address(dual), "")), OWNER_KEY);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        issuer.createAndMigrate(initial, target, setup, approval);
        bytes memory aa = _approval(address(adapter4337), target, setup);
        vm.prank(address(ep.senderCreator()));
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        adapter4337.createAccount(initial, target, setup, aa);
        bytes memory frames = _approval(address(adapterFrames), target, setup);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        adapterFrames.createAccount(initial, target, setup, frames);
        vm.prank(proxy);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        account.activate(keccak256(abi.encode(initial)));
        assertEq(_target(), address(dual));
        assertEq(account.initialAuthority(), original);
        assertEq(account.updateNonce(), 2);
    }

    function testEntryPointRollsBackBadSetupAndBadSecondApproval() public {
        Signer memory initial = _ecdsa(owner);
        bytes memory invalid = _activate(_ecdsa(other));
        bytes memory signature = _approval(address(adapter4337), address(only4337), invalid);
        bytes memory initCode = abi.encodePacked(
            address(adapter4337),
            abi.encodeCall(FactoryAdapter.createAccount, (initial, address(only4337), invalid, signature))
        );
        PackedUserOperation memory bad = _op(proxy, initCode, _mark());
        bytes32 state = keccak256(abi.encode(address(only4337), uint256(1), initial));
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
