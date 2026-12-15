// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanAuth} from "../src/LeanAuth.sol";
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
            0x75649f2c0bfdd9195c0eb2f712f81a9c5fd5efc93cc975a890066b744aa6cc89
        );
        assertEq(address(issuer), 0x26C1c63F5372D3C7779dc7b9A90B39Fc81E8a927);
        assertEq(address(core), 0x5D5C03a456ed2ff35aE53A9Cc1C80017D9Be96eF);
        assertEq(address(issuer.ecdsaVerifier()), 0x0b6e9900eD9812F42D7939d77bB99B2381c7cEE2);
        assertEq(address(issuer.oneTime()), 0x204169b4D5Df8C559ffFae6f03d785b646177E97);
        assertEq(address(issuer.leanSphincsVerifier()), 0x32ca86725E98cDcfD02B6EA50A3D3b8322d809D3);
        assertEq(proxy, 0x5EED7fC1D46FAa51C667305270A55092FAa4119D);
        Signer[] memory pq = new Signer[](1);
        pq[0] = Signer(
            IERC7913SignatureVerifier(0x6b2d75503CE9eFFD23ae138264ae6432FAB0EA75),
            hex"111111111111111111111111111111111111111111111111111111111111111111111111"
        );
        assertEq(issuer.getAddress(pq), 0x818B4A267b47f897C0Aae37418F3be1461a89632);
        pq[0].verifier = issuer.leanSphincsVerifier();
        assertEq(issuer.getAddress(pq), 0x415191EE617BACe26bD4dc1C20D8AE41f51c78cB);
    }

    function testCreate2InputsAreExactlyProxyCoreAndInitialList() public {
        Signer[] memory list = _list(owner);
        bytes memory init = bytes.concat(
            vm.getCode("ERC1967Proxy.sol:ERC1967Proxy"),
            abi.encode(address(core), abi.encodeCall(Bootloader.setSigners, list))
        );
        assertEq(keccak256(init), 0x3a42fce5911d8f5a2d1ed6c54d42652d63b97f308cf0ef81010a8181a0fdf805);
        assertEq(proxy, vm.computeCreate2Address(0, keccak256(init), address(issuer)));
        assertNotEq(proxy, issuer.getAddress(_list(other)));
        assertNotEq(proxy, issuer.getAddress(_once(owner)));
        vm.etch(address(issuer.ecdsaVerifier()), "");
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
        bytes memory setup = _activate(initial);
        bytes memory signature = _approval(address(adapter), target, setup);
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
                bytes memory expected = bootCalls == 0
                    ? abi.encodeCall(Bootloader.setSigners, initial)
                    : abi.encodeCall(Bootloader.migrate, (address(adapter), target, setup, signature));
                assertEq(entry.data, expected);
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
        Signer[] memory list = _list(owner);
        address target = address(only4337);
        bytes memory setup = _activate(list);
        bytes memory signature = _approval(address(adapter4337), target, setup);
        address creator = address(ep.senderCreator());
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAccount(list, target, setup, signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAccount(list, target, setup, signature);
        vm.prank(creator);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapterFrames.createAccount(list, target, setup, signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        adapterFrames.createAccount(list, target, setup, signature);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(list, target, setup, signature);
        _empty();
    }

    function testProxyAuthenticatesSignerDestinationInitBytesChainAndRelay() public {
        Signer[] memory list = _list(owner);
        address target = address(only4337);
        bytes memory setup = _activate(list);
        bytes memory approval = _approval(address(this), target, setup);
        bytes memory wrongKey = _sig(OTHER_KEY, _installationHash(address(this), list, target, setup));
        bytes memory changedInit = bytes.concat(setup, hex"00");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(list, target, setup, wrongKey);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(list, address(dual), setup, approval);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(list, target, changedInit, approval);
        vm.prank(other);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(list, target, setup, approval);
        vm.chainId(block.chainid + 1);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(list, target, setup, approval);
        _empty();
    }

    function _rejectSetup(address target, bytes memory initData, bytes4 reason) private {
        Signer[] memory list = _list(owner);
        bytes memory approval = _approval(address(this), target, initData);
        vm.expectRevert(reason);
        issuer.createAndMigrate(list, target, initData, approval);
        _empty();
    }

    function testMissingWrongOrRevertingSetupRollsBackCreation() public {
        _rejectSetup(address(only4337), "", Bootloader.InvalidSetup.selector);
        _rejectSetup(address(only4337), _activate(_list(other)), AccountUpdates.InvalidSetup.selector);
        _rejectSetup(address(core), _activate(_list(owner)), LeanAuth.InvalidImplementation.selector);
        _rejectSetup(address(only4337), _keys(_list(owner)), AccountUpdates.Unauthorized.selector);
        _rejectSetup(address(only4337), _mark(), AccountUpdates.Unauthorized.selector);
        _direct(address(only4337));
    }

    function testOnlyFactoryCanDeliverSetupAndMigration() public {
        Signer[] memory initial = _list(owner);
        bytes memory initData = _activate(initial);
        bytes memory approval = _approval(address(this), address(only4337), initData);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.setSigners(initial);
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
        Signer[] memory list = _list(owner);
        address target = address(only4337);
        bytes memory setup = _activate(list);
        bytes memory approval = _approval(address(this), target, setup);
        bytes memory frames = _approval(address(adapterFrames), target, setup);
        bytes memory aa = _approval(address(adapter4337), target, setup);
        address creator = address(ep.senderCreator());
        assertEq(issuer.createAndMigrate(list, target, setup, approval), proxy);
        bytes32 original = account.initialAuthority();
        _signed(_single(1, _code(address(dual), "")), OWNER_KEY);
        vm.expectRevert(LeanAuth.AlreadyInitialized.selector);
        issuer.createAndMigrate(list, target, setup, approval);
        vm.prank(creator);
        vm.expectRevert(LeanAuth.AlreadyInitialized.selector);
        adapter4337.createAccount(list, target, setup, aa);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(LeanAuth.AlreadyInitialized.selector);
        adapterFrames.createAccount(list, target, setup, frames);
        vm.prank(proxy);
        vm.expectRevert(LeanAuth.AlreadyInitialized.selector);
        account.activate(keccak256(abi.encode(list)));
        assertEq(_target(), address(dual));
        assertEq(account.initialAuthority(), original);
        assertEq(account.updateNonce(), 2);
    }

    function testEntryPointRollsBackBadSetupAndBadSecondApproval() public {
        Signer[] memory list = _list(owner);
        bytes memory invalid = _activate(_list(other));
        bytes memory signature = _approval(address(adapter4337), address(only4337), invalid);
        bytes memory initCode = abi.encodePacked(
            address(adapter4337),
            abi.encodeCall(FactoryAdapter.createAccount, (list, address(only4337), invalid, signature))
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
