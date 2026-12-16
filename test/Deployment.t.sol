// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincsSigner as PQ} from "lean/test/utils/LeanSphincsSigner.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Signer, SignerLib} from "../src/auth/Signer.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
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
        assertEq(address(issuer), 0x0CB2B5E42045CBce0f5618BD744472cFF02E7cB0);
        assertEq(implementation, 0x839415DA08509B18431469258B3f3D19996bfCa4);
        assertEq(address(adapter4337), 0xc1AB403d60DbE6a1c3dAb716d235b512a2542E8E);
        assertEq(address(adapterFrames), 0xB2F085F40840f1f9d868bE5eBD1726F41a51DF90);
        assertEq(module4337, 0x0e06Bc01CD98Ac3247deD803bb1de3196B5df770);
        assertEq(module7710, 0x5766Ca2C9993E739c8D6d54e586125E83B76A76e);
        assertEq(moduleFrames, 0xC5205bFb6c343ef14B07fBF0e2ede1FeEda95D7d);
        assertEq(address(claims), 0xa0132a1365B4EA579b33940e3B1fD89e0fcc9ec6);
        assertEq(address(core), 0x6cA9F754cce4ABB86c568eb284Ad5b408fAb2867);
        assertEq(address(ecdsaVerifier), 0x4A08faFE55e9Db51c0e27e03A2E514a21018649d);
        assertEq(address(sphincsVerifier), 0x9264a5A7C2BE6E1619CD8c8cA69408f38a24df2D);
        assertEq(proxy, 0x3f21F059aD952682A013037D32a5d6c784384646);
        Signer memory pq =
            Signer(sphincsVerifier, hex"111111111111111111111111111111111111111111111111111111111111111111111111");
        assertEq(issuer.getAddress(_list(pq), 0), 0x9dDa0a6D3c4a7b30E0886F3e347aBD5AdC81555b);
        Signer[] memory hybrid = new Signer[](2);
        hybrid[0] = _ecdsa(owner);
        hybrid[1] = pq;
        assertEq(issuer.getAddress(hybrid, 0), 0x8Ba5385D77Da9A46dFB09C7A4506b69c8A62eFfB);
        (hybrid[0], hybrid[1]) = (hybrid[1], hybrid[0]);
        assertEq(issuer.getAddress(hybrid, 0), 0xb5E2F1B90C032cd55Bed47eFcDf1fd260020eA9F);
    }

    function testSaltNonceDeploysDistinctAccountsAtUpdateNonceZero() public {
        Signer[] memory initial = _list(_ecdsa(owner));
        bytes memory init =
            bytes.concat(vm.getCode("ERC1967Proxy.sol:ERC1967Proxy"), abi.encode(address(core), bytes("")));
        address otherNonce =
            vm.computeCreate2Address(keccak256(abi.encode(initial, uint256(7))), keccak256(init), address(issuer));
        assertEq(issuer.getAddress(initial, 7), otherNonce);
        assertNotEq(otherNonce, proxy);
        assertEq(issuer.create(initial, 7), otherNonce);
        assertEq(issuer.create(initial, 0), proxy);
        Bootloader deployed = Bootloader(otherNonce);
        assertEq(abi.encode(deployed.signers()), abi.encode(initial));
        assertEq(deployed.updateNonce(), 0);
    }

    function testSaltNonceWorksForSignedFirstUse() public {
        Signer[] memory initial = _list(_ecdsa(owner));
        address predicted = issuer.getAddress(initial, 5);
        bytes memory setup = _setup(_one(_aa()));
        bytes[] memory calls = _migration(implementation, setup);
        bytes memory approval = _sig(OWNER_KEY, _bootHash(predicted, address(this), initial, 0, calls));
        assertEq(issuer.createAccount(initial, 5, calls, approval), predicted);
        assertEq(AccountModular(payable(predicted)).implementation(), implementation);
        assertEq(AccountModular(payable(predicted)).updateNonce(), 1);
    }

    function testCreate2UsesConstantProxyCodeAndCommittedSalt() public {
        Signer memory initial = _ecdsa(owner);
        bytes memory init =
            bytes.concat(vm.getCode("ERC1967Proxy.sol:ERC1967Proxy"), abi.encode(address(core), bytes("")));
        assertEq(
            proxy,
            vm.computeCreate2Address(
                keccak256(abi.encode(_list(initial), uint256(0))), keccak256(init), address(issuer)
            )
        );
        assertNotEq(proxy, issuer.getAddress(_list(_ecdsa(other)), 0));
        assertNotEq(proxy, issuer.getAddress(_list(Signer(sphincsVerifier, abi.encodePacked(owner))), 0));
        vm.etch(address(ecdsaVerifier), "");
        vm.expectRevert(abi.encodeWithSelector(SignerLib.NotAVerifier.selector, ecdsaVerifier));
        issuer.getAddress(_list(initial), 0);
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
            abi.encodeCall(Bootloader.initializeProxy, (_list(initial), 0)),
            abi.encodeCall(Bootloader.execute, (OPDATA, _bootData(address(adapter), calls, signature))),
            calls[0]
        ];
        vm.startStateDiffRecording();
        vm.prank(caller);
        address deployed = adapter.createAccount(_list(initial), 0, calls, signature);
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

    function _rejectList(Signer[] memory list, bytes memory reason) private {
        bytes[] memory calls = new bytes[](0);
        vm.expectRevert(reason);
        issuer.getAddress(list, 7);
        vm.expectRevert(reason);
        issuer.create(list, 7);
        vm.expectRevert(reason);
        issuer.createAccount(list, 7, calls, "");
        vm.expectRevert(reason);
        issuer.createAndMigrateWithSig(list, 7, implementation, "", DEADLINE, "");
        vm.expectRevert(reason);
        issuer.createAndMigrateWithClaim(list, 7, implementation, "", DEADLINE);
        vm.prank(address(ep.senderCreator()));
        vm.expectRevert(reason);
        adapter4337.createAccount(list, 7, calls, "");
        vm.prank(FRAME_CALLER);
        vm.expectRevert(reason);
        adapterFrames.createAccount(list, 7, calls, "");
    }

    function testAllListTakingDeploymentPathsRejectSameInvalidPolicies() public {
        _rejectList(new Signer[](0), abi.encodeWithSelector(SignerLib.NoSigners.selector));
        _rejectList(_list(Signer(ecdsaVerifier, "")), abi.encodeWithSelector(SignerLib.EmptyKey.selector));
        Signer[] memory list = new Signer[](2);
        list[0] = _ecdsa(owner);
        list[1] = _ecdsa(owner);
        _rejectList(list, abi.encodeWithSelector(SignerLib.DuplicateSigner.selector, ecdsaVerifier, list[0].key));
        vm.etch(address(ecdsaVerifier), "");
        _rejectList(list, abi.encodeWithSelector(SignerLib.NotAVerifier.selector, ecdsaVerifier));
    }

    function testBothAdaptersUseNonceSevenEthersAddressAndActualIssuer() public {
        Signer[] memory initial = _list(_ecdsa(owner));
        address predicted = 0xa9719984f9da49f33da6F4fE053C9DF1380A3638;
        assertEq(issuer.getAddress(initial, 7), predicted);
        for (uint256 i; i < 2; ++i) {
            uint256 snap = vm.snapshotState();
            FactoryAdapter adapter = i == 0 ? FactoryAdapter(adapterFrames) : FactoryAdapter(adapter4337);
            assertEq(address(adapter.factory()), address(issuer));
            bytes[] memory calls = _migration(implementation, _setup(_one(i == 0 ? _frames() : _aa())));
            bytes memory sig = _sig(OWNER_KEY, _bootHash(predicted, address(adapter), initial, 0, calls));
            vm.prank(i == 0 ? FRAME_CALLER : address(ep.senderCreator()));
            assertEq(adapter.createAccount(initial, 7, calls, sig), predicted);
            assertEq(AccountModular(payable(predicted)).updateNonce(), 1);
            assertTrue(vm.revertToState(snap));
        }
    }

    function testAdaptersAcceptNonzeroHybridDeploymentInEitherKeyOrder() public {
        PQ.Key memory pq = PQ.keygen(keccak256("adapter hybrid"), 5);
        Signer[] memory initial = new Signer[](2);
        initial[0] = _ecdsa(owner);
        initial[1] = Signer(sphincsVerifier, abi.encodePacked(pq.pkSeed, pq.pkRoot));
        bytes32 proxyHash =
            keccak256(bytes.concat(vm.getCode("ERC1967Proxy.sol:ERC1967Proxy"), abi.encode(address(core), bytes(""))));
        for (uint256 i; i < 2; ++i) {
            bytes32 salt = keccak256(abi.encode(initial, uint256(42)));
            address predicted = vm.computeCreate2Address(salt, proxyHash, address(issuer));
            assertEq(issuer.getAddress(initial, 42), predicted);
            for (uint256 j; j < 2; ++j) {
                uint256 snap = vm.snapshotState();
                FactoryAdapter adapter = j == 0 ? FactoryAdapter(adapterFrames) : FactoryAdapter(adapter4337);
                bytes memory init = abi.encodeCall(
                    AccountModular.activate, (keccak256(abi.encode(initial)), _one(j == 0 ? _frames() : _aa()))
                );
                bytes[] memory calls = _migration(implementation, init);
                bytes32 digest = _bootHash(predicted, address(adapter), initial, 0, calls);
                bytes memory a = _sig(OWNER_KEY, digest);
                bytes memory b = _pack(PQ.sign(pq, digest, 0));
                bytes memory sig = i == 0 ? bytes.concat(a, b) : bytes.concat(b, a);
                vm.prank(j == 0 ? FRAME_CALLER : address(ep.senderCreator()));
                assertEq(adapter.createAccount(initial, 42, calls, sig), predicted);
                assertEq(abi.encode(AccountModular(payable(predicted)).signers()), abi.encode(initial));
                assertTrue(vm.revertToState(snap));
            }
            (initial[0], initial[1]) = (initial[1], initial[0]);
        }
    }

    function testAdaptersAreRestrictedAndCannotSubstituteForEachOther() public {
        Signer memory initial = _ecdsa(owner);
        address target = implementation;
        bytes memory setup = _activate(initial);
        bytes memory signature = _approval(address(adapter4337), target, setup);
        address creator = address(ep.senderCreator());
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAccount(_list(initial), 0, _migration(target, setup), signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAccount(_list(initial), 0, _migration(target, setup), signature);
        vm.prank(creator);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapterFrames.createAccount(_list(initial), 0, _migration(target, setup), signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        adapterFrames.createAccount(_list(initial), 0, _migration(target, setup), signature);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), 0, _migration(target, setup), signature);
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
        issuer.createAccount(_list(initial), 0, _migration(target, setup), "");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), 0, _migration(target, setup), wrongKey);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), 0, _migration(nextImplementation, setup), approval);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), 0, _migration(target, changedInit), approval);
        vm.prank(other);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), 0, _migration(target, setup), approval);
        vm.chainId(block.chainid + 1);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), 0, _migration(target, setup), approval);
        _empty();
    }

    function _rejectSetup(address target, bytes memory initData, bytes4 reason) private {
        Signer memory initial = _ecdsa(owner);
        bytes memory approval = _approval(address(this), target, initData);
        vm.expectRevert(reason);
        issuer.createAccount(_list(initial), 0, _migration(target, initData), approval);
        _empty();
    }

    function testMissingWrongOrRevertingSetupRollsBackCreation() public {
        _rejectSetup(implementation, "", AccountAuth.InvalidImplementation.selector);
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
        core.initializeProxy(_list(initial), 0);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.setSigners(_list(initial), _proofs(""));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.migrate(implementation, initData);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.execute(OPDATA, _bootData(address(this), _migration(implementation, initData), approval));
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
        assertEq(issuer.createAccount(_list(initial), 0, _migration(target, setup), approval), proxy);
        bytes32 original = account.initialAuthority();
        _signed(_updates(_code(nextImplementation, "")), OWNER_KEY);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        issuer.createAccount(_list(initial), 0, _migration(target, setup), approval);
        bytes memory aa = _approval(address(adapter4337), target, setup);
        vm.prank(address(ep.senderCreator()));
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        adapter4337.createAccount(_list(initial), 0, _migration(target, setup), aa);
        bytes memory frames = _approval(address(adapterFrames), target, setup);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        adapterFrames.createAccount(_list(initial), 0, _migration(target, setup), frames);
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
                FactoryAdapter.createAccount, (_list(initial), 0, _migration(implementation, invalid), signature)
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
        _signed(_updates(_code(nextImplementation, "")), OWNER_KEY);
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
