// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincsSigner as PQ} from "lean/test/utils/LeanSphincsSigner.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Signer} from "../src/auth/Signer.sol";
import {FrameConstants as F, Frames} from "../src/frames/Frames.sol";
import {NativeFrames} from "../src/frames/NativeFrames.sol";
import {IFrameVerifier} from "../src/frames/IFrameVerifier.sol";
import {FrameSetup, StaticInstructions} from "./helpers/FrameSetup.sol";
import {StandardOnly} from "./helpers/StandardOnly.sol";
import {PortableDestination as Wallet} from "./helpers/PortableDestination.sol";

interface INativeRotation {
    function setSigners(Signer[] calldata next) external;
}

contract SameClaim is StandardOnly, IFrameVerifier {
    function frameClaim(bytes calldata key) external pure returns (address, bytes32) {
        return (F.SECP256K1_VERIFIER, bytes32(uint256(uint160(bytes20(key)))));
    }
}

contract ModeledNativeFramesTest is FrameSetup {
    address private instructions;
    Bootloader private boot;
    Signer[] private initial;
    Wallet private acceptsB;
    bytes private setup;

    function setUp() public override {
        _base();
        _setupFrames();
        boot = Bootloader(proxy);
        initial.push(_ecdsa(owner));
        acceptsB = new Wallet(keccak256(abi.encode(_list(_ecdsa(other)))));
        setup = _activate(_ecdsa(owner));
        assertEq(claims.frameHelper(), NativeFrames.HELPER);
        assertEq(NativeFrames.HELPER.codehash, NativeFrames.RUNTIME_HASH);
        instructions = address(new StaticInstructions(model, 2, address(0)));
        for (uint8 i = 1; i <= 4; ++i) {
            vm.mockFunction(NativeFrames.HELPER, instructions, abi.encodePacked(i, bytes3(0)));
        }
    }

    // A transaction-specific stand-in for the client's signing hash. FrameRoutes tests the pinned RLP encoding.
    function _begin(address sender, bytes memory action) private {
        model.begin(sender, keccak256(abi.encode(block.chainid, sender, vm.getNonce(sender), action)));
    }

    function _prove(uint256 key, bytes32 message) private {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, message == 0 ? model.sigHash() : message);
        model.proofFrame(SECP, bytes32(uint256(uint160(vm.addr(key)))), message, abi.encodePacked(v - 27, r, s));
    }

    function _verifyNative(address sender, bytes memory verification) private {
        model.verifyFrame(3);
        vm.record();
        // Foundry records the redirect target of mockFunction in the state diff.
        _staticVerify(sender, instructions, verification);
        (, bytes32[] memory writes) = vm.accesses(sender);
        assertEq(writes.length, 0);
        vm.prank(sender);
        model.approve(3);
        assertTrue(model.senderApproved());
        assertEq(model.payer(), sender);
        vm.setNonce(sender, vm.getNonce(sender) + 1);
    }

    function _missing(address who) private pure returns (bytes memory) {
        return abi.encodeWithSelector(Frames.MissingClaim.selector, SECP, bytes32(uint256(uint160(who))));
    }

    function testModeledDeferredVerifyIsStaticAndSenderStoresSigners() public {
        bytes memory action = abi.encodeCall(boot.initializeProxy, (initial, 0));
        _begin(proxy, action);
        _prove(OWNER_KEY, 0);
        vm.prank(FRAME_CALLER);
        assertEq(issuer.deploy(keccak256(abi.encode(initial, uint256(0)))), proxy);
        assertEq(boot.signers().length, 0);
        _verifyNative(proxy, abi.encodeCall(boot.verifyInitialFrame, (initial, 0)));
        assertEq(boot.signers().length, 0);
        vm.prank(proxy, proxy);
        boot.initializeProxy(initial, 0);
        assertEq(abi.encode(boot.signers()), abi.encode(initial));
        assertEq(boot.updateNonce(), 0);
    }

    function testModeledDeferredVerifyChecksPreimageCallerAndAllClaims() public {
        issuer.deploy(keccak256(abi.encode(initial, uint256(0))));
        _begin(proxy, abi.encodeCall(boot.initializeProxy, (initial, 0)));
        model.verifyFrame(3);
        vm.expectRevert(NativeFrames.NotFrameEntryPoint.selector);
        boot.verifyInitialFrame(initial, 0);
        vm.startPrank(FRAME_CALLER);
        vm.expectRevert(Bootloader.WrongInitialSigners.selector);
        boot.verifyInitialFrame(initial, 1);
        vm.expectRevert(Bootloader.WrongInitialSigners.selector);
        boot.verifyInitialFrame(_list(_ecdsa(other)), 0);
        vm.expectRevert(_missing(owner));
        boot.verifyInitialFrame(initial, 0);
        vm.stopPrank();
        _prove(OWNER_KEY, 0);
        model.verifyFrame(0);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(Frames.InvalidFrame.selector);
        boot.verifyInitialFrame(initial, 0);
        assertEq(boot.signers().length, 0);
    }

    function _installedB() private view {
        assertEq(_target(), address(acceptsB));
        assertEq(boot.updateNonce(), 2);
        assertEq(abi.encode(boot.signers()), abi.encode(_list(_ecdsa(other))));
    }

    function testModeledRotationChecksBothPoliciesThenOnlyBMayMigrate() public {
        issuer.create(initial, 0);
        Signer[] memory next = _list(_ecdsa(other));
        bytes memory action = abi.encodeCall(INativeRotation.setSigners, next);
        _begin(proxy, action);
        _prove(OWNER_KEY, 0);
        _prove(OTHER_KEY, keccak256("wrong transaction"));
        _verifyNative(proxy, abi.encodeCall(boot.verifyFrame, ()));
        vm.prank(proxy, proxy);
        vm.expectRevert(_missing(other));
        boot.setSigners(next);
        assertEq(boot.updateNonce(), 0);
        assertEq(abi.encode(boot.signers()), abi.encode(initial));

        _begin(proxy, action);
        _prove(OWNER_KEY, 0);
        _prove(OTHER_KEY, 0);
        _verifyNative(proxy, abi.encodeCall(boot.verifyFrame, ()));
        vm.prank(proxy, proxy);
        boot.setSigners(next);
        assertEq(_target(), address(core));
        assertEq(boot.updateNonce(), 1);
        assertEq(abi.encode(boot.signers()), abi.encode(next));

        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        boot.initializeProxy(initial, 0);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        boot.verifyInitialFrame(initial, 0);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        boot.migrateWithClaim(address(acceptsB), "", DEADLINE);
        bytes32 digest = core.migrationHash(proxy, address(acceptsB), "", DEADLINE);
        bytes memory sig = _sig(OTHER_KEY, digest);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        boot.migrateSigned(address(acceptsB), "", DEADLINE, sig);

        _begin(proxy, abi.encodeCall(boot.migrate, (address(acceptsB), "")));
        _prove(OWNER_KEY, 0);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(_missing(other));
        boot.verifyFrame();
        _prove(OTHER_KEY, 0);
        _verifyNative(proxy, abi.encodeCall(boot.verifyFrame, ()));
        vm.prank(proxy, proxy);
        boot.migrate(address(acceptsB), "");
        _installedB();
    }

    function testModeledRotationRequiresSenderSelfCallAndCurrentClaims() public {
        issuer.create(initial, 0);
        Signer[] memory next = _list(_ecdsa(other));
        bytes memory action = abi.encodeCall(INativeRotation.setSigners, next);
        _begin(proxy, action);
        _prove(OTHER_KEY, 0);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        boot.setSigners(next);
        vm.prank(proxy);
        vm.expectRevert(Frames.InvalidFrame.selector);
        boot.setSigners(next);
        // Even a modeled SENDER without a current proof fails inside setSigners.
        model.verifyFrame(3);
        vm.prank(proxy);
        model.approve(3);
        vm.prank(proxy, proxy);
        vm.expectRevert(_missing(owner));
        boot.setSigners(next);
        _begin(other, action);
        model.verifyFrame(3);
        vm.prank(other);
        model.approve(3);
        vm.prank(proxy, proxy);
        vm.expectRevert(Frames.InvalidFrame.selector);
        boot.setSigners(next);

        _begin(proxy, action);
        _prove(OWNER_KEY, 0);
        _verifyNative(proxy, abi.encodeCall(boot.verifyFrame, ()));
        bytes32 state = keccak256(abi.encode(address(core), uint256(0), initial));
        bytes[] memory proofs = _proofs(_raw(OTHER_KEY, _proofDigest(state, next[0])));
        vm.prank(proxy, proxy);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        boot.setSigners(next, proofs);
        assertEq(boot.updateNonce(), 0);
    }

    function _pairFrame(address target, bytes memory init) private {
        Signer[] memory next = _list(_ecdsa(other));
        _begin(proxy, abi.encodeCall(boot.setSignersAndMigrate, (next, target, init)));
        _prove(OWNER_KEY, 0);
        _prove(OTHER_KEY, 0);
        _verifyNative(proxy, abi.encodeCall(boot.verifyFrame, ()));
    }

    function testModeledAtomicRotationAndMigrationChecksBAndRollsBackBothOnFailure() public {
        issuer.create(initial, 0);
        Signer[] memory next = _list(_ecdsa(other));
        vm.expectRevert();
        acceptsB.checkSigners(initial);
        address acceptsA = address(new Wallet(keccak256(abi.encode(initial))));
        _pairFrame(acceptsA, "");
        vm.prank(proxy, proxy);
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        boot.setSignersAndMigrate(next, acceptsA, "");
        bytes memory tamper = abi.encodeCall(Wallet.change, (Wallet.Mutation.ChangeNonce, address(0)));
        _pairFrame(address(acceptsB), tamper);
        vm.prank(proxy, proxy);
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        boot.setSignersAndMigrate(next, address(acceptsB), tamper);
        assertEq(_target(), address(core));
        assertEq(boot.updateNonce(), 0);
        assertEq(abi.encode(boot.signers()), abi.encode(initial));
        bytes memory init = abi.encodeCall(Wallet.setup, ());
        _pairFrame(address(acceptsB), init);
        vm.prank(proxy, proxy);
        boot.setSignersAndMigrate(next, address(acceptsB), init);
        _installedB();
        assertEq(Wallet(proxy).observedNonce(), 2);
        assertEq(Wallet(proxy).caller(), proxy);
    }

    function testModeledExplicitClaimAndSignatureInstallAgainstSameHash() public {
        bytes32 digest = core.migrationHash(proxy, implementation, setup, DEADLINE);
        uint256 snapshot = vm.snapshotState();
        bytes memory signatures = _sig(OWNER_KEY, digest);
        issuer.createAndMigrateWithSig(initial, 0, implementation, setup, DEADLINE, signatures);
        bytes32 installed = account.authorityHash();
        assertEq(account.updateNonce(), 1);
        assertTrue(vm.revertToState(snapshot));

        _begin(other, abi.encodeCall(issuer.createAndMigrateWithClaim, (initial, 0, implementation, setup, DEADLINE)));
        _prove(OTHER_KEY, 0);
        _prove(OWNER_KEY, 0);
        vm.expectRevert(_missing(owner));
        issuer.createAndMigrateWithClaim(initial, 0, implementation, setup, DEADLINE);
        assertEq(proxy.code.length, 0);

        _prove(OWNER_KEY, digest);
        vm.expectRevert(_missing(owner));
        issuer.createAndMigrateWithClaim(initial, 0, nextImplementation, setup, DEADLINE);
        vm.expectRevert(_missing(owner));
        issuer.createAndMigrateWithClaim(initial, 0, implementation, bytes.concat(setup, hex"00"), DEADLINE);
        vm.expectRevert(_missing(owner));
        issuer.createAndMigrateWithClaim(initial, 1, implementation, setup, DEADLINE);
        vm.expectRevert(_missing(owner));
        issuer.createAndMigrateWithClaim(initial, 0, implementation, setup, DEADLINE - 1);
        assertEq(proxy.code.length, 0);
        vm.prank(other);
        assertEq(issuer.createAndMigrateWithClaim(initial, 0, implementation, setup, DEADLINE), proxy);
        assertEq(account.authorityHash(), installed);
        assertEq(account.updateNonce(), 1);
    }

    function testModeledPredeployedProxyCanFinishWithUnexpiredClaim() public {
        uint256 deadline = block.timestamp + 60;
        bytes32 digest = core.migrationHash(proxy, implementation, setup, deadline);
        issuer.deploy(keccak256(abi.encode(initial, uint256(0))));
        _begin(other, abi.encodeCall(boot.migrateWithClaim, (implementation, setup, deadline)));
        _prove(OWNER_KEY, digest);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        issuer.createAndMigrateWithClaim(initial, 0, implementation, setup, deadline);
        assertEq(boot.signers().length, 0);
        boot.initializeProxy(initial, 0);
        vm.warp(deadline + 1);
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        boot.migrateWithClaim(implementation, setup, deadline);
        assertEq(boot.updateNonce(), 0);
        vm.warp(deadline);
        vm.prank(other);
        boot.migrateWithClaim(implementation, setup, deadline);
        assertEq(account.updateNonce(), 1);
    }

    function testModeledHybridClaimRequiresBothProofsForExplicitDigest() public {
        PQ.Key memory pq = PQ.keygen(keccak256("migration"), 5);
        bytes memory key = abi.encodePacked(pq.pkSeed, pq.pkRoot);
        initial.push(Signer(sphincsVerifier, key));
        address predicted = issuer.getAddress(initial, 42);
        address wallet = address(new Wallet(keccak256(abi.encode(initial))));
        bytes32 digest = core.migrationHash(predicted, wallet, "", DEADLINE);
        _begin(other, abi.encodeCall(issuer.createAndMigrateWithClaim, (initial, 42, wallet, "", DEADLINE)));
        _prove(OWNER_KEY, digest);
        address proof = claims.sphincsProof();
        vm.expectRevert(abi.encodeWithSelector(Frames.MissingClaim.selector, proof, keccak256(key)));
        issuer.createAndMigrateWithClaim(initial, 42, wallet, "", DEADLINE);
        assertEq(predicted.code.length, 0);
        model.proofFrame(proof, keccak256(key), digest, bytes.concat(key, PQ.sign(pq, digest, 0)));
        assertEq(issuer.createAndMigrateWithClaim(initial, 42, wallet, "", DEADLINE), predicted);
        assertEq(Wallet(predicted).updateNonce(), 1);
        assertEq(abi.encode(Wallet(predicted).signers()), abi.encode(initial));
    }

    function testModeledRejectUnmappedAndAliasedClaimsAndWrongHelperCode() public {
        Signer[] memory plain = _list(Signer(new StandardOnly(), hex"1234"));
        _begin(other, "relay");
        vm.expectRevert(Frames.NoFrameVerifier.selector);
        issuer.createAndMigrateWithClaim(plain, 0, implementation, "", DEADLINE);
        initial.push(Signer(new SameClaim(), abi.encodePacked(owner)));
        address predicted = issuer.getAddress(initial, 0);
        _prove(OWNER_KEY, core.migrationHash(predicted, implementation, "", DEADLINE));
        vm.expectRevert(Frames.InvalidFrame.selector);
        issuer.createAndMigrateWithClaim(initial, 0, implementation, "", DEADLINE);
        assertEq(predicted.code.length, 0);
        vm.etch(NativeFrames.HELPER, hex"00");
        vm.expectRevert(NativeFrames.InvalidHelper.selector);
        issuer.createAndMigrateWithClaim(initial, 0, implementation, "", DEADLINE);
    }
}
