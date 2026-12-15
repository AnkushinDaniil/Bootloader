// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BunkerAccount} from "leekt/BunkerAccount.sol";
import {SimpleBunkerModeAccount} from "bunker/SimpleBunkerModeAccount.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {BunkerHandoff} from "../src/handoffs/BunkerHandoffs.sol";
import {LeanHandoff} from "../src/handoffs/LeanHandoff.sol";
import {Signer, Signers} from "../src/Signer.sol";
import {BootSetup} from "./BootSetup.sol";
import {StandardOnly} from "./StandardOnly.sol";

contract HandoffsTest is BootSetup {
    function testBooleanLeanVerifierCannotAuthorizeAsNative() public view {
        bytes memory key = abi.encodePacked(alice);
        bytes32 digest = keccak256("same selector, distinct ABI");
        bytes memory signature = _ecdsa(aliceKey, digest);
        address legacy = address(leanHandoff.leanEcdsa());
        (bool ok, bytes memory reply) =
            legacy.staticcall(abi.encodeCall(IERC7913SignatureVerifier.verify, (key, digest, signature)));
        assertTrue(ok);
        assertEq(reply, abi.encode(true));
        assertFalse(Signers.verify(Signer(IERC7913SignatureVerifier(legacy), key), digest, signature));
        assertTrue(Signers.verify(_list(alice)[0], digest, signature));
    }

    function testUnsupportedLeanMappingUnwindsPairAndRetirement() public {
        _installOnce();
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        StandardOnly standard = new StandardOnly();
        Signer[] memory next = new Signer[](1);
        next[0] = Signer(standard, hex"1234");
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = abi.encodePacked(
            bytes1(0xa5), keccak256(next[0].key), account.keyProofHash(keccak256(abi.encode(next)), 0)
        );
        _rejectLean(BootloaderCalls.signers(next, proofs), address(standard));
        _rejectLean(_fresh(makeAddr("fresh")), address(boot.oneTime()));
    }

    function _rejectLean(bytes memory first, address verifier) private {
        bytes memory change = BootloaderCalls.pair(1, first, address(leanHandoff), _leanInit());
        PackedUserOperation memory op = _validated(change, _lean(abi.encodeCall(app.run, ())), bobKey);
        _expectValidationRevert(0, abi.encodeWithSelector(LeanHandoff.UnsupportedVerifier.selector, verifier));
        _handle(op);
        assertEq(_target(), address(boot));
        assertEq(_epoch(), 1);
        assertFalse(account.isRetired(bob));
        _assertNative(address(account), _once(bob));
        assertEq(entryPoint.getNonce(address(account), 0), 0);
    }

    function testLeanInitializerMustNameFixedFinalImplementationExactly() public {
        bytes memory wrong = abi.encodeCall(LeanHandoff.acceptSigners, address(boot));
        _invalid(_single(_implementation(address(leanHandoff), wrong)), LeanHandoff.InvalidInitialization.selector);
        bytes memory extra = bytes.concat(_leanInit(), hex"00");
        _invalid(_single(_implementation(address(leanHandoff), extra)), LeanHandoff.InvalidInitialization.selector);
    }

    function _invalid(bytes memory change, bytes4 reason) private {
        PackedUserOperation memory op = _validated(change, _batch(abi.encodeCall(app.run, ())), aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(reason));
        _handle(op);
        assertEq(_target(), address(boot));
        assertEq(_epoch(), 0);
        _assertNative(address(account), _list(alice));
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        assertEq(app.hits(), 0);
    }

    function testBothBunkersRequireExactOneTimeInitializerAndPairedOperation() public {
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        address leekt = deployCode("BunkerHandoffs.sol:LeektBunkerHandoff", abi.encode(boot));
        address yoav = deployCode("BunkerHandoffs.sol:YoavBunkerHandoff", abi.encode(boot));
        bytes4 reason = BunkerHandoff.InvalidBunkerInitialization.selector;
        address other = makeAddr("other");
        Signer[] memory next = new Signer[](2);
        next[0] = _once(bob)[0];
        next[1] = _once(other)[0];
        address[] memory keys = new address[](2);
        (keys[0], keys[1]) = (other, bob);
        _invalid(BootloaderCalls.both(0, next, leekt, abi.encodeCall(BunkerAccount.initialize, (other, bob))), reason);
        _invalid(BootloaderCalls.both(0, next, yoav, abi.encodeCall(SimpleBunkerModeAccount.initialize, keys)), reason);
        Signer[] memory three = new Signer[](3);
        (three[0], three[1], three[2]) = (next[0], next[1], _once(makeAddr("third"))[0]);
        _invalid(BootloaderCalls.both(0, three, leekt, abi.encodeCall(BunkerAccount.initialize, (bob, other))), reason);

        keys = new address[](1);
        keys[0] = bob;
        for (uint256 i; i < 2; ++i) {
            address dest = i == 0 ? leekt : yoav;
            bytes memory init = i == 0
                ? abi.encodeCall(BunkerAccount.initialize, (bob, address(0)))
                : abi.encodeCall(SimpleBunkerModeAccount.initialize, keys);
            _invalid(_single(_implementation(dest, init)), reason);
            _invalid(BootloaderCalls.pair(0, _proven(bob, bobKey), dest, init), reason);
            _invalid(BootloaderCalls.pair(0, _fresh(bob), dest, bytes.concat(init, hex"00")), reason);
            _invalid(BootloaderCalls.pair(0, _fresh(bob), dest, ""), reason);
        }
    }

    function testLeektLegacyRotationPayloadReservedForSubsequentOperations() public {
        address target = deployCode("BunkerHandoffs.sol:LeektBunkerHandoff", abi.encode(boot));
        bytes memory init = abi.encodeCall(BunkerAccount.initialize, (bob, address(0)));
        bytes memory change = BootloaderCalls.pair(0, _fresh(bob), target, init);
        bytes32 legacy = bytes32(bytes10(0x01000000000078210002));
        bytes memory payload = abi.encode(_calls(abi.encodeCall(app.run, ())), abi.encodePacked(makeAddr("next")));
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        _receipt(_validated(change, abi.encodeCall(Bootloader.execute, (legacy, payload)), aliceKey), false);
        assertEq(_target(), target);
        assertEq(BunkerAccount(payable(address(account))).signer0(), bob);
        assertEq(_epoch(), 2);
        assertEq(app.hits(), 0);
    }

    function testLeektSecondKeyCanRotateAloneOnlyAfterAllOldKeysApprove() public {
        (address coSigner, uint256 coKey) = makeAddrAndKey("coSigner");
        Signer[] memory signers = new Signer[](2);
        (signers[0], signers[1]) = (_list(alice)[0], _list(coSigner)[0]);
        account = Bootloader(payable(_deployBoot(signers)));
        vm.deal(address(account), 1 ether);
        (address second, uint256 secondKey) = makeAddrAndKey("second");
        (signers[0], signers[1]) = (_once(bob)[0], _once(second)[0]);
        address target = deployCode("BunkerHandoffs.sol:LeektBunkerHandoff", abi.encode(boot));
        bytes memory init = abi.encodeCall(BunkerAccount.initialize, (bob, second));
        bytes memory change = BootloaderCalls.both(0, signers, target, init);
        PackedUserOperation memory op = _validated(change, "", aliceKey);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        bytes32 digest = account.validationUpdateHash(entryPoint.getUserOpHash(op), change);
        op.signature = bytes.concat(op.signature, _sig(coKey, digest));
        _receipt(op, true);

        BunkerAccount bunker = BunkerAccount(payable(address(account)));
        assertEq(bunker.signer0(), bob);
        assertEq(bunker.signer1(), second);
        address replacement = makeAddr("replacement");
        bytes memory payload = abi.encode(_calls(abi.encodeCall(app.run, ())), abi.encodePacked(replacement));
        op = _op(address(account), "", abi.encodeCall(Bootloader.execute, (bunker.BATCH_OPDATA_MODE(), payload)));
        op.nonce = bunker.encodeSignerNonce(second);
        op.signature = _ecdsa(secondKey, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(bunker.signer0(), bob);
        assertEq(bunker.signer1(), replacement);
        assertEq(entryPoint.getNonce(address(account), uint192(uint160(second))), op.nonce + 1);
        assertEq(app.hits(), 1);
    }
}
