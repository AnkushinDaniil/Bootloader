// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Signer} from "../src/Signer.sol";
import {LeanSphincsSigner} from "lean/test/utils/LeanSphincsSigner.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {BATCH_MODE} from "leekt/Constants.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {BootSetup} from "./BootSetup.sol";

contract EndToEndTest is BootSetup {
    function testSelectorsAndCounterfactualOneTimeRotationOnFirstUse() public {
        assertEq(Bootloader.updateImplementation.selector, bytes4(0xb69cbd4c));
        assertEq(Bootloader.updateSigners.selector, bytes4(0xfa5726a1));
        Signer[] memory initial = _once(bob);
        address predicted = deployer.getAddress(initial);
        vm.deal(predicted, 1 ether);
        bytes memory init = abi.encodePacked(address(deployer), abi.encodeCall(deployer.createAccount, initial));
        bytes memory change = BootloaderCalls.single(0, _fresh(alice));
        PackedUserOperation memory first = _op(predicted, init, _batch(abi.encodeCall(app.fail, ())));
        bytes32 digest = _firstValidationDigest(first, initial, change);
        first.signature = BootloaderCalls.validationSignature(change, _sig(bobKey, digest));
        account = Bootloader(payable(predicted));
        vm.expectCall(address(app), abi.encodeCall(app.fail, ()), 1);
        _receipt(first, false);
        assertEq(_target(), address(boot));
        assertEq(deployer.getAddress(initial), predicted);
        assertEq(_epoch(), 1);
        assertTrue(account.isRetired(bob));
        _assertNative(predicted, _once(alice));
    }

    function testActualLeanSphincsProofAndHybridAuthorization() public {
        LeanSphincsSigner.Key memory pq = _key("bootloader-hybrid");
        Signer[] memory list = _nativeHybrid(alice, pq);
        bytes[] memory proofs = new bytes[](2);
        bytes32 proofHash = account.keyProofHash(keccak256(abi.encode(list)), 1);
        proofs[1] = LeanSphincsSigner.sign(pq, proofHash, 0);
        assertEq(proofs[1].length, 5646);
        assertEq(list[1].verifier.verify(list[1].key, proofHash, proofs[1]), bytes4(0x024ad318));
        assertEq(list[1].verifier.verify(list[1].key, bytes32(0), proofs[1]), bytes4(0xffffffff));
        _signed(_single(BootloaderCalls.signers(list, proofs)), aliceKey);
        _assertNative(address(account), list);
        bytes memory change = _single(_implementation(address(leanHandoff), _leanInit()));
        PackedUserOperation memory op = _validated(change, _lean(abi.encodeCall(app.fail, ())), aliceKey);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        bytes32 digest = account.validationUpdateHash(entryPoint.getUserOpHash(op), change);
        op.signature = BootloaderCalls.validationSignature(change, _hybrid(aliceKey, pq, digest));
        _receipt(op, false);
        _assertMapped(address(account), list);
        assertEq(_target(), address(implementation));
        assertEq(_epoch(), 2);

        // The unmodified Lean implementation must validate a fresh UserOp itself.
        PackedUserOperation memory next = _op(address(account), "", _lean(abi.encodeCall(app.run, ())));
        bytes32 leanDigest = entryPoint.getUserOpHash(next);
        next.signature = _sig(aliceKey, leanDigest);
        _expectFailedOp("AA24 signature error");
        _handle(next);
        next.signature = _hybrid(aliceKey, pq, leanDigest);
        _receipt(next, true);
        assertEq(app.hits(), 1);
        _assertMapped(address(account), list);
        assertEq(_epoch(), 2);
    }

    function testFollowUpCannotReenterUpdateOrContainTransitionMetadata() public {
        bytes memory change = _single(_fresh(bob));
        bytes memory wrongMeta = abi.encodeCall(
            Bootloader.execute,
            (bytes32(bytes10(0x01000000000078210001)), abi.encode(_calls(abi.encodeCall(app.run, ())), change))
        );
        PackedUserOperation memory op = _validated(change, wrongMeta, aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(Bootloader.InvalidApplication.selector));
        _handle(op);
        bytes memory upgrade = _single(_implementation(address(leanHandoff), _leanInit()));
        // The application field cannot repeat the signed update after switching code.
        op = _validated(upgrade, change, aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(Bootloader.InvalidApplication.selector));
        _handle(op);
        assertEq(_epoch(), 0);
        assertEq(_target(), address(boot));
        assertEq(app.hits(), 0);
    }

    function testBootloaderBatchCannotHideSelfUpdateWithZeroOrExplicitTarget() public {
        bytes memory change = _single(_fresh(bob));
        BaseAccount.Call[] memory calls = _calls(_code());
        // ERC-7821 also treats a zero target as this account.
        calls[0].target = address(0);
        bytes memory batch = abi.encodeCall(Bootloader.execute, (BATCH_MODE, abi.encode(calls)));
        PackedUserOperation memory op = _validated(change, batch, aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(Bootloader.InvalidApplication.selector));
        _handle(op);
        calls[0].target = address(account);
        batch = abi.encodeCall(Bootloader.execute, (BATCH_MODE, abi.encode(calls)));
        op = _validated(change, batch, aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(Bootloader.InvalidApplication.selector));
        _handle(op);
        assertEq(_epoch(), 0);
        assertEq(_target(), address(boot));
        assertEq(entryPoint.getNonce(address(account), 0), 0);
    }

    function testFuzzTruncatedOrUnrecognizedEnvelopesNeverWrite(bytes memory suffix) public {
        PackedUserOperation memory op = _op(address(account), "", _batch(abi.encodeCall(app.run, ())));
        op.signature = bytes.concat(bytes4("BL01"), suffix);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(app.hits(), 0);
        assertEq(_epoch(), 0);
        assertEq(_target(), address(boot));
    }
}
