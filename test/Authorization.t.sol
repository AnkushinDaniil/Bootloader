// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BootSetup} from "./BootSetup.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {LeanAccount} from "lean/src/LeanAccount.sol";
import {IVerifier} from "lean/src/IVerifier.sol";
import {SimpleBunkerModeAccount} from "bunker/SimpleBunkerModeAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

contract AuthorizationTest is BootSetup {
    function testOnlySelfCanUpdateAndNoReinitialization() public {
        vm.expectRevert(Bootloader.Unauthorized.selector);
        account.updateSigners(_list(bob));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        account.updateImplementation(address(implementation), "");
        vm.expectRevert(Bootloader.Unauthorized.selector);
        account.initialize(_list(bob));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        boot.initialize(_list(bob));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        account.proxiableUUID();
        vm.expectRevert(Bootloader.Unauthorized.selector);
        account.executeUpdates(0, new bytes[](0));
        PackedUserOperation memory op;
        op.sender = address(account);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        account.validateUserOp(op, 0, 0);
        op.sender = alice;
        vm.prank(address(entryPoint));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        account.validateUserOp(op, 0, 0);
    }

    function testSelfCallsCanBeUsedIndependently() public {
        bytes memory update = _proven(bob, bobKey);
        vm.prank(address(account));
        (bool ok,) = address(account).call(update);
        assertTrue(ok);
        assertEq(account.updateNonce(), 1);
        assertEq(_target(), address(boot));
        vm.prank(address(account));
        account.updateImplementation(address(implementation), "");
        assertEq(_target(), address(implementation));
        _assertSigners(LeanAccount(payable(address(account))), _list(bob));
    }

    function testEmptyDuplicateUnknownAndMalformedSigners() public {
        vm.startPrank(address(account));
        vm.expectRevert(LeanAccount.NoSigners.selector);
        account.updateSigners(new LeanAccount.Signer[](0));
        LeanAccount.Signer[] memory list = new LeanAccount.Signer[](2);
        list[0] = _list(bob)[0];
        list[1] = list[0];
        vm.expectPartialRevert(LeanAccount.DuplicateSigner.selector);
        account.updateSigners(list);
        list[1] = LeanAccount.Signer(IVerifier(address(0)), "");
        vm.expectPartialRevert(LeanAccount.NotAVerifier.selector);
        account.updateSigners(list);
        list[1] = LeanAccount.Signer(ecdsaVerifier, hex"abcd");
        vm.expectPartialRevert(LeanAccount.InvalidKey.selector);
        account.updateSigners(list);
        vm.stopPrank();
        assertEq(account.updateNonce(), 0);
        _assertSigners(LeanAccount(payable(address(account))), _list(alice));
    }

    function testNoncePreventsReplayAfterReturningToSameKeys() public {
        bytes memory execution = BootloaderCalls.single(0, _proven(bob, bobKey));
        uint256 until = block.timestamp + 30 days;
        bytes memory sig = _sig(aliceKey, account.signedUpdateHash(execution, until));
        account.executeWithSignature(execution, until, sig);
        _signed(BootloaderCalls.single(1, _proven(alice, aliceKey)), bobKey);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(execution, until, sig);
        assertEq(account.updateNonce(), 2);
    }

    function testDeadlinePayloadDomainAndSignatureFraming() public {
        bytes memory execution = BootloaderCalls.single(0, _proven(bob, bobKey));
        uint256 until = block.timestamp + 1 days;
        bytes memory sig = _sig(aliceKey, account.signedUpdateHash(execution, until));
        bytes memory swapped = BootloaderCalls.single(0, _code());
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(swapped, until, sig);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(execution, until + 1, sig);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(execution, until, bytes.concat(sig, hex"00"));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(execution, until, hex"ffff");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        boot.executeWithSignature(execution, until, "");
        uint256 chain = block.chainid;
        vm.chainId(chain + 1);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(execution, until, sig);
        vm.chainId(chain);
        vm.warp(until + 1);
        vm.expectRevert(Bootloader.Expired.selector);
        account.executeWithSignature(execution, until, sig);
        assertEq(account.updateNonce(), 0);
    }

    function testOrderedAllOfAndProxyBinding() public {
        LeanAccount.Signer[] memory list = new LeanAccount.Signer[](2);
        list[0] = _list(alice)[0];
        list[1] = _list(bob)[0];
        Bootloader second = Bootloader(payable(_deployBoot(list)));
        (list[0], list[1]) = (list[1], list[0]);
        assertNotEq(deployer.getAddress(list), address(second));
        vm.prank(address(second));
        second.updateSigners(_list(alice));
        vm.prank(address(account));
        account.updateSigners(_list(alice));
        bytes[] memory proofs = new bytes[](2);
        proofs[0] = _ecdsa(bobKey, account.keyProofHash(keccak256(abi.encode(list)), 0));
        bytes memory execution = BootloaderCalls.single(1, BootloaderCalls.signers(list, proofs));
        uint256 until = block.timestamp + 10;
        bytes memory sig = _sig(aliceKey, account.signedUpdateHash(execution, until));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        second.executeWithSignature(execution, until, sig);
        account.executeWithSignature(execution, until, sig);
        execution = BootloaderCalls.single(2, _keys(alice));
        bytes32 digest = account.signedUpdateHash(execution, until);
        bytes memory a = _sig(aliceKey, digest);
        bytes memory b = _sig(bobKey, digest);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(execution, until, bytes.concat(a, b));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(execution, until, b);
        account.executeWithSignature(execution, until, bytes.concat(b, a));
        assertEq(account.updateNonce(), 3);
    }

    function testOnlySignerThenImplementationCanBePaired() public {
        bytes[] memory calls = new bytes[](2);
        calls[0] = _code();
        calls[1] = _proven(bob, bobKey);
        vm.startPrank(address(account));
        vm.expectRevert(Bootloader.InvalidUpdates.selector);
        account.executeUpdates(0, calls);
        calls[0] = calls[1];
        vm.expectRevert(Bootloader.InvalidUpdates.selector);
        account.executeUpdates(0, calls);
        vm.expectRevert(Bootloader.InvalidUpdates.selector);
        account.executeUpdates(0, new bytes[](0));
        calls = new bytes[](1);
        calls[0] = abi.encodeCall(Bootloader.initialize, _list(alice));
        vm.expectRevert(Bootloader.InvalidUpdates.selector);
        account.executeUpdates(0, calls);
        vm.stopPrank();
        assertEq(account.updateNonce(), 0);
        assertEq(_target(), address(boot));
    }

    function testBadInitializationRevertsBothAndDoesNotConsumeNonce() public {
        SimpleBunkerModeAccount bunker = new SimpleBunkerModeAccount(entryPoint);
        bytes memory init = abi.encodeCall(bunker.initialize, new address[](0));
        bytes memory execution = BootloaderCalls.both(0, _once(bob), address(bunker), init);
        uint256 until = block.timestamp + 1;
        bytes memory sig = _sig(aliceKey, account.signedUpdateHash(execution, until));
        vm.expectRevert(SimpleBunkerModeAccount.NoInitialKeys.selector);
        account.executeWithSignature(execution, until, sig);
        assertEq(account.updateNonce(), 0);
        assertEq(_target(), address(boot));
        _assertSigners(LeanAccount(payable(address(account))), _list(alice));
        vm.startPrank(address(account));
        vm.expectRevert(Bootloader.InvalidImplementation.selector);
        account.updateImplementation(address(account), "");
        vm.expectRevert(Bootloader.InvalidImplementation.selector);
        account.updateImplementation(bob, "");
        vm.expectRevert(Bootloader.InvalidImplementation.selector);
        account.updateImplementation(address(boot), "");
        vm.expectRevert(Bootloader.InvalidImplementation.selector);
        account.updateImplementation(address(ecdsaVerifier), "");
        vm.stopPrank();
        assertEq(account.updateNonce(), 0);
        assertEq(_target(), address(boot));
    }

    function testTamperedValidationEnvelopeAndWrongDigest() public {
        bytes memory execution = BootloaderCalls.single(0, _proven(bob, bobKey));
        PackedUserOperation memory op = _operation(execution, true, aliceKey);
        bytes32 hash = entryPoint.getUserOpHash(op);
        bytes memory sig = _sig(aliceKey, account.validationUpdateHash(hash, execution));
        op.signature = BootloaderCalls.validationSignature(BootloaderCalls.single(0, _code()), sig);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = BootloaderCalls.validationSignature(execution, _sig(aliceKey, hash));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = BootloaderCalls.validationSignature(execution, sig);
        op.preVerificationGas += 1;
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(account.updateNonce(), 0);
        assertEq(_target(), address(boot));
    }

    function testPhaseTimingAndExactPendingExecution() public {
        // Keep validation and execution inside one transaction even with --isolate.
        this.checkPhaseTiming();
    }

    function checkPhaseTiming() external {
        bytes memory execution = BootloaderCalls.single(0, _proven(bob, bobKey));
        PackedUserOperation memory op = _operation(execution, false, aliceKey);
        bytes32 hash = entryPoint.getUserOpHash(op);
        vm.startPrank(address(entryPoint));
        assertEq(account.validateUserOp(op, hash, 0), 0);
        assertEq(account.updateNonce(), 0);
        vm.mockCall(address(entryPoint), abi.encodeCall(IEntryPoint.getCurrentUserOpHash, ()), abi.encode(hash));
        bytes[] memory calls = new bytes[](1);
        calls[0] = _code();
        vm.expectRevert(Bootloader.Unauthorized.selector);
        account.executeUpdates(0, calls);
        (bool ok,) = address(account).call(execution);
        assertTrue(ok);
        vm.stopPrank();
        assertEq(account.updateNonce(), 1);
        op = _operation(BootloaderCalls.single(1, _proven(alice, aliceKey)), true, bobKey);
        hash = entryPoint.getUserOpHash(op);
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, hash, 0), 0);
        assertEq(account.updateNonce(), 2);
    }

    function testBundleCannotSwapCodeUnderPendingExecution() public {
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _operation(BootloaderCalls.single(0, _proven(bob, bobKey)), false, aliceKey);
        bytes memory execution = BootloaderCalls.single(0, _code());
        ops[1] = _op(address(account), "", "");
        ops[1].nonce++;
        ops[1].signature = BootloaderCalls.validationSignature(
            execution, _sig(aliceKey, account.validationUpdateHash(entryPoint.getUserOpHash(ops[1]), execution))
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                1,
                "AA23 reverted",
                abi.encodeWithSelector(Bootloader.PendingExecution.selector)
            )
        );
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
        assertEq(_target(), address(boot));
        assertEq(entryPoint.getNonce(address(account), 0), 0);
    }

    function testFuzzGarbageSignatureNeverChangesState(bytes memory sig) public {
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = sig;
        op.callData = _batch(abi.encodeCall(app.run, ()));
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, keccak256("test"), 0), 1);
        assertEq(account.updateNonce(), 0);
        assertEq(_target(), address(boot));
    }
}
