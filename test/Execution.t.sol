// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {Bootloader, ISignedERC7821} from "../src/Bootloader.sol";
import {Signer} from "../src/Signer.sol";
import {LeanAuth} from "../src/LeanAuth.sol";
import {BootSetup, Application} from "./BootSetup.sol";

contract ExecutionTest is BootSetup {
    // Independent wire constants and wallet tuple. Do not derive them from the implementation.
    bytes32 private constant BASIC = 0x0100000000000000000000000000000000000000000000000000000000000000;
    bytes32 private constant OPTIONAL = 0x0100000000007821000100000000000000000000000000000000000000000000;
    bytes32 private constant NESTED = 0x0100000000007821000200000000000000000000000000000000000000000000;

    struct WalletCall {
        address target;
        uint256 value;
        bytes data;
    }

    function _data(bool failSecond) private view returns (bytes memory) {
        WalletCall[] memory calls = new WalletCall[](failSecond ? 2 : 1);
        calls[0] = WalletCall(address(app), 0, abi.encodeCall(app.run, ()));
        if (failSecond) calls[1] = WalletCall(address(app), 0, abi.encodeCall(app.fail, ()));
        return abi.encode(calls);
    }

    function _wire(bytes32 mode, bytes memory data) private pure returns (bytes memory) {
        return abi.encodeWithSelector(bytes4(0xe9ae5c53), mode, data);
    }

    function testLiteralModeDiscoveryAndDispatch() public {
        IERC7821 wallet = IERC7821(address(account));
        assertEq(IERC7821.execute.selector, bytes4(0xe9ae5c53));
        assertTrue(wallet.supportsExecutionMode(BASIC));
        assertFalse(wallet.supportsExecutionMode(OPTIONAL));
        assertFalse(wallet.supportsExecutionMode(NESTED));
        assertFalse(wallet.supportsExecutionMode(BASIC | bytes32(uint256(1))));
        assertFalse(wallet.supportsExecutionMode(0));
        bytes memory data = _data(false);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        wallet.execute(BASIC, data);
        _receipt(_validated(_single(_proven(bob, bobKey)), _wire(BASIC, data), aliceKey), true);
        assertEq(app.hits(), 1);
        _assertNative(address(account), _list(bob));
    }

    function testUnsupportedModesAndNoncanonicalPayloadsUndoValidationUpdate() public {
        bytes memory change = _single(_fresh(bob));
        bytes memory data = _data(false);
        bytes[] memory invalid = new bytes[](5);
        invalid[0] = _wire(OPTIONAL, abi.encode(_calls(abi.encodeCall(app.run, ())), hex"ab"));
        invalid[1] = _wire(NESTED, abi.encode(new bytes[](1)));
        invalid[2] = _wire(BASIC, bytes.concat(data, bytes32(0)));
        invalid[3] = bytes.concat(_wire(BASIC, data), hex"00");
        invalid[4] = _wire(BASIC, abi.encode(_calls(abi.encodeCall(app.run, ())), bytes("")));
        for (uint256 i; i < invalid.length; ++i) {
            PackedUserOperation memory op = _validated(change, invalid[i], aliceKey);
            _expectValidationRevert(0, abi.encodeWithSelector(Bootloader.InvalidApplication.selector));
            _handle(op);
        }
        assertEq(app.hits(), 0);
        assertEq(_epoch(), 0);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        _assertNative(address(account), _list(alice));
    }

    function testSecondFailureRevertsFirstApplicationAndRetainsValidationRotation() public {
        _installOnce();
        address successor = makeAddr("unused");
        PackedUserOperation memory op = _validated(_single(_fresh(successor)), _wire(BASIC, _data(true)), bobKey);
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 1);
        vm.expectCall(address(app), abi.encodeCall(app.fail, ()), 1);
        vm.expectEmit(true, true, false, true, address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            entryPoint.getUserOpHash(op), address(account), op.nonce, abi.encodeWithSelector(Application.Boom.selector)
        );
        _receipt(op, false);
        assertEq(app.hits(), 0);
        assertEq(_epoch(), 2);
        assertTrue(account.isRetired(bob));
        _assertNative(address(account), _once(successor));
    }

    function testSignedBatchUsesIndependentNonceAndExactDigest() public {
        bytes memory data = _data(false);
        bytes32 state = keccak256(abi.encode(address(boot), uint256(0), _list(alice)));
        bytes32 digest = _initialDigest(
            address(account),
            keccak256(
                abi.encode(
                    keccak256(
                        "SignedExecution(bytes32 state,bytes32 mode,bytes executionData,uint256 nonce,uint256 deadline)"
                    ),
                    state,
                    BASIC,
                    keccak256(data),
                    uint256(0),
                    DEADLINE
                )
            )
        );
        assertEq(account.signedExecutionHash(BASIC, data, DEADLINE), digest);
        bytes memory sig = _sig(aliceKey, digest);
        ISignedERC7821 wallet = ISignedERC7821(address(account));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        wallet.executeWithSignature(BASIC, _data(true), DEADLINE, sig);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        wallet.executeWithSignature(OPTIONAL, data, DEADLINE, sig);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        wallet.executeWithSignature(BASIC, data, DEADLINE - 1, sig);
        assertEq(account.executionNonce(), 0);
        vm.prank(bob);
        wallet.executeWithSignature(BASIC, data, DEADLINE, sig);
        assertEq(account.executionNonce(), 1);
        assertEq(_epoch(), 0);
        assertEq(app.hits(), 1);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        wallet.executeWithSignature(BASIC, data, DEADLINE, sig);
    }

    function testSignedBatchRevertRollsBackNonceAndCalls() public {
        bytes memory data = _data(true);
        bytes memory sig = _sig(aliceKey, account.signedExecutionHash(BASIC, data, DEADLINE));
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 1);
        vm.expectRevert(Application.Boom.selector);
        account.executeWithSignature(BASIC, data, DEADLINE, sig);
        assertEq(account.executionNonce(), 0);
        assertEq(app.hits(), 0);
    }

    function testSignedBatchRequiresOrderedNofN() public {
        Signer[] memory active = new Signer[](2);
        (active[0], active[1]) = (_list(alice)[0], _list(bob)[0]);
        account = Bootloader(payable(_deployBoot(active)));
        bytes memory data = _data(false);
        bytes32 digest = account.signedExecutionHash(BASIC, data, DEADLINE);
        bytes memory a = _sig(aliceKey, digest);
        bytes memory b = _sig(bobKey, digest);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(BASIC, data, DEADLINE, a);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(BASIC, data, DEADLINE, bytes.concat(b, a));
        account.executeWithSignature(BASIC, data, DEADLINE, bytes.concat(a, b));
        assertEq(account.executionNonce(), 1);
        assertEq(app.hits(), 1);
    }

    function testSignedBatchExpiresAndDoesNotReviveAfterRestoringSigners() public {
        bytes memory data = _data(false);
        uint256 until = block.timestamp + 60;
        bytes memory old = _sig(aliceKey, account.signedExecutionHash(BASIC, data, until));
        _signed(_single(_proven(bob, bobKey)), aliceKey);
        _signed(_single(_proven(alice, aliceKey)), bobKey);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(BASIC, data, until, old);
        bytes memory fresh = _sig(aliceKey, account.signedExecutionHash(BASIC, data, until));
        vm.warp(until + 1);
        vm.expectRevert(Bootloader.Expired.selector);
        account.executeWithSignature(BASIC, data, until, fresh);
        assertEq(account.executionNonce(), 0);
        assertEq(app.hits(), 0);
    }

    function testSignedBatchRejectsSelfZeroEmptyAndTrailingBytes() public {
        WalletCall[] memory calls = new WalletCall[](1);
        calls[0] = WalletCall(address(account), 0, _fresh(bob));
        _invalidBatch(abi.encode(calls));
        calls[0].target = address(0);
        _invalidBatch(abi.encode(calls));
        _invalidBatch(abi.encode(new WalletCall[](0)));
        _invalidBatch(bytes.concat(_data(false), hex"00"));
        assertEq(account.executionNonce(), 0);
        assertEq(account.updateNonce(), 0);
        assertEq(app.hits(), 0);
    }

    function _invalidBatch(bytes memory data) private {
        bytes memory sig = _sig(aliceKey, account.signedExecutionHash(BASIC, data, DEADLINE));
        vm.expectRevert(Bootloader.InvalidApplication.selector);
        account.executeWithSignature(BASIC, data, DEADLINE, sig);
    }

    function testSignedBatchCannotBypassModeOrOneTimeRules() public {
        bytes memory data = _data(false);
        bytes memory sig = _sig(aliceKey, account.signedExecutionHash(NESTED, data, DEADLINE));
        vm.expectRevert(Bootloader.InvalidApplication.selector);
        account.executeWithSignature(NESTED, data, DEADLINE, sig);
        _installOnce();
        sig = _sig(bobKey, account.signedExecutionHash(BASIC, data, DEADLINE));
        vm.expectRevert(LeanAuth.RotationRequired.selector);
        account.executeWithSignature(BASIC, data, DEADLINE, sig);
        assertFalse(account.isRetired(bob));
        assertEq(app.hits(), 0);
        assertEq(account.executionNonce(), 0);
    }
}
