// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {YoavBunkerHandoff} from "../src/handoffs/BunkerHandoffs.sol";
import {LeanAuth} from "../src/LeanAuth.sol";
import {LeanHandoff} from "../src/handoffs/LeanHandoff.sol";
import {Signer} from "../src/Signer.sol";
import {BootSetup} from "./BootSetup.sol";
import {LeanSphincsSigner} from "lean/test/utils/LeanSphincsSigner.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {SimpleBunkerModeAccount} from "bunker/SimpleBunkerModeAccount.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";

contract BootloaderTest is BootSetup {
    function testDeterministicDeploymentAndNoReset() public {
        address predicted = deployer.getAddress(_list(alice));
        assertEq(predicted, address(account));
        assertNotEq(predicted, deployer.getAddress(_list(bob)));
        _signed(BootloaderCalls.pair(0, _proven(bob, bobKey), address(leanHandoff), _leanInit()), aliceKey);
        assertEq(_deployBoot(_list(alice)), predicted);
        vm.prank(address(0xaa));
        assertEq(deployer.createAccount(_list(alice)), predicted);
        assertEq(_target(), address(implementation));
        _assertMapped(predicted, _list(bob));
    }

    function testCounterfactualSignatureDeployment() public {
        address predicted = deployer.getAddress(_list(bob));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        deployer.createAccount(_list(bob));
        bytes memory execution = BootloaderCalls.single(0, _code());
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = _firstUpdateDigest(predicted, execution, deadline);
        bytes memory wrong = _sig(aliceKey, digest);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        deployer.createAndMigrate(_list(bob), execution, deadline, wrong);
        assertEq(predicted.code.length, 0);
        bytes memory invalid = BootloaderCalls.single(0, _implementation(address(leanHandoff), ""));
        bytes memory approval = _sig(bobKey, _firstUpdateDigest(predicted, invalid, deadline));
        vm.expectRevert(LeanHandoff.InvalidInitialization.selector);
        deployer.createAndMigrate(_list(bob), invalid, deadline, approval);
        assertEq(predicted.code.length, 0);

        bytes memory signature = _sig(bobKey, digest);
        address deployed = deployer.createAndMigrate(_list(bob), execution, deadline, signature);
        assertEq(predicted, deployed);
        account = Bootloader(payable(deployed));
        vm.expectRevert(LeanAuth.AlreadyInitialized.selector);
        deployer.createAndMigrate(_list(bob), execution, deadline, signature);
        assertEq(_target(), address(implementation));
        _assertMapped(deployed, _list(bob));
    }

    function _firstUpdateDigest(address predicted, bytes memory execution, uint256 deadline)
        private
        view
        returns (bytes32)
    {
        bytes32 state = keccak256(abi.encode(address(boot), uint256(0), _list(bob)));
        return _initialDigest(
            predicted,
            keccak256(
                abi.encode(
                    keccak256("SignedUpdate(bytes32 state,bytes execution,uint256 deadline)"),
                    state,
                    keccak256(execution),
                    deadline
                )
            )
        );
    }

    function testCounterfactualDeploymentAndValidationUpgrade() public {
        address predicted = deployer.getAddress(_list(bob));
        vm.deal(predicted, 1 ether);
        bytes memory init = abi.encodePacked(address(deployer), abi.encodeCall(deployer.createAccount, _list(bob)));
        PackedUserOperation memory op = _op(predicted, init, "");
        bytes memory execution = BootloaderCalls.single(0, _code());
        bytes32 digest = _firstValidationDigest(op, _list(bob), execution);
        op.signature = BootloaderCalls.validationSignature(execution, _sig(bobKey, digest));
        _handle(op);
        account = Bootloader(payable(predicted));
        assertEq(_target(), address(implementation));
        _assertMapped(predicted, _list(bob));
    }

    function testAllRoutesAndUpdateCombinations() public {
        for (uint256 route; route < 4; ++route) {
            for (uint256 mode; mode < 3; ++mode) {
                uint256 snapshot = vm.snapshotState();
                bytes memory execution = mode == 2
                    ? BootloaderCalls.pair(0, _proven(bob, bobKey), address(leanHandoff), _leanInit())
                    : BootloaderCalls.single(0, mode == 0 ? _code() : _proven(bob, bobKey));
                if (route < 2) _handle(_operation(execution, route == 1, aliceKey));
                if (route == 2) _signed(execution, aliceKey);
                if (route == 3) {
                    vm.prank(address(account));
                    (bool ok,) = address(account).call(execution);
                    assertTrue(ok);
                }
                assertEq(_target(), mode == 1 ? address(boot) : address(implementation));
                if (mode == 1) _assertNative(address(account), _list(bob));
                else _assertMapped(address(account), _list(mode == 0 ? alice : bob));
                assertTrue(vm.revertToState(snapshot));
            }
        }
    }

    function testNewLeanSignerCanSpendOldSignerCannot() public {
        _handle(
            _operation(
                BootloaderCalls.pair(0, _proven(bob, bobKey), address(leanHandoff), _leanInit()), false, aliceKey
            )
        );
        PackedUserOperation memory op = _pay(1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        op.signature = _sig(aliceKey, hash);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _sig(bobKey, hash);
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    function testBunkerInitializationAndRotation() public {
        SimpleBunkerModeAccount dest = new YoavBunkerHandoff(boot);
        (address coSigner, uint256 coKey) = makeAddrAndKey("co-signer");
        Signer[] memory keys = new Signer[](2);
        keys[0] = _list(alice)[0];
        keys[1] = _list(coSigner)[0];
        account = Bootloader(payable(_deployBoot(keys)));
        vm.deal(address(account), 5 ether);
        address emergency = makeAddr("emergency");
        keys[0] = _once(bob)[0];
        keys[1] = _once(emergency)[0];
        // The client explicitly chooses any-of on the new account. Both existing keys sign.
        address[] memory owners = new address[](2);
        (owners[0], owners[1]) = (bob, emergency);
        bytes memory execution = BootloaderCalls.both(0, keys, address(dest), abi.encodeCall(dest.initialize, owners));
        PackedUserOperation memory change = _operation(execution, true, aliceKey);
        _expectFailedOp("AA24 signature error");
        _handle(change);
        bytes32 digest = account.validationUpdateHash(entryPoint.getUserOpHash(change), execution);
        change.signature = bytes.concat(change.signature, _sig(coKey, digest));
        _handle(change);
        assertEq(_target(), address(dest));
        SimpleBunkerModeAccount bunker = SimpleBunkerModeAccount(payable(address(account)));
        assertEq(bunker.keys(alice), 0);
        assertEq(bunker.keys(bob), 1);
        assertEq(bunker.keys(emergency), 1);
        address fresh = makeAddr("fresh");
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](1);
        calls[0] = BaseAccount.Call(recipient, 1 ether, "");
        PackedUserOperation memory op =
            _op(address(account), "", abi.encodeCall(bunker.rotateAndExecute, (fresh, calls)));
        op.signature = _ecdsa(bobKey, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(bunker.keys(bob), 2);
        assertEq(bunker.keys(fresh), 1);
        assertEq(bunker.keys(emergency), 1);
        assertEq(recipient.balance, 1 ether);
        address[] memory attacker = new address[](1);
        attacker[0] = alice;
        vm.expectRevert();
        bunker.initialize(attacker);
    }

    function testHybridRealLeanSphincs() public {
        LeanSphincsSigner.Key memory key = _key("bootloader");
        account = Bootloader(payable(_deployBoot(_nativeHybrid(alice, key))));
        vm.deal(address(account), 1 ether);
        bytes memory execution = BootloaderCalls.single(0, _proven(bob, bobKey));
        PackedUserOperation memory op = _op(address(account), "", execution);
        bytes32 hash = account.executionHash(entryPoint.getUserOpHash(op));
        op.signature = _sig(aliceKey, hash);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _hybrid(aliceKey, key, hash);
        _handle(op);
        _assertNative(address(account), _list(bob));
    }
}
