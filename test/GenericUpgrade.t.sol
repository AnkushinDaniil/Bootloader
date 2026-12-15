// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "lean/src/IVerifier.sol";
import {Signer} from "../src/Signer.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {IAccountExecute} from "account-abstraction/interfaces/IAccountExecute.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {BootSetup, ILegacyAccount} from "./BootSetup.sol";

/// @dev An unrelated UUPS destination with no Bootloader getters or batch ABI.
/// This fixture exercises only the handoff and the first EntryPoint dispatch.
contract IndependentAccount is UUPSUpgradeable {
    address private immutable entryPoint;
    uint256 public setting;

    error BadSetting();

    constructor(address ep) {
        entryPoint = ep;
    }

    function configure(uint256 value) external onlyProxy {
        require(msg.sender == address(this));
        setting = value;
        require(value < 100, BadSetting());
    }

    function forward(address target, bytes calldata data) external onlyProxy {
        require(msg.sender == entryPoint);
        Address.functionCall(target, data);
    }

    function _authorizeUpgrade(address) internal view override {
        require(msg.sender == address(this));
    }
}

contract GenericUpgradeTest is BootSetup {
    IndependentAccount private destination;

    function setUp() public override {
        super.setUp();
        destination = new IndependentAccount(address(entryPoint));
    }

    function testUnregisteredTargetWithNoSetupOrSignerGetters() public {
        address predicted = deployer.getAddress(_list(alice));
        _signed(_single(_implementation(address(destination), "")), aliceKey);
        assertEq(address(account), predicted);
        assertEq(deployer.getAddress(_list(alice)), predicted);
        assertEq(_target(), address(destination));
        assertEq(_epoch(), 1);
        assertEq(IndependentAccount(predicted).setting(), 0);
    }

    function testDestinationOwnsSetupAndApplicationABI() public {
        bytes memory init = abi.encodeCall(destination.configure, 42);
        bytes memory change = _single(_implementation(address(destination), init));
        bytes memory action = abi.encodeCall(destination.forward, (address(app), abi.encodeCall(app.fail, ())));
        vm.expectCall(address(destination), init, 1);
        vm.expectCall(address(account), action, 1);
        vm.expectCall(address(app), abi.encodeCall(app.fail, ()), 1);
        _receipt(_validated(change, action, aliceKey), false);
        assertEq(_target(), address(destination));
        assertEq(_epoch(), 1);
        assertEq(IndependentAccount(address(account)).setting(), 42);
    }

    function testRevertingSetupCancelsPairAndApplication() public {
        bytes memory init = abi.encodeCall(destination.configure, 100);
        bytes memory change = BootloaderCalls.pair(0, _proven(bob, bobKey), address(destination), init);
        bytes memory action = abi.encodeCall(destination.forward, (address(app), abi.encodeCall(app.run, ())));
        PackedUserOperation memory op = _validated(change, action, aliceKey);
        vm.expectCall(address(destination), init, 1);
        vm.expectCall(address(account), action, 0);
        _expectValidationRevert(0, abi.encodeWithSelector(IndependentAccount.BadSetting.selector));
        _handle(op);
        assertEq(_target(), address(boot));
        assertEq(_epoch(), 0);
        assertEq(vm.load(address(account), bytes32(0)), 0);
        _assertNative(address(account), _list(alice));
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        assertEq(app.hits(), 0);
    }

    function testSetupCannotRedirectTheSignedImplementation() public {
        bytes memory redirect = abi.encodeCall(destination.upgradeToAndCall, (address(implementation), ""));
        bytes memory change = _single(_implementation(address(destination), redirect));
        PackedUserOperation memory op = _validated(change, "", aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(Bootloader.InvalidImplementation.selector));
        _handle(op);
        assertEq(_target(), address(boot));
        assertEq(_epoch(), 0);
    }

    function testSetupCannotChangeLeanSignersDuringImplementationOnlyUpdate() public {
        Signer[] memory list = new Signer[](2);
        list[0] = _list(alice)[0];
        list[1] = _list(bob)[0];
        account = Bootloader(payable(_deployBoot(list)));
        vm.deal(address(account), 1 ether);

        // Lean's removeSigner would succeed under the initializer's self-call.
        address raw = implementation;
        bytes memory init =
            abi.encodeCall(ILegacyAccount.removeSigner, (IVerifier(address(list[0].verifier)), list[0].key));
        bytes memory change = _single(_implementation(raw, init));
        PackedUserOperation memory op = _validated(change, _lean(abi.encodeCall(app.run, ())), aliceKey);
        bytes32 hash = account.validationUpdateHash(entryPoint.getUserOpHash(op), change);
        op.signature = bytes.concat(op.signature, _sig(bobKey, hash));
        vm.expectCall(raw, init, 1);
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        _expectValidationRevert(0, abi.encodeWithSelector(Bootloader.InvalidImplementation.selector));
        _handle(op);
        _assertNative(address(account), list);
        assertEq(_target(), address(boot));
        assertEq(_epoch(), 0);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
    }

    function testWrongProxiableSlotRejected() public {
        vm.mockCall(address(destination), abi.encodeCall(destination.proxiableUUID, ()), abi.encode(bytes32(0)));
        bytes memory change = _single(_implementation(address(destination), ""));
        PackedUserOperation memory op = _validated(change, "", aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(Bootloader.InvalidImplementation.selector));
        _handle(op);
        assertEq(_target(), address(boot));
        assertEq(_epoch(), 0);
    }

    function testEntryPointCannotRewriteSignedFollowUp() public {
        bytes memory change = _single(_implementation(address(destination), ""));
        bytes memory action = abi.encodePacked(IAccountExecute.executeUserOp.selector);
        PackedUserOperation memory op = _validated(change, action, aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(Bootloader.InvalidApplication.selector));
        _handle(op);
        assertEq(_target(), address(boot));
        assertEq(_epoch(), 0);
    }
}
