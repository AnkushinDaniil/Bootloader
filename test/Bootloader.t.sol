// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {LeanAccountFactory} from "lean/src/LeanAccountFactory.sol";
import {Setup} from "lean/test/utils/Setup.sol";
import {LeanAccount} from "lean/src/LeanAccount.sol";
import {LeanSphincsSigner} from "lean/test/utils/LeanSphincsSigner.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {SimpleBunkerModeAccount} from "bunker/SimpleBunkerModeAccount.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";

abstract contract BootSetup is Setup {
    Bootloader internal boot;
    BootloaderFactory internal deployer;
    Bootloader internal account;
    uint256 internal bobKey;
    address internal bob;

    function setUp() public virtual override {
        deployer = new BootloaderFactory();
        boot = deployer.implementation();
        address ep = address(boot.entryPoint());
        vm.setNonce(ep, 1);
        deployCodeTo("EntryPoint.sol:EntryPoint", ep);
        entryPoint = EntryPoint(payable(ep));
        assertEq(address(entryPoint.senderCreator()), deployer.senderCreator());
        ecdsaVerifier = boot.ecdsaVerifier();
        leanSphincsVerifier = boot.leanSphincsVerifier();
        implementation = new LeanAccount(entryPoint);
        factory = new LeanAccountFactory(implementation, ecdsaVerifier, leanSphincsVerifier);
        (alice, aliceKey) = makeAddrAndKey("alice");
        (bob, bobKey) = makeAddrAndKey("bob");
        account = Bootloader(payable(_deployBoot(_list(alice))));
        vm.deal(address(account), 5 ether);
    }

    function _deployBoot(LeanAccount.Signer[] memory list) internal returns (address) {
        vm.prank(address(entryPoint.senderCreator()));
        return deployer.createAccount(list);
    }

    function _list(address who) internal view returns (LeanAccount.Signer[] memory list) {
        list = new LeanAccount.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(who));
    }

    function _target() internal view returns (address) {
        return address(uint160(uint256(vm.load(address(account), ERC1967Utils.IMPLEMENTATION_SLOT))));
    }

    function _keys(address owner) internal view returns (bytes memory) {
        return abi.encodeCall(Bootloader.updateSigners, _list(owner));
    }

    function _code() internal view returns (bytes memory) {
        return abi.encodeCall(Bootloader.updateImplementation, (address(implementation), ""));
    }

    function _sig(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        return _pack(_ecdsa(key, digest));
    }

    function _operation(bytes memory execution, bool validation, uint256 key)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(address(account), "", validation ? bytes("") : execution);
        bytes32 hash = entryPoint.getUserOpHash(op);
        if (validation) {
            op.signature = BootloaderCalls.validationSignature(
                execution, _sig(key, account.validationUpdateHash(hash, execution))
            );
        } else {
            op.signature = _sig(key, hash);
        }
    }

    function _relay(bytes memory execution, uint256 key) internal {
        uint256 deadline = block.timestamp + 1 days;
        bytes memory sig = _sig(key, account.signedUpdateHash(execution, deadline));
        account.executeWithSignature(execution, deadline, sig);
    }
}

contract BootloaderTest is BootSetup {
    function testDeterministicDeploymentAndNoReset() public {
        address predicted = deployer.getAddress(_list(alice));
        assertEq(predicted, address(account));
        assertNotEq(predicted, deployer.getAddress(_list(bob)));
        _relay(BootloaderCalls.both(0, _list(bob), address(implementation), ""), aliceKey);
        assertEq(_deployBoot(_list(alice)), predicted);
        assertEq(_target(), address(implementation));
        _assertSigners(LeanAccount(payable(predicted)), _list(bob));
    }

    function testCounterfactualSignatureDeployment() public {
        address predicted = deployer.getAddress(_list(bob));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        deployer.createAccount(_list(bob));
        bytes memory execution = BootloaderCalls.single(0, _code());
        uint256 deadline = block.timestamp + 1 days;
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("Bootloader"),
                keccak256("1"),
                block.chainid,
                predicted
            )
        );
        bytes32 message = keccak256(
            abi.encode(keccak256("SignedUpdate(bytes execution,uint256 deadline)"), keccak256(execution), deadline)
        );
        bytes32 digest = keccak256(abi.encodePacked(hex"1901", domain, message));
        bytes memory wrong = _sig(aliceKey, digest);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        deployer.deployWithSignature(_list(bob), execution, deadline, wrong);
        assertEq(predicted.code.length, 0);
        address deployed = deployer.deployWithSignature(_list(bob), execution, deadline, _sig(bobKey, digest));
        assertEq(predicted, deployed);
        account = Bootloader(payable(deployed));
        assertEq(_target(), address(implementation));
        _assertSigners(LeanAccount(payable(deployed)), _list(bob));
    }

    function testCounterfactualDeploymentAndValidationUpgrade() public {
        address predicted = deployer.getAddress(_list(bob));
        vm.deal(predicted, 1 ether);
        bytes memory init = abi.encodePacked(address(deployer), abi.encodeCall(deployer.createAccount, _list(bob)));
        PackedUserOperation memory op = _op(predicted, init, "");
        bytes memory execution = BootloaderCalls.single(0, _code());
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("Bootloader"),
                keccak256("1"),
                block.chainid,
                predicted
            )
        );
        bytes32 message = keccak256(
            abi.encode(
                keccak256("ValidationUpdate(bytes32 userOpHash,bytes execution)"),
                entryPoint.getUserOpHash(op),
                keccak256(execution)
            )
        );
        op.signature = BootloaderCalls.validationSignature(
            execution, _sig(bobKey, keccak256(abi.encodePacked(hex"1901", domain, message)))
        );
        _handle(op);
        account = Bootloader(payable(predicted));
        assertEq(_target(), address(implementation));
        _assertSigners(LeanAccount(payable(predicted)), _list(bob));
    }

    function testAllRoutesAndUpdateCombinations() public {
        for (uint256 route; route < 4; ++route) {
            for (uint256 mode; mode < 3; ++mode) {
                uint256 snapshot = vm.snapshotState();
                bytes memory execution = mode == 2
                    ? BootloaderCalls.both(0, _list(bob), address(implementation), "")
                    : BootloaderCalls.single(0, mode == 0 ? _code() : _keys(bob));
                if (route < 2) _handle(_operation(execution, route == 1, aliceKey));
                if (route == 2) _relay(execution, aliceKey);
                if (route == 3) {
                    vm.prank(address(account));
                    (bool ok,) = address(account).call(execution);
                    assertTrue(ok);
                }
                assertEq(_target(), mode == 1 ? address(boot) : address(implementation));
                _assertSigners(LeanAccount(payable(address(account))), _list(mode == 0 ? alice : bob));
                assertTrue(vm.revertToState(snapshot));
            }
        }
    }

    function testNewLeanSignerCanSpendOldSignerCannot() public {
        _handle(_operation(BootloaderCalls.both(0, _list(bob), address(implementation), ""), false, aliceKey));
        PackedUserOperation memory op = _pay(LeanAccount(payable(address(account))), 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        op.signature = _sig(aliceKey, hash);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _sig(bobKey, hash);
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    function testBunkerInitializationAndRotation() public {
        SimpleBunkerModeAccount dest = new SimpleBunkerModeAccount(entryPoint);
        (address coSigner, uint256 coKey) = makeAddrAndKey("co-signer");
        LeanAccount.Signer[] memory keys = new LeanAccount.Signer[](2);
        keys[0] = _list(alice)[0];
        keys[1] = _list(coSigner)[0];
        account = Bootloader(payable(_deployBoot(keys)));
        vm.deal(address(account), 5 ether);
        address emergency = makeAddr("emergency");
        keys[0] = _list(bob)[0];
        keys[1] = _list(emergency)[0];
        bytes memory execution = BootloaderCalls.bunkerAnyOf(0, address(dest), boot.ecdsaVerifier(), keys);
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
        account = Bootloader(payable(_deployBoot(_hybridSigners(alice, key))));
        vm.deal(address(account), 1 ether);
        bytes memory execution = BootloaderCalls.single(0, _keys(bob));
        PackedUserOperation memory op = _op(address(account), "", execution);
        bytes32 hash = entryPoint.getUserOpHash(op);
        op.signature = _sig(aliceKey, hash);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _hybrid(aliceKey, key, hash);
        _handle(op);
        _assertSigners(LeanAccount(payable(address(account))), _list(bob));
    }
}
