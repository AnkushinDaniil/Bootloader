// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {Signer} from "../src/Signer.sol";
import {Vm} from "forge-std/Vm.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {SlotDerivation} from "@openzeppelin/contracts/utils/SlotDerivation.sol";
import {LeanSphincsSigner} from "lean/test/utils/LeanSphincsSigner.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {LeanHandoff} from "../src/handoffs/LeanHandoff.sol";
import {Test} from "forge-std/Test.sol";
import {IVerifier} from "lean/src/IVerifier.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IntegratedSetup} from "../src/integrated/IntegratedAuth.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";

contract Application {
    error Boom();
    uint256 public hits;

    function run() external {
        ++hits;
    }

    function fail() external pure {
        revert Boom();
    }

    function exhaust() external pure {
        assembly ("memory-safe") { for {} 1 {} {} }
    }
}

interface ILegacyAccount {
    function signers() external view returns (LeanHandoff.LegacySigner[] memory);
    function removeSigner(IVerifier verifier, bytes calldata key) external;
}

abstract contract BootSetup is Test {
    address internal constant SECP256K1_VERIFIER = address(0x81a1);
    EntryPoint internal entryPoint;
    address internal implementation;
    LeanHandoff internal leanHandoff;
    address internal bundler = makeAddr("bundler");
    address payable internal beneficiary = payable(makeAddr("beneficiary"));
    address payable internal recipient = payable(makeAddr("recipient"));
    address internal alice;
    uint256 internal aliceKey;
    Bootloader internal boot;
    IERC7913SignatureVerifier internal nativeEcdsa;
    BootloaderFactory internal deployer;
    Bootloader internal account;
    uint256 internal bobKey;
    address internal bob;

    Application internal app;
    uint256 internal constant DEADLINE = type(uint48).max;

    function setUp() public virtual {
        deployer = BootloaderFactory(deployCode("BootloaderFactory.sol:BootloaderFactory"));
        app = new Application();
        boot = deployer.implementation();
        nativeEcdsa = boot.ecdsaVerifier();
        address ep = address(boot.entryPoint());
        vm.setNonce(ep, 1);
        deployCodeTo("EntryPoint.sol:EntryPoint", ep);
        entryPoint = EntryPoint(payable(ep));
        assertEq(address(entryPoint.senderCreator()), deployer.senderCreator());
        implementation = deployCode("test/fixtures/LeanAccount.json", abi.encode(entryPoint));
        leanHandoff = _leanDestination();
        (alice, aliceKey) = makeAddrAndKey("alice");
        (bob, bobKey) = makeAddrAndKey("bob");
        account = Bootloader(payable(_deployBoot(_list(alice))));
        vm.deal(address(account), 5 ether);
    }

    function _deployBoot(Signer[] memory list) internal returns (address) {
        vm.prank(address(entryPoint.senderCreator()));
        return deployer.createAccount(list);
    }

    function _list(address who) internal view returns (Signer[] memory list) {
        list = new Signer[](1);
        list[0] = Signer(nativeEcdsa, abi.encodePacked(who));
    }

    function _leanDestination() internal returns (LeanHandoff) {
        return LeanHandoff(payable(deployCode("LeanHandoff.sol:LeanHandoff", abi.encode(boot, implementation))));
    }

    function _leanInit() internal view returns (bytes memory) {
        return abi.encodeCall(LeanHandoff.acceptSigners, implementation);
    }

    function _nativeHybrid(address who, LeanSphincsSigner.Key memory pq) internal view returns (Signer[] memory list) {
        list = new Signer[](2);
        list[0] = _list(who)[0];
        list[1] = Signer(boot.leanSphincsVerifier(), _publicKey(pq));
    }

    function _assertNative(address proxy, Signer[] memory expected) internal view {
        assertEq(abi.encode(Bootloader(payable(proxy)).signers()), abi.encode(expected));
    }

    function _assertMapped(address proxy, Signer[] memory beforeSwitch) internal view {
        LeanHandoff destination = leanHandoff;
        LeanHandoff.LegacySigner[] memory active = ILegacyAccount(proxy).signers();
        assertEq(abi.encode(active), abi.encode(destination.mappedSigners(beforeSwitch)));
        assertEq(active.length, beforeSwitch.length);
        for (uint256 i; i < active.length; ++i) {
            address expected = beforeSwitch[i].verifier == boot.ecdsaVerifier()
                ? address(destination.leanEcdsa())
                : address(destination.leanSphincs());
            assertEq(address(active[i].verifier), expected);
            assertNotEq(address(active[i].verifier), address(beforeSwitch[i].verifier));
            assertEq(active[i].key, beforeSwitch[i].key);
        }
    }

    function _target() internal view returns (address) {
        return address(uint160(uint256(vm.load(address(account), ERC1967Utils.IMPLEMENTATION_SLOT))));
    }

    function _keys(address owner) internal view returns (bytes memory) {
        return abi.encodeCall(Bootloader.updateSigners, _list(owner));
    }

    function _code() internal view returns (bytes memory) {
        return abi.encodeCall(Bootloader.updateImplementation, (address(leanHandoff), _leanInit()));
    }

    function _key(string memory label) internal pure returns (LeanSphincsSigner.Key memory) {
        return LeanSphincsSigner.keygen(keccak256(bytes(label)), 5);
    }

    function _publicKey(LeanSphincsSigner.Key memory key) internal pure returns (bytes memory) {
        return abi.encodePacked(key.pkSeed, key.pkRoot);
    }

    function _ecdsa(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _pack(bytes memory signature) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(signature.length), signature);
    }

    function _hybrid(uint256 key, LeanSphincsSigner.Key memory pq, bytes32 digest)
        internal
        pure
        returns (bytes memory)
    {
        return bytes.concat(_sig(key, digest), _pack(LeanSphincsSigner.sign(pq, digest, 0)));
    }

    function _op(address sender, bytes memory code, bytes memory data)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.nonce = entryPoint.getNonce(sender, 0);
        op.initCode = code;
        op.callData = data;
        op.accountGasLimits = bytes32((uint256(1_500_000) << 128) | 1_000_000);
        op.preVerificationGas = 150_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
    }

    function _pay(uint256 amount) internal view returns (PackedUserOperation memory) {
        return _op(address(account), "", abi.encodeCall(BaseAccount.execute, (recipient, amount, "")));
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
    }

    function _expectFailedOp(string memory reason) internal {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, reason));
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
            op.signature = _sig(key, account.executionHash(hash));
        }
    }

    function _compatible() internal returns (Bootloader) {
        IntegratedSetup.Verifiers memory v = IntegratedSetup.Verifiers(
            boot.ecdsaVerifier(), boot.leanSphincsVerifier(), boot.frameLogic(), boot.oneTime()
        );
        return Bootloader(payable(deployCode("Bootloader.sol:Bootloader", abi.encode(v))));
    }

    // Client calculations are independent of the account's hash helpers. The
    // proxy does not exist at signing time.
    function _initialDigest(address predicted, bytes32 message) internal view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("Bootloader"),
                keccak256("1"),
                block.chainid,
                predicted
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domain, message));
    }

    function _firstValidationDigest(PackedUserOperation memory op, Signer[] memory initial, bytes memory execution)
        internal
        view
        returns (bytes32)
    {
        bytes32 state = keccak256(abi.encode(address(boot), uint256(0), initial));
        return _initialDigest(
            op.sender,
            keccak256(
                abi.encode(
                    keccak256("ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)"),
                    bytes4("BL01"),
                    state,
                    entryPoint.getUserOpHash(op),
                    keccak256(execution)
                )
            )
        );
    }

    function _epoch() internal view returns (uint256) {
        return uint256(vm.load(address(account), SlotDerivation.erc7201Slot("bootloader.storage.UpdateNonce")));
    }

    function _once(address owner) internal view returns (Signer[] memory list) {
        list = _list(owner);
        list[0].verifier = boot.oneTime();
    }

    function _fresh(address owner) internal view returns (bytes memory) {
        return abi.encodeCall(Bootloader.updateSigners, _once(owner));
    }

    function _proven(address owner, uint256 key) internal view returns (bytes memory) {
        Signer[] memory next = _list(owner);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _ecdsa(key, account.keyProofHash(keccak256(abi.encode(next)), 0));
        return BootloaderCalls.signers(next, proofs);
    }

    function _implementation(address target, bytes memory init) internal pure returns (bytes memory) {
        return abi.encodeCall(Bootloader.updateImplementation, (target, init));
    }

    function _single(bytes memory call) internal view returns (bytes memory) {
        return BootloaderCalls.single(account.updateNonce(), call);
    }

    function _installOnce() internal {
        _signed(_single(_fresh(bob)), aliceKey);
        assertEq(account.updateNonce(), 1);
    }

    function _signed(bytes memory execution, uint256 key) internal {
        bytes memory sig = _sig(key, account.signedUpdateHash(execution, DEADLINE));
        account.executeWithSignature(execution, DEADLINE, sig);
    }

    function _calls(bytes memory payload) internal view returns (BaseAccount.Call[] memory calls) {
        calls = new BaseAccount.Call[](1);
        calls[0] = BaseAccount.Call(address(app), 0, payload);
    }

    function _batch(bytes memory payload) internal view returns (bytes memory) {
        return abi.encodeCall(Bootloader.execute, (bytes32(bytes1(0x01)), abi.encode(_calls(payload))));
    }

    function _lean(bytes memory payload) internal view returns (bytes memory) {
        return abi.encodeCall(BaseAccount.execute, (address(app), 0, payload));
    }

    function _validated(bytes memory execution, bytes memory application, uint256 key)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(address(account), "", application);
        _authorize(op, execution, key);
    }

    function _authorize(PackedUserOperation memory op, bytes memory execution, uint256 key) internal view {
        bytes32 hash = account.validationUpdateHash(entryPoint.getUserOpHash(op), execution);
        op.signature = BootloaderCalls.validationSignature(execution, _sig(key, hash));
    }

    function _handleTwo(PackedUserOperation memory first, PackedUserOperation memory second) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        (ops[0], ops[1]) = (first, second);
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
    }

    function _expectValidationRevert(uint256 index, bytes memory reason) internal {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, index, "AA23 reverted", reason));
    }

    function _receipt(PackedUserOperation memory op, bool success) internal {
        bytes32 hash = entryPoint.getUserOpHash(op);
        vm.recordLogs();
        _handle(op);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 count;
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory item = logs[i];
            if (item.emitter != address(entryPoint) || item.topics[0] != IEntryPoint.UserOperationEvent.selector) {
                continue;
            }
            assertEq(item.topics[1], hash);
            assertEq(address(uint160(uint256(item.topics[2]))), address(account));
            (uint256 nonce, bool actual,,) = abi.decode(item.data, (uint256, bool, uint256, uint256));
            assertEq(nonce, op.nonce);
            assertEq(actual, success);
            count++;
        }
        assertEq(count, 1);
        assertEq(entryPoint.getNonce(address(account), 0), op.nonce + 1);
    }
}
