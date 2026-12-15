// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {Signer} from "../../src/Signer.sol";
import {CanonicalBootloader} from "../../src/core/CanonicalBootloader.sol";
import {CanonicalDeployer} from "../../src/core/CanonicalDeployer.sol";
import {AccountUpdates} from "../../src/core/AccountUpdates.sol";
import {TransportAccount} from "../../src/transports/TransportAccount.sol";
import {Account4337} from "../../src/transports/Account4337.sol";
import {FrameClaims, AccountFrames} from "../../src/transports/AccountFrames.sol";
import {AccountDual} from "../../src/transports/AccountDual.sol";
import {FactoryAdapter, Factory4337, FactoryFrames} from "../../src/transports/FactoryAdapters.sol";

contract Marker {
    uint256 public hits;
    address public lastCaller;

    error Failed();

    function mark() external {
        ++hits;
        lastCaller = msg.sender;
    }

    function exhaust() external pure {
        assembly ("memory-safe") { for {} 1 {} {} }
    }

    function fail() external pure {
        revert Failed();
    }
}

/// @dev Client encoders here intentionally construct the counterfactual typed hashes locally.
abstract contract PrototypeSetup is Test {
    address internal constant EP = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;
    address internal constant BUNDLER = address(0xb00001);
    address internal constant FRAME_CALLER = address(0xaa);
    uint256 internal constant OWNER_KEY = 0xa11ce;
    uint256 internal constant OTHER_KEY = 0xb0b;
    uint256 internal constant DEADLINE = type(uint48).max;
    bytes32 internal constant BASIC = bytes32(bytes1(0x01));
    EntryPoint internal ep;
    CanonicalDeployer internal issuer;
    CanonicalBootloader internal core;
    Account4337 internal only4337;
    AccountDual internal dual;
    AccountFrames internal onlyFrames;
    FrameClaims internal claims;
    Factory4337 internal adapter4337;
    FactoryFrames internal adapterFrames;
    Marker internal marker;
    address internal owner;
    address internal other;
    address internal proxy;
    TransportAccount internal account;

    function setUp() public virtual {
        _base();
        _setup4337();
        _setupFrames();
        dual = AccountDual(payable(_deploy("AccountDual.sol:AccountDual", abi.encode(claims))));
    }

    function _base() internal {
        vm.etch(
            CREATE2_FACTORY,
            hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
        );
        issuer = CanonicalDeployer(_deploy("CanonicalDeployer.sol:CanonicalDeployer", ""));
        core = issuer.implementation();
        marker = new Marker();
        owner = vm.addr(OWNER_KEY);
        other = vm.addr(OTHER_KEY);
        proxy = issuer.getAddress(_list(owner));
        account = TransportAccount(payable(proxy));
        vm.deal(proxy, 5 ether);
    }

    function _setup4337() internal {
        only4337 = Account4337(payable(_deploy("Account4337.sol:Account4337", abi.encode(core))));
        vm.setNonce(EP, 1);
        deployCodeTo("EntryPoint.sol:EntryPoint", EP);
        ep = EntryPoint(payable(EP));
        adapter4337 =
            Factory4337(_deploy("FactoryAdapters.sol:Factory4337", abi.encode(issuer, address(ep.senderCreator()))));
    }

    function _setupFrames() internal virtual {
        claims = FrameClaims(_deploy("AccountFrames.sol:FrameClaims", abi.encode(core)));
        onlyFrames = AccountFrames(payable(_deploy("AccountFrames.sol:AccountFrames", abi.encode(claims))));
        adapterFrames = FactoryFrames(_deploy("FactoryAdapters.sol:FactoryFrames", abi.encode(issuer)));
    }

    function _deploy(string memory artifact, bytes memory args) internal returns (address predicted) {
        bytes memory init = bytes.concat(vm.getCode(artifact), args);
        predicted = vm.computeCreate2Address(0, keccak256(init), CREATE2_FACTORY);
        (bool ok, bytes memory out) = CREATE2_FACTORY.call(bytes.concat(bytes32(0), init));
        assertTrue(ok && predicted.code.length != 0);
        assertEq(address(bytes20(out)), predicted);
    }

    function _list(address who) internal view returns (Signer[] memory list) {
        list = new Signer[](1);
        list[0] = Signer(core.ecdsaVerifier(), abi.encodePacked(who));
    }

    function _once(address who) internal view returns (Signer[] memory list) {
        list = _list(who);
        list[0].verifier = core.oneTime();
    }

    function _target() internal view returns (address) {
        return address(uint160(uint256(vm.load(proxy, ERC1967Utils.IMPLEMENTATION_SLOT))));
    }

    function _typed(address sender, bytes32 message) internal view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("Bootloader"),
                keccak256("1"),
                block.chainid,
                sender
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domain, message));
    }

    function _raw(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _pack(bytes memory raw) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(raw.length), raw);
    }

    function _sig(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        return _pack(_raw(key, digest));
    }

    function _single(uint256 epoch, bytes memory update) internal pure returns (bytes memory) {
        bytes[] memory calls = new bytes[](1);
        calls[0] = update;
        return abi.encodeCall(AccountUpdates.executeUpdates, (epoch, calls));
    }

    function _pair(uint256 epoch, bytes memory keys, bytes memory code) internal pure returns (bytes memory) {
        bytes[] memory calls = new bytes[](2);
        (calls[0], calls[1]) = (keys, code);
        return abi.encodeCall(AccountUpdates.executeUpdates, (epoch, calls));
    }

    function _keys(Signer[] memory next) internal pure returns (bytes memory) {
        return abi.encodeCall(AccountUpdates.updateSigners, next);
    }

    function _proven(address who, uint256 key) internal view returns (bytes memory) {
        Signer[] memory next = _list(who);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _raw(key, account.keyProofHash(keccak256(abi.encode(next)), 0));
        return bytes.concat(_keys(next), abi.encode(proofs));
    }

    function _code(address target, bytes memory init) internal pure returns (bytes memory) {
        return abi.encodeCall(AccountUpdates.updateImplementation, (target, init));
    }

    function _activate(Signer[] memory installed) internal pure returns (bytes memory) {
        return abi.encodeCall(TransportAccount.activate, keccak256(abi.encode(installed)));
    }

    function _setup(address target) internal view returns (bytes memory) {
        return _single(0, _code(target, _activate(_list(owner))));
    }

    function _installationHash(address route, Signer[] memory initial, bytes memory execution)
        internal
        view
        returns (bytes32)
    {
        bytes32 state = keccak256(abi.encode(address(core), uint256(0), initial));
        return _typed(
            issuer.getAddress(initial),
            keccak256(
                abi.encode(
                    keccak256("Install(bytes32 state,address route,bytes execution)"),
                    state,
                    route,
                    keccak256(execution)
                )
            )
        );
    }

    function _approval(address route, bytes memory setup) internal view returns (bytes memory) {
        return _sig(OWNER_KEY, _installationHash(route, _list(owner), setup));
    }

    function _direct(address target) internal {
        bytes memory setup = _setup(target);
        bytes memory approval = _approval(address(this), setup);
        assertEq(issuer.createAndMigrate(_list(owner), setup, approval), proxy);
        assertEq(_target(), target);
        assertEq(account.initialAuthority(), account.authorityHash());
    }

    function _signed(bytes memory execution, uint256 key) internal {
        bytes memory approval = _sig(key, account.signedUpdateHash(execution, DEADLINE));
        account.executeWithSignature(execution, DEADLINE, approval);
    }

    function _app(bytes memory payload) internal view returns (bytes memory) {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(marker), 0, payload);
        return abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls)));
    }

    function _mark() internal view returns (bytes memory) {
        return _app(abi.encodeCall(marker.mark, ()));
    }

    function _op(address sender, bytes memory initCode, bytes memory app)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.nonce = ep.getNonce(sender, 0);
        op.initCode = initCode;
        op.callData = app;
        op.accountGasLimits = bytes32((uint256(480_000) << 128) | 180_000);
        op.preVerificationGas = 60_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
    }

    function _executionHash(PackedUserOperation memory op, bytes32 state) internal view returns (bytes32) {
        return _typed(
            op.sender,
            keccak256(abi.encode(keccak256("Execution(bytes32 state,bytes32 userOpHash)"), state, ep.getUserOpHash(op)))
        );
    }

    function _firstOp() internal view returns (PackedUserOperation memory op) {
        Signer[] memory initial = _list(owner);
        bytes memory setup = _setup(address(only4337));
        // The installation signature goes into initCode BEFORE the UserOp hash exists.
        bytes memory approval = _approval(address(adapter4337), setup);
        bytes memory initCode = abi.encodePacked(
            address(adapter4337), abi.encodeCall(FactoryAdapter.createAccount, (initial, setup, approval))
        );
        op = _op(proxy, initCode, _mark());
        bytes32 state = keccak256(abi.encode(address(only4337), uint256(1), initial));
        op.signature = _sig(OWNER_KEY, _executionHash(op, state));
    }

    function _ordinary() internal view returns (PackedUserOperation memory op) {
        op = _op(proxy, "", _mark());
        op.signature = _sig(OWNER_KEY, _executionHash(op, account.authorityHash()));
    }

    function _authorize(PackedUserOperation memory op, bytes memory change, uint256 key) internal view {
        bytes32 digest = Account4337(payable(proxy)).validationUpdateHash(ep.getUserOpHash(op), change);
        op.signature = abi.encodePacked(bytes4("BL01"), uint32(change.length), change, _sig(key, digest));
    }

    function _update(bytes memory change, bytes memory app, uint256 key)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(proxy, "", app);
        _authorize(op, change, key);
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(BUNDLER, BUNDLER);
        ep.handleOps(ops, payable(BUNDLER));
    }

    function _bundle(PackedUserOperation memory a, PackedUserOperation memory b) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        (ops[0], ops[1]) = (a, b);
        vm.prank(BUNDLER, BUNDLER);
        ep.handleOps(ops, payable(BUNDLER));
    }

    function _receipt(PackedUserOperation memory op, bool expected) internal returns (uint256 used) {
        vm.recordLogs();
        _handle(op);
        return _readEvent(op, expected);
    }

    function _readEvent(PackedUserOperation memory op, bool expected) internal view returns (uint256 used) {
        Vm.Log[] memory items = vm.getRecordedLogs();
        bytes32 hash = ep.getUserOpHash(op);
        uint256 seen;
        for (uint256 i; i < items.length; ++i) {
            Vm.Log memory item = items[i];
            if (item.emitter != EP || item.topics[0] != IEntryPoint.UserOperationEvent.selector) continue;
            assertEq(item.topics[1], hash);
            assertEq(address(uint160(uint256(item.topics[2]))), op.sender);
            (uint256 nonce, bool success,, uint256 actualGasUsed) =
                abi.decode(item.data, (uint256, bool, uint256, uint256));
            assertEq(nonce, op.nonce);
            assertEq(success, expected);
            used = actualGasUsed;
            ++seen;
        }
        assertEq(seen, 1);
        assertEq(ep.getNonce(op.sender, 0), op.nonce + 1);
    }
}
