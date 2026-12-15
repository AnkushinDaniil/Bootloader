// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Signer, Signers} from "../src/Signer.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {LeanAuth} from "../src/LeanAuth.sol";
import {BootSetup} from "./BootSetup.sol";
import {StandardOnly} from "./StandardOnly.sol";

/// @dev Return raw bytes to exercise ABI mismatches that a typed Solidity mock cannot produce.
contract InvalidReply {
    uint256 private immutable kind;

    constructor(uint256 response) {
        kind = response;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        require(bytes4(input) == 0x024ad318);
        if (kind == 0) revert();
        if (kind == 1) return "";
        if (kind == 2) return hex"024ad318";
        if (kind == 3) return abi.encode(bytes4(0xdeadbeef));
        if (kind == 4) return abi.encode(true);
        return abi.encode(bytes32(bytes4(0x024ad318)) | bytes32(uint256(1)));
    }
}

contract NativeVerifiersTest is BootSetup {
    StandardOnly private standard;

    function setUp() public override {
        super.setUp();
        standard = new StandardOnly();
    }

    function _sample(bytes memory key, bytes32 digest) private pure returns (bytes memory) {
        return abi.encodePacked(bytes1(0xa5), keccak256(key), digest);
    }

    function _custom(bytes memory key) private view returns (Signer[] memory list) {
        list = new Signer[](1);
        list[0] = Signer(standard, key);
    }

    function testBuiltInVerifierIdentitiesAndRawECDSA() public view {
        assertEq(IERC7913SignatureVerifier.verify.selector, bytes4(0x024ad318));
        IERC7913SignatureVerifier once = boot.oneTime();
        assertNotEq(address(nativeEcdsa), address(once));
        assertEq(address(nativeEcdsa).codehash, address(once).codehash);
        bytes memory key = abi.encodePacked(alice);
        bytes32 digest = keccak256("raw digest");
        bytes memory signature = _ecdsa(aliceKey, digest);
        assertEq(nativeEcdsa.verify(key, digest, signature), bytes4(0x024ad318));
        assertEq(once.verify(key, digest, signature), bytes4(0x024ad318));
        assertEq(nativeEcdsa.verify(key, digest, _pack(signature)), bytes4(0xffffffff));
        assertEq(once.verify(abi.encodePacked(bob), digest, signature), bytes4(0xffffffff));
        assertEq(nativeEcdsa.verify(key, bytes32(0), signature), bytes4(0xffffffff));
        assertEq(nativeEcdsa.verify(hex"ff", digest, signature), bytes4(0xffffffff));
        assertEq(Signers.credential(_list(alice)[0]), bytes.concat(bytes20(address(nativeEcdsa)), bytes20(alice)));
        assertFalse(Signers.verify(Signer(IERC7913SignatureVerifier(alice), ""), digest, signature));
    }

    function testStandardOnlyCounterfactualFirstUse() public {
        bytes memory raw = hex"c0ffee";
        Signer[] memory initial = _custom(raw);
        address predicted = deployer.getAddress(initial);
        vm.deal(predicted, 1 ether);
        bytes memory init = abi.encodePacked(address(deployer), abi.encodeCall(deployer.createAccount, initial));
        bytes memory rotation = BootloaderCalls.single(0, _fresh(bob));
        PackedUserOperation memory op = _op(predicted, init, _batch(abi.encodeCall(app.run, ())));
        bytes32 digest = _firstValidationDigest(op, initial, rotation);
        bytes memory rawSignature = _sample(raw, digest);
        op.signature = BootloaderCalls.validationSignature(rotation, _pack(rawSignature));
        vm.expectCall(address(standard), abi.encodeCall(standard.verify, (raw, digest, rawSignature)), 1);
        account = Bootloader(payable(predicted));
        _receipt(op, true);
        assertEq(app.hits(), 1);
        assertEq(account.updateNonce(), 1);
        _assertNative(predicted, _once(bob));
    }

    function testStandardOnlyProofThenCurrentSignature() public {
        bytes memory raw = hex"123456";
        Signer[] memory next = _custom(raw);
        bytes[] memory proofs = new bytes[](1);
        bytes32 digest = account.keyProofHash(keccak256(abi.encode(next)), 0);
        proofs[0] = _sample(raw, digest);
        vm.expectCall(address(standard), abi.encodeCall(standard.verify, (raw, digest, proofs[0])), 1);
        _signed(_single(BootloaderCalls.signers(next, proofs)), aliceKey);
        _assertNative(address(account), next);
        bytes memory change = _single(_fresh(bob));
        bytes32 approval = account.signedUpdateHash(change, DEADLINE);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.executeWithSignature(change, DEADLINE, _pack(proofs[0]));
        account.executeWithSignature(change, DEADLINE, _pack(_sample(raw, approval)));
        _assertNative(address(account), _once(bob));
        assertEq(account.updateNonce(), 2);
    }

    function testEveryNonMagicResponseFailsAuthorizationAndProof() public {
        Bootloader original = account;
        vm.expectCall(address(app), abi.encodeCall(app.run, ()), 0);
        for (uint256 i; i < 6; ++i) {
            Signer[] memory list = _custom(hex"01");
            list[0].verifier = IERC7913SignatureVerifier(address(new InvalidReply(i)));
            account = Bootloader(payable(_deployBoot(list)));
            vm.deal(address(account), 1 ether);
            bytes memory change = _single(_fresh(bob));
            bytes memory action = _batch(abi.encodeCall(app.run, ()));
            PackedUserOperation memory op = _validated(change, action, aliceKey);
            _expectFailedOp("AA24 signature error");
            _handle(op);
            vm.expectRevert(Bootloader.InvalidSignature.selector);
            account.executeWithSignature(change, DEADLINE, hex"000101");
            assertEq(_epoch(), 0);
            assertEq(entryPoint.getNonce(address(account), 0), 0);
            _assertNative(address(account), list);

            account = original;
            bytes[] memory proof = new bytes[](1);
            proof[0] = hex"01";
            change = _single(BootloaderCalls.signers(list, proof));
            op = _validated(change, action, aliceKey);
            _expectValidationRevert(0, abi.encodeWithSelector(LeanAuth.InvalidProof.selector, 0));
            _handle(op);
            assertEq(_epoch(), 0);
            assertEq(entryPoint.getNonce(address(account), 0), 0);
            _assertNative(address(account), _list(alice));
        }
    }

    function _invalidRegistration(IERC7913SignatureVerifier verifier, bytes memory key, bytes4 selector) private {
        Signer[] memory list = new Signer[](1);
        list[0] = Signer(verifier, key);
        address predicted = deployer.getAddress(list);
        address creator = deployer.senderCreator();
        vm.prank(creator);
        vm.expectPartialRevert(selector);
        deployer.createAccount(list);
        assertEq(predicted.code.length, 0);
        vm.prank(address(account));
        vm.expectPartialRevert(selector);
        account.updateSigners(list);
        assertEq(_epoch(), 0);
    }

    function testAddressPredictionNeedsNoVerifierAndRegistrationChecksKeys() public {
        address missing = makeAddr("undeployed verifier");
        vm.expectCall(missing, "", 0);
        _invalidRegistration(IERC7913SignatureVerifier(missing), hex"01", LeanAuth.NotAVerifier.selector);
        _invalidRegistration(standard, "", LeanAuth.InvalidKey.selector);
        _invalidRegistration(nativeEcdsa, new bytes(20), LeanAuth.InvalidKey.selector);
        _invalidRegistration(nativeEcdsa, new bytes(19), LeanAuth.InvalidKey.selector);
        _invalidRegistration(boot.oneTime(), new bytes(21), LeanAuth.InvalidKey.selector);
        _invalidRegistration(boot.oneTime(), new bytes(20), LeanAuth.InvalidKey.selector);
        _invalidRegistration(boot.leanSphincsVerifier(), new bytes(35), LeanAuth.InvalidKey.selector);
        bytes memory noRoot = new bytes(36);
        noRoot[0] = 0x01;
        _invalidRegistration(boot.leanSphincsVerifier(), noRoot, LeanAuth.InvalidKey.selector);
        Signer[] memory initial = _custom(hex"1122");
        vm.expectCall(address(standard), "", 0);
        assertEq(_deployBoot(initial), deployer.getAddress(initial));
    }

    function testExactDuplicatesAndECDSAAliasesRejectedButUnrelated20ByteKeyIsDistinct() public {
        Signer[] memory next = new Signer[](2);
        next[0] = _list(alice)[0];
        next[1] = _once(alice)[0];
        vm.prank(address(account));
        vm.expectRevert(LeanAuth.InvalidKeySet.selector);
        account.updateSigners(next);
        next[1] = Signer(standard, abi.encodePacked(alice));
        address predicted = _deployBoot(next);
        _assertNative(predicted, next);
        next[0] = next[1];
        vm.prank(address(account));
        vm.expectPartialRevert(LeanAuth.DuplicateSigner.selector);
        account.updateSigners(next);
        assertEq(account.updateNonce(), 0);
    }

    function testUnrelated20ByteCredentialSurvivesRetirementAndCanAuthorize() public {
        _installOnce();
        bytes memory raw = abi.encodePacked(bob);
        Signer[] memory next = _custom(raw);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _sample(raw, account.keyProofHash(keccak256(abi.encode(next)), 0));
        _signed(_single(BootloaderCalls.signers(next, proofs)), bobKey);
        assertTrue(account.isRetired(bob));
        _assertNative(address(account), next);
        bytes memory change = _single(_fresh(makeAddr("fresh")));
        bytes memory sig = _pack(_sample(raw, account.signedUpdateHash(change, DEADLINE)));
        account.executeWithSignature(change, DEADLINE, sig);
        assertEq(account.updateNonce(), 3);
    }

    function testFreshProofsAreOrderedAndRetainedOrOneTimeEntriesMustBeEmpty() public {
        (address third, uint256 thirdKey) = makeAddrAndKey("third");
        Signer[] memory list = new Signer[](4);
        list[0] = _list(bob)[0];
        list[1] = _list(alice)[0];
        list[2] = _once(makeAddr("fresh"))[0];
        list[3] = _list(third)[0];
        bytes32 commitment = keccak256(abi.encode(list));
        bytes[] memory proofs = new bytes[](4);
        proofs[0] = _ecdsa(bobKey, account.keyProofHash(commitment, 3));
        proofs[3] = _ecdsa(thirdKey, account.keyProofHash(commitment, 3));
        _invalidProof(list, proofs, 0);
        proofs[0] = _ecdsa(bobKey, account.keyProofHash(commitment, 0));
        proofs[1] = hex"01";
        _invalidProof(list, proofs, 1);
        proofs[1] = "";
        proofs[2] = hex"01";
        _invalidProof(list, proofs, 2);
        proofs[2] = "";
        _receipt(_validated(_single(BootloaderCalls.signers(list, proofs)), "", aliceKey), true);
        _assertNative(address(account), list);
    }

    function _invalidProof(Signer[] memory list, bytes[] memory proofs, uint256 index) private {
        bytes memory change = _single(BootloaderCalls.signers(list, proofs));
        PackedUserOperation memory op = _validated(change, "", aliceKey);
        _expectValidationRevert(0, abi.encodeWithSelector(LeanAuth.InvalidProof.selector, index));
        _handle(op);
        assertEq(_epoch(), 0);
        _assertNative(address(account), _list(alice));
    }
}
