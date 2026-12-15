// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {Signer, SignerLib} from "../src/auth/Signer.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";
import {StandardOnly} from "./helpers/StandardOnly.sol";

contract SignerInstallationTest is AccountSetup {
    function _customSignature(bytes memory key, bytes32 digest) private pure returns (bytes memory) {
        return abi.encodePacked(bytes1(0xa5), keccak256(key), digest);
    }

    function testOnlyOneVerifierCallWithTheExactOpaqueKeyAndRawSignature() public {
        Signer memory initial = Signer(new StandardOnly(), hex"abcd000001");
        bytes memory setup = _activate(initial);
        bytes32 digest = _installationHash(address(this), initial, implementation, setup);
        bytes memory raw = _customSignature(initial.key, digest);
        vm.startStateDiffRecording();
        address deployed = issuer.createAccount(initial, _migration(implementation, setup), _pack(raw));
        VmSafe.AccountAccess[] memory trace = vm.stopAndReturnStateDiff();
        uint256 calls;
        for (uint256 i; i < trace.length; ++i) {
            if (trace[i].account != address(initial.verifier) || trace[i].kind != VmSafe.AccountAccessKind.StaticCall) {
                continue;
            }
            assertEq(trace[i].data, abi.encodeCall(IERC7913SignatureVerifier.verify, (initial.key, digest, raw)));
            ++calls;
        }
        assertEq(calls, 1);
        assertEq(deployed, issuer.getAddress(initial));
        Signer memory actual = AccountModular(payable(deployed)).signer();
        assertEq(address(actual.verifier), address(initial.verifier));
        assertEq(actual.key, initial.key);
    }

    function testSameImplementationReadsEachProxysOwnVerifierAndKey() public {
        _direct();
        Signer memory custom = Signer(new StandardOnly(), abi.encodePacked(owner));
        bytes memory setup = _activate(custom);
        bytes32 digest = _installationHash(address(this), custom, implementation, setup);
        address second = issuer.createAccount(
            custom, _migration(implementation, setup), _pack(_customSignature(custom.key, digest))
        );
        assertNotEq(second, proxy);
        AccountModular customAccount = AccountModular(payable(second));
        bytes memory change = _single(1, _code(nextImplementation, ""));
        bytes memory approval = _pack(_customSignature(custom.key, customAccount.signedUpdateHash(change, DEADLINE)));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(change, DEADLINE, approval);
        customAccount.executeWithSignature(change, DEADLINE, approval);
        assertEq(customAccount.updateNonce(), 2);
        assertEq(customAccount.signerHash(), keccak256(abi.encode(custom)));
        assertEq(account.updateNonce(), 1);
        assertEq(address(account.signer().verifier), address(ecdsaVerifier));
    }

    function testMigrationRequiresERC7913Magic() public {
        Signer memory initial = _ecdsa(owner);
        bytes memory initData = _activate(initial);
        bytes memory approval = _approval(address(this), implementation, initData);
        for (uint256 i; i < 4; ++i) {
            _invalidResponse(address(ecdsaVerifier), i);
            vm.expectRevert(Bootloader.InvalidSignature.selector);
            issuer.createAccount(initial, _migration(implementation, initData), approval);
            assertEq(proxy.code.length, 0);
            vm.clearMockedCalls();
        }
        assertEq(issuer.createAccount(initial, _migration(implementation, initData), approval), proxy);
    }

    function _invalidResponse(address verifier, uint256 index) private {
        bytes memory method = abi.encodePacked(IERC7913SignatureVerifier.verify.selector);
        if (index == 0) vm.mockCallRevert(verifier, method, hex"ff");
        if (index == 1) vm.mockCall(verifier, method, method);
        if (index == 2) vm.mockCall(verifier, method, abi.encode(bytes4(0xffffffff)));
        if (index == 3) vm.mockCall(verifier, method, abi.encode(true));
    }

    function testRotationReplacesTheEntirePairAndRequiresVerifierMagic() public {
        _direct();
        Signer memory next = Signer(new StandardOnly(), new bytes(65));
        bytes[] memory proofs = new bytes[](1);
        bytes32 nextHash = keccak256(abi.encode(next));
        proofs[0] = _customSignature(next.key, account.keyProofHash(nextHash, 0));
        bytes memory change = _single(1, bytes.concat(_keys(next), abi.encode(proofs)));
        bytes memory approval = _sig(OWNER_KEY, account.signedUpdateHash(change, DEADLINE));
        for (uint256 i; i < 4; ++i) {
            _invalidResponse(address(next.verifier), i);
            vm.expectRevert(abi.encodeWithSelector(AccountAuth.InvalidProof.selector, 0));
            account.executeWithSignature(change, DEADLINE, approval);
            assertEq(account.authorityHash(), account.initialAuthority());
            vm.clearMockedCalls();
        }
        account.executeWithSignature(change, DEADLINE, approval);
        assertEq(account.signerHash(), nextHash);
        assertEq(account.updateNonce(), 2);
        assertEq(issuer.getAddress(_ecdsa(owner)), proxy);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(change, DEADLINE, approval);
    }

    function testSetupRejectsEmptyKeyUndeployedVerifierAndInvalidCredentials() public {
        _invalid(Signer(new StandardOnly(), ""), abi.encodeWithSelector(SignerLib.EmptyKey.selector));
        _invalid(
            Signer(IERC7913SignatureVerifier(other), hex"01"),
            abi.encodeWithSelector(SignerLib.NotAVerifier.selector, other)
        );
        // Each verifier owns its key format. The core just sees signature failure.
        _invalid(Signer(ecdsaVerifier, hex"01"), abi.encodeWithSelector(Bootloader.InvalidSignature.selector));
        _invalid(Signer(sphincsVerifier, new bytes(36)), abi.encodeWithSelector(Bootloader.InvalidSignature.selector));
    }

    function _invalid(Signer memory initial, bytes memory reason) private {
        address predicted = issuer.getAddress(initial);
        bytes memory setup = _activate(initial);
        bytes memory approval = _sig(OWNER_KEY, _installationHash(address(this), initial, implementation, setup));
        vm.expectRevert(reason);
        issuer.createAccount(initial, _migration(implementation, setup), approval);
        assertEq(predicted.code.length, 0);
    }

    function testCannotInstallTwoFramedSignatures() public {
        Signer memory initial = _ecdsa(owner);
        bytes memory setup = _activate(initial);
        bytes memory sig = _approval(address(this), implementation, setup);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(initial, _migration(implementation, setup), bytes.concat(sig, sig));
        assertEq(proxy.code.length, 0);
    }

    function testUpdateSelectorRequiresExactlyOneCredential() public {
        _direct();
        Signer[] memory two = new Signer[](2);
        two[0] = _ecdsa(owner);
        two[1] = _ecdsa(other);
        _rejectCount(two);
        _rejectCount(new Signer[](0));
        _signed(_single(1, _proven(other, OTHER_KEY)), OWNER_KEY);
        assertEq(account.signerHash(), keccak256(abi.encode(_ecdsa(other))));
    }

    function _rejectCount(Signer[] memory values) private {
        bytes memory execution = _single(1, abi.encodeCall(AccountUpdates.updateSigners, values));
        bytes memory sig = _sig(OWNER_KEY, account.signedUpdateHash(execution, DEADLINE));
        vm.expectRevert(AccountUpdates.InvalidKeySet.selector);
        account.executeWithSignature(execution, DEADLINE, sig);
        assertEq(account.authorityHash(), account.initialAuthority());
    }

    function testMissingSuccessorProofUnwindsFirstUse() public {
        Signer memory initial = _ecdsa(other);
        bytes[] memory calls = new bytes[](2);
        calls[0] = abi.encodeCall(Bootloader.setSigner, (_ecdsa(owner), ""));
        calls[1] = abi.encodeCall(Bootloader.migrate, (implementation, _setup(_one(_aa()))));
        bytes memory approval = _sig(OTHER_KEY, _bootHash(issuer.getAddress(initial), address(this), initial, 0, calls));
        vm.expectRevert(abi.encodeWithSelector(AccountAuth.InvalidProof.selector, 0));
        issuer.createAccount(initial, calls, approval);
        address predicted = issuer.getAddress(initial);
        assertEq(predicted.code.length, 0);
        assertEq(vm.getNonce(predicted), 0);
    }
}
