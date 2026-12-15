// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {LeanAuth} from "../src/LeanAuth.sol";
import {Signer} from "../src/Signer.sol";
import {TransportAccount} from "../src/transports/TransportAccount.sol";
import {AccountSetup} from "./AccountSetup.sol";
import {StandardOnly} from "./StandardOnly.sol";

contract SignerInstallationTest is AccountSetup {
    function testStandardOnlyVerifierAuthenticatesMigration() public {
        Signer[] memory initial = _list(owner);
        initial[0].verifier = new StandardOnly();
        bytes memory initData = _activate(initial);
        bytes32 digest = _installationHash(address(this), initial, address(only4337), initData);
        bytes memory signature = _pack(abi.encodePacked(bytes1(0xa5), keccak256(initial[0].key), digest));
        address deployed = issuer.createAndMigrate(initial, address(only4337), initData, signature);
        assertEq(deployed, issuer.getAddress(initial));
        assertEq(TransportAccount(payable(deployed)).signersHash(), keccak256(abi.encode(initial)));
    }

    function testMigrationRequiresERC7913Magic() public {
        Signer[] memory initial = _list(owner);
        bytes memory initData = _activate(initial);
        bytes memory approval = _approval(address(this), address(only4337), initData);
        bytes memory method = abi.encodePacked(IERC7913SignatureVerifier.verify.selector);
        address verifier = address(issuer.ecdsaVerifier());
        for (uint256 i; i < 4; ++i) {
            if (i == 0) vm.mockCallRevert(verifier, method, hex"ff");
            if (i == 1) vm.mockCall(verifier, method, method);
            if (i == 2) vm.mockCall(verifier, method, abi.encode(bytes4(0xffffffff)));
            if (i == 3) vm.mockCall(verifier, method, abi.encode(true));
            vm.expectRevert(Bootloader.InvalidSignature.selector);
            issuer.createAndMigrate(initial, address(only4337), initData, approval);
            assertEq(proxy.code.length, 0);
            vm.clearMockedCalls();
        }
        assertEq(issuer.createAndMigrate(initial, address(only4337), initData, approval), proxy);
    }

    function testSignerSetupRejectsEmptyKeysBadFormatsAndEcdsaAliases() public {
        Signer[] memory initial = new Signer[](0);
        _invalid(initial, abi.encodeWithSelector(LeanAuth.NoSigners.selector));
        initial = _list(owner);
        initial[0].key = hex"01";
        _invalid(initial, abi.encodeWithSelector(LeanAuth.InvalidKey.selector, initial[0].verifier, initial[0].key));
        initial[0] = Signer(issuer.leanSphincsVerifier(), new bytes(36));
        _invalid(initial, abi.encodeWithSelector(LeanAuth.InvalidKey.selector, initial[0].verifier, initial[0].key));
        initial[0] = Signer(new StandardOnly(), "");
        _invalid(initial, abi.encodeWithSelector(LeanAuth.InvalidKey.selector, initial[0].verifier, initial[0].key));
        initial[0] = Signer(IERC7913SignatureVerifier(other), hex"01");
        _invalid(initial, abi.encodeWithSelector(LeanAuth.NotAVerifier.selector, initial[0].verifier));
        initial = new Signer[](2);
        initial[0] = _list(owner)[0];
        initial[1] = _list(owner)[0];
        _invalid(
            initial, abi.encodeWithSelector(LeanAuth.DuplicateSigner.selector, initial[0].verifier, initial[0].key)
        );
        initial[1].verifier = issuer.oneTime();
        _invalid(initial, abi.encodeWithSelector(LeanAuth.InvalidKeySet.selector));
    }

    function _invalid(Signer[] memory initial, bytes memory reason) private {
        address predicted = issuer.getAddress(initial);
        vm.expectRevert(reason);
        issuer.createAndMigrate(initial, address(only4337), _activate(initial), "");
        assertEq(predicted.code.length, 0);
    }

    function testOneTimeSignerCannotRemainActiveAfterMigration() public {
        Signer[] memory initial = _once(other);
        bytes memory initData = _activate(initial);
        bytes memory approval = _sig(OTHER_KEY, _installationHash(address(this), initial, address(dual), initData));
        vm.expectRevert(LeanAuth.RotationRequired.selector);
        issuer.createAndMigrate(initial, address(dual), initData, approval);
        assertEq(issuer.getAddress(initial).code.length, 0);
    }

    function testMissingSuccessorProofUnwindsFirstUse() public {
        Signer[] memory initial = _once(other);
        bytes memory initData = abi.encodeCall(TransportAccount.activateWithSigners, (_list(owner), new bytes[](1)));
        bytes memory approval = _sig(OTHER_KEY, _installationHash(address(this), initial, address(dual), initData));
        vm.expectRevert(abi.encodeWithSelector(LeanAuth.InvalidProof.selector, 0));
        issuer.createAndMigrate(initial, address(dual), initData, approval);
        address predicted = issuer.getAddress(initial);
        assertEq(predicted.code.length, 0);
        assertEq(vm.getNonce(predicted), 0);
    }
}
