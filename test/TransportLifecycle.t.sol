// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {IAccount, PackedUserOperation} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {ISenderCreator} from "account-abstraction/interfaces/ISenderCreator.sol";
import {SignerLib} from "../src/Signer.sol";
import {AccountUpdates} from "../src/AccountUpdates.sol";
import {FactoryAdapter} from "../src/transports/FactoryAdapters.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// @notice The single runnable example. forge test --match-contract TransportLifecycle -vv
contract TransportLifecycle is FrameSetup {
    function testOneAddressThreeTransportSets() public {
        bytes32 expectedSigner = keccak256(abi.encode(_ecdsa(owner)));
        bytes memory read = abi.encodeCall(AccountUpdates.signerHash, ());
        PackedUserOperation memory first = _firstOp();
        assertEq(proxy.code.length, 0);
        vm.expectCall(address(ep.senderCreator()), abi.encodeCall(ISenderCreator.createSender, first.initCode));
        vm.expectCall(address(adapter4337), abi.encodePacked(FactoryAdapter.createAccount.selector));
        vm.expectCall(address(issuer), abi.encodePacked(issuer.createAndMigrate.selector));
        vm.expectCall(address(only4337), abi.encodePacked(IAccount.validateUserOp.selector));
        _receipt(first, true);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), proxy);
        Request memory unavailable = _request("", read, OWNER_KEY);
        vm.expectRevert(abi.encodeWithSelector(VerificationFailed.selector, bytes("")));
        this.processFrame(unavailable);
        assertEq(vm.getNonce(proxy), unavailable.nonce);
        _stage(1, address(only4337), expectedSigner, "ERC-4337");

        // The signed transition lives entirely in validation. The application calldata is empty.
        _receipt(_update(_single(1, _code(address(dual), "")), "", OWNER_KEY), true);
        _receipt(_ordinary(), true);
        assertEq(marker.hits(), 2);
        assertEq(abi.decode(_sender(read), (bytes32)), expectedSigner);
        _stage(2, address(dual), expectedSigner, "ERC-4337 + Frames (modeled)");

        // One authorized SENDER self-call changes the implementation. Sign a new frame after it.
        _sender(_code(address(onlyFrames), ""));
        assertEq(abi.decode(_sender(read), (bytes32)), expectedSigner);
        _assertRemoved();
        _stage(3, address(onlyFrames), expectedSigner, "Frames (modeled)");
    }

    function _assertRemoved() private {
        PackedUserOperation memory fresh = _ordinary();
        assertEq(fresh.nonce, ep.getNonce(proxy, 0));
        bytes32 digest = _executionHash(fresh, account.authorityHash());
        bytes memory signature = _raw(OWNER_KEY, digest);
        assertEq(fresh.signature, _pack(signature));
        assertTrue(SignerLib.verify(_ecdsa(owner), digest, signature));
        vm.expectCall(address(onlyFrames), abi.encodePacked(IAccount.validateUserOp.selector));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", bytes("")));
        _handle(fresh);
        assertEq(ep.getNonce(proxy, 0), fresh.nonce);
        assertEq(marker.hits(), 2);
    }

    function _stage(uint256 epoch, address target, bytes32 expectedSigner, string memory transports) private view {
        assertEq(address(account), issuer.getAddress(_ecdsa(owner)));
        assertEq(_target(), target);
        assertEq(account.updateNonce(), epoch);
        assertEq(keccak256(abi.encode(account.signer())), expectedSigner);
        assertEq(account.signerHash(), expectedSigner);
        assertEq(account.authorityHash(), keccak256(abi.encode(target, epoch, _ecdsa(owner))));
        assertEq(address(account.signer().verifier), address(ecdsaVerifier));
        assertEq(account.signer().key, abi.encodePacked(owner));
        console2.log("Available transports", transports);
        console2.log("Proxy", proxy);
        console2.log("Implementation", target);
        console2.log("Signer hash");
        console2.logBytes32(expectedSigner);
        console2.log("Update nonce", epoch);
    }
}
