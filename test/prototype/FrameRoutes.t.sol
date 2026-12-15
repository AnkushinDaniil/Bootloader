// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {FrameModel} from "../FrameModel.sol";
import {LeanAuth} from "../../src/LeanAuth.sol";
import {FrameLogic} from "../../src/FrameLogic.sol";
import {AccountUpdates} from "../../src/core/AccountUpdates.sol";
import {FramesSupport} from "../../src/transports/AccountFrames.sol";
import {FrameSetup} from "./FrameSetup.sol";

contract CrossChainDeploymentTest is FrameSetup {
    // Each route gets an independent deployment from the same clean snapshot.
    function setUp() public override {}

    function testOneCreate2IssuerAcrossRoutesAndChains() public {
        uint256 blank = vm.snapshotState();
        vm.chainId(1);
        _base();
        _setup4337();
        address predicted = proxy;
        address deployer = address(issuer);
        address boot = address(core);
        bytes32 ordered = keccak256(abi.encode(_list(owner)));
        assertEq(address(claims), address(0));
        _receipt(_firstOp(), true);
        assertEq(_target(), address(only4337));
        assertEq(account.signersHash(), ordered);
        assertEq(account.updateNonce(), 1);

        assertTrue(vm.revertToState(blank));
        vm.chainId(424242);
        assertEq(EP.code.length, 0);
        assertEq(deployer.code.length, 0);
        _base();
        _setupFrames();
        assertEq(proxy, predicted);
        assertEq(address(issuer), deployer);
        assertEq(address(core), boot);
        assertEq(proxy.code.length, 0);
        bytes memory read = abi.encodeCall(AccountUpdates.signersHash, ());
        Request memory request = _request(_deployment(address(onlyFrames)), read, OWNER_KEY);
        assertEq(request.nonce, 0);
        (bool success, bytes memory result) = this.processFrame(request);
        assertTrue(success);
        assertEq(abi.decode(result, (bytes32)), ordered);
        assertEq(_target(), address(onlyFrames));
        assertEq(account.initialAuthority(), request.authority);
        assertEq(account.authorityHash(), request.authority);
        assertEq(account.updateNonce(), 1);
        assertEq(vm.getNonce(proxy), 2); // CREATE2 starts at one, APPROVE then increments.
        assertEq(EP.code.length, 0);
        assertEq(abi.decode(_sender(read), (bytes32)), ordered);

        assertTrue(vm.revertToState(blank));
        vm.chainId(10);
        _base();
        _setupFrames();
        assertEq(proxy, predicted);
        assertEq(address(issuer), deployer);
        _direct(address(onlyFrames));
        assertEq(account.signersHash(), ordered);
        assertEq(account.updateNonce(), 1);
        assertEq(EP.code.length, 0);
    }
}

contract FrameRoutesTest is FrameSetup {
    function testPinnedFrameHashMatchesIndependentEthersRlp() public {
        vm.chainId(31337);
        _direct(address(dual));
        Request memory req = _request("", abi.encodeCall(AccountUpdates.signersHash, ()), OWNER_KEY);
        assertEq(req.nonce, 1);
        assertEq(_frameHash(req), 0x7ebac25a2dadfdd42c58236ba74fd013f21ab0346fe548943681110dff3b1843);
    }

    function testStaticVerificationCannotConsumeOneTimeAuthority() public {
        _direct(address(dual));
        _signed(_single(1, _keys(_once(other))), OWNER_KEY);
        Request memory r = _request("", abi.encodeCall(AccountUpdates.signersHash, ()), OTHER_KEY);
        vm.expectRevert(
            abi.encodeWithSelector(
                VerificationFailed.selector, abi.encodeWithSelector(LeanAuth.RotationRequired.selector)
            )
        );
        this.processFrame(r);
        assertEq(vm.getNonce(proxy), r.nonce);
        assertFalse(account.isRetired(other));
    }

    function testInvalidClaimUnwindsDefaultInstallation() public {
        Request memory wrong = _request(_deployment(address(onlyFrames)), _code(address(dual), ""), OTHER_KEY);
        bytes memory cause =
            abi.encodeWithSelector(FrameLogic.MissingClaim.selector, 0, SECP, bytes32(uint256(uint160(owner))));
        vm.expectRevert(abi.encodeWithSelector(VerificationFailed.selector, cause));
        this.processFrame(wrong);
        assertEq(proxy.code.length, 0);
        assertEq(vm.getNonce(proxy), 0);
        assertEq(_target(), address(0));
    }

    function testProofBindsSenderDataAndProtocolNonce() public {
        _direct(address(dual));
        Request memory request = _request("", _code(address(onlyFrames), ""), OWNER_KEY);
        request.action = _code(address(only4337), "");
        vm.expectRevert(abi.encodeWithSelector(FrameModel.Invalid.selector, "a claim does not hold"));
        this.processFrame(request);
        assertEq(account.updateNonce(), 1);
        assertEq(vm.getNonce(proxy), request.nonce);
        request.action = _code(address(onlyFrames), "");
        (bool ok,) = this.processFrame(request);
        assertTrue(ok);
        assertEq(_target(), address(onlyFrames));
        vm.expectRevert(WrongNonce.selector);
        this.processFrame(request);
        assertEq(account.updateNonce(), 2);
    }

    function testFrameApprovalExpiresAcross4337SwitchEvenIfNonceUnchanged() public {
        _direct(address(dual));
        Request memory stale = _request("", _code(address(only4337), ""), OWNER_KEY);
        _receipt(_update(_single(1, _code(address(onlyFrames), "")), "", OWNER_KEY), true);
        assertEq(vm.getNonce(proxy), stale.nonce);
        vm.expectRevert(
            abi.encodeWithSelector(
                VerificationFailed.selector, abi.encodeWithSelector(FramesSupport.StaleAuthority.selector)
            )
        );
        this.processFrame(stale);
        assertEq(_target(), address(onlyFrames));
        assertEq(vm.getNonce(proxy), stale.nonce);
        assertEq(account.updateNonce(), 2);
    }

    function testRevertingSenderHasNoSecondActionAndDoesNotUndoApproval() public {
        _direct(address(onlyFrames));
        Request memory r = _request("", _code(address(dual), hex"deadbeef"), OWNER_KEY);
        (bool ok,) = this.processFrame(r);
        assertFalse(ok);
        assertEq(vm.getNonce(proxy), r.nonce + 1);
        assertEq(account.updateNonce(), 1);
        assertEq(_target(), address(onlyFrames));
        assertEq(marker.hits(), 0);
        vm.expectRevert(WrongNonce.selector);
        this.processFrame(r);
    }
}
