// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {EntryPointSimulations} from "account-abstraction/core/EntryPointSimulations.sol";
import {IEntryPointSimulations} from "account-abstraction/interfaces/IEntryPointSimulations.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {Transport4337} from "../src/examples/transports/Transport4337.sol";
import {EstimateVerifier} from "./helpers/EstimateVerifier.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract EstimationTest is AccountSetup {
    uint256 private constant DISPOSABLE_KEY = 0xD123;
    bytes private simulationCode;

    function setUp() public override {
        super.setUp();
        _direct(_aa());
        simulationCode = vm.getDeployedCode("EntryPointSimulations.sol:EntryPointSimulations");
    }

    function _digest(PackedUserOperation memory op, bytes memory change) private view returns (bytes32) {
        bytes32 hash = ep.getUserOpHash(op);
        return change.length == 0
            ? Transport4337(proxy).executionHash(hash)
            : Transport4337(proxy).validationUpdateHash(hash, change);
    }

    function _override(bytes32 digest) private {
        vm.etch(address(ecdsaVerifier), type(EstimateVerifier).runtimeCode);
        bytes32 request = keccak256(abi.encode(proxy, abi.encodePacked(owner), digest));
        vm.store(address(ecdsaVerifier), bytes32(0), request);
        vm.store(address(ecdsaVerifier), bytes32(uint256(1)), bytes32(uint256(uint160(vm.addr(DISPOSABLE_KEY)))));
    }

    /// @dev Each snapshot models an independent eth_call. Only the test node receives the overrides.
    function _simulate(PackedUserOperation memory op, bytes32 scope, bool authorized, bool rotates)
        private
        returns (uint256 used)
    {
        uint256 snapshot = vm.snapshotState();
        if (scope != 0) _override(scope);
        vm.etch(EP, simulationCode);
        vm.prank(BUNDLER, BUNDLER);
        IEntryPointSimulations.ExecutionResult memory result =
            IEntryPointSimulations(EP).simulateHandleOp(op, address(marker), abi.encodeCall(marker.hits, ()));
        assertEq(result.accountValidationData, authorized ? 0 : 1);
        assertTrue(result.targetSuccess);
        assertEq(abi.decode(result.targetResult, (uint256)), authorized && op.callData.length > 0 ? 1 : 0);
        assertEq(account.updateNonce(), authorized && rotates ? 2 : 1);
        assertEq(account.signer().key, abi.encodePacked(authorized && rotates ? other : owner));
        used = result.preOpGas;
        assertTrue(vm.revertToState(snapshot));
        assertEq(marker.hits(), 0);
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(account.updateNonce(), 1);
    }

    function _compare(bytes memory change, bytes memory app) private {
        bool rotates = change.length != 0;
        PackedUserOperation memory probe = _op(proxy, "", app);
        bytes32 digest = _digest(probe, change);
        if (rotates) _authorize(probe, change, DISPOSABLE_KEY);
        else probe.signature = _sig(DISPOSABLE_KEY, digest);
        uint256 dummy = _simulate(probe, 0, false, rotates);
        uint256 estimate = _simulate(probe, digest, true, rotates);
        PackedUserOperation memory real = rotates ? _update(change, app, OWNER_KEY) : _ordinary();
        uint256 signed = _simulate(real, 0, true, rotates);
        emit log_named_uint("dummy preOpGas", dummy);
        emit log_named_uint("scoped estimate preOpGas", estimate);
        emit log_named_uint("signed preOpGas", signed);
        assertApproxEqAbs(estimate, signed, 8000);
        if (rotates) assertGt(signed, dummy + 20_000);

        // Both the code and the signer of the production account are untouched.
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(probe);
        assertEq(account.updateNonce(), 1);
        assertEq(marker.hits(), 0);
        _receipt(real, true);
        assertEq(account.updateNonce(), rotates ? 2 : 1);
        assertEq(marker.hits(), app.length == 0 ? 0 : 1);
    }

    function testOrdinaryEstimation() public {
        _compare("", _mark());
    }

    function testRotationEstimation() public {
        _compare(_single(1, _proven(other, OTHER_KEY)), _mark());
    }

    function testUpdateOnlyEstimation() public {
        _compare(_single(1, _proven(other, OTHER_KEY)), "");
    }

    function testScopeDoesNotAuthorizeAnotherOperation() public {
        PackedUserOperation memory probe = _op(proxy, "", _mark());
        bytes32 scope = _digest(probe, "");
        probe.preVerificationGas++;
        probe.signature = _sig(DISPOSABLE_KEY, _digest(probe, ""));
        _simulate(probe, scope, false, false);
    }

    function testSimulationStillRejectsWrongPossessionProof() public {
        bytes memory change = _single(1, _proven(other, DISPOSABLE_KEY));
        PackedUserOperation memory probe = _update(change, _mark(), DISPOSABLE_KEY);
        _override(_digest(probe, change));
        vm.etch(EP, simulationCode);
        vm.prank(BUNDLER, BUNDLER);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(AccountUpdates.InvalidProof.selector, uint256(0))
            )
        );
        IEntryPointSimulations(EP).simulateHandleOp(probe, address(0), "");
        assertEq(account.updateNonce(), 1);
        assertEq(marker.hits(), 0);
    }
}
