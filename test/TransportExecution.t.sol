// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {UpdateExecution} from "../src/IPortableAccount.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {BatchExecution} from "../src/examples/BatchExecution.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {Marker} from "./helpers/AccountSetup.sol";
import {FrameSetup} from "./helpers/FrameSetup.sol";

contract TransportExecutionTest is FrameSetup {
    function _rejectCaller(address caller) private {
        vm.prank(caller);
        (bool ok, bytes memory reason) = proxy.call(_mark());
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSelector(AccountUpdates.Unauthorized.selector));
    }

    function testSelfExecutionDoesNotDependOnAnInstalledTransport() public {
        _direct();
        _rejectCaller(owner);
        _selfBatch(1);
        _manage(_install(_aa()));
        _selfBatch(2);
        _manage(_install(_frames()));
        assertEq(account.transport(moduleFrames).executor, address(0));
        _selfBatch(3);
        _manage(_remove(moduleFrames));
        _selfBatch(4);
        _manage(_remove(module4337));
        _selfBatch(5);
        _rejectCaller(EP);
        _rejectCaller(owner);
    }

    function _selfBatch(uint256 expected) private {
        bytes32 authority = account.authorityHash();
        assertEq(account.executorFor(proxy), address(0));
        bytes memory call = _mark();
        vm.prank(proxy);
        (bool ok,) = proxy.call(call);
        assertTrue(ok);
        assertEq(marker.hits(), expected);
        assertEq(marker.lastCaller(), proxy);
        assertEq(account.authorityHash(), authority);
    }

    function testSharedSelectorDoesNotGrantCallerAccess() public {
        _direct(_aa());
        _rejectCaller(owner);
        _rejectCaller(module4337);
        _rejectCaller(EP);
        _manage(_install(_frames()));
        _rejectCaller(owner);
        _rejectCaller(FRAME_CALLER);
        _rejectCaller(EP);
        _manage(_remove(module4337));
        _rejectCaller(owner);
        _rejectCaller(FRAME_CALLER);
        _rejectCaller(EP);
        assertEq(marker.hits(), 0);
    }

    function testFramesSelfCallCannotBypassPendingUserOp() public {
        _direct(_aa(), _frames());
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(this), 0, abi.encodeCall(this.checkPendingCallers, ()));
        PackedUserOperation memory op = _op(proxy, "", abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls))));
        op.signature = _sig(OWNER_KEY, _executionHash(op, account.authorityHash()));
        vm.expectCall(address(this), calls[0].callData, 1);
        _receipt(op, true);
        assertEq(marker.hits(), 0);
        _sender(_mark());
        assertEq(marker.hits(), 1);
    }

    /// @dev Check both caller policies inside the actual EntryPoint dispatch while its marker is live.
    function checkPendingCallers() external {
        require(msg.sender == proxy);
        _rejectCaller(EP); // Current UserOp hash, different calldata.
        bytes memory batch = _mark();
        vm.prank(proxy);
        (bool ok, bytes memory reason) = proxy.call(batch);
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSelector(AccountModular.PendingExecution.selector));
    }

    function testOnlySelfCanOmitOpDataInOptionalMode() public {
        _direct(_aa());
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        bytes memory batch = abi.encode(calls);
        vm.expectRevert(UpdateExecution.InvalidExecutionData.selector);
        account.execute(OPDATA, batch);
        vm.prank(EP);
        vm.expectRevert(UpdateExecution.InvalidExecutionData.selector);
        account.execute(OPDATA, batch);
        vm.prank(proxy);
        vm.expectRevert(UpdateExecution.InvalidExecutionData.selector);
        account.execute(OPDATA, abi.encode(calls, bytes("")));
        vm.prank(proxy);
        account.execute(OPDATA, batch);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), proxy);
        assertEq(account.updateNonce(), 1);
    }

    function testSelfRejectsUnsupportedModesAndNoncanonicalBatches() public {
        _direct();
        assertTrue(account.supportsExecutionMode(BASIC));
        bytes32 nested = hex"01000000000078210002";
        assertTrue(account.supportsExecutionMode(OPDATA));
        assertFalse(account.supportsExecutionMode(nested));
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        calls[1] = calls[0];
        vm.expectCall(address(marker), calls[0].callData, 0);
        _rejectBatch(abi.encodeCall(IERC7821.execute, (OPDATA, bytes.concat(abi.encode(calls), hex"00"))));
        _rejectBatch(abi.encodeCall(IERC7821.execute, (nested, abi.encode(calls))));
        _rejectBatch(abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(new Execution[](0)))));
        _rejectBatch(bytes.concat(_mark(), hex"00"));
        _rejectBatch(abi.encodeCall(IERC7821.execute, (BASIC, bytes.concat(abi.encode(calls), hex"00"))));
        calls[1] = Execution(address(0), 0, "");
        _rejectBatch(abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls))));
        calls[1] = Execution(proxy, 0, _code(nextImplementation, ""));
        _rejectBatch(abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls))));
        assertEq(_target(), implementation);
    }

    function _rejectBatch(bytes memory batch) private {
        vm.prank(proxy);
        (bool ok, bytes memory reason) = proxy.call(batch);
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSelector(BatchExecution.InvalidApplication.selector));
    }

    function testFramesRevertsWholeBatchAndKeepsProtocolNonce() public {
        _direct(_frames());
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        calls[1] = Execution(address(marker), 0, abi.encodeCall(marker.fail, ()));
        Request memory req = _request("", abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls))), OWNER_KEY);
        vm.expectCall(address(marker), calls[0].callData, 1);
        (bool ok, bytes memory reason) = this.processFrame(req);
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSelector(Marker.Failed.selector));
        assertEq(marker.hits(), 0);
        assertEq(vm.getNonce(proxy), req.nonce + 1);
        assertEq(account.updateNonce(), 1);
    }
}
