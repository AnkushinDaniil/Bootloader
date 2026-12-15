// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {AccountUpdates} from "../src/AccountUpdates.sol";
import {TransportAccount} from "../src/transports/TransportAccount.sol";
import {Account4337} from "../src/transports/Account4337.sol";
import {Marker} from "./AccountSetup.sol";
import {FrameSetup} from "./FrameSetup.sol";

contract TransportExecutionTest is FrameSetup {
    function _rejectCaller(address caller) private {
        vm.prank(caller);
        (bool ok, bytes memory reason) = proxy.call(_mark());
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSelector(AccountUpdates.Unauthorized.selector));
    }

    function testSharedSelectorDoesNotGrantCallerAccess() public {
        _direct(address(only4337));
        _rejectCaller(owner);
        _rejectCaller(proxy);
        _rejectCaller(EP);
        _signed(_single(1, _code(address(dual), "")), OWNER_KEY);
        _rejectCaller(owner);
        _rejectCaller(FRAME_CALLER);
        _rejectCaller(EP);
        _signed(_single(2, _code(address(onlyFrames), "")), OWNER_KEY);
        _rejectCaller(owner);
        _rejectCaller(FRAME_CALLER);
        _rejectCaller(EP);
        assertEq(marker.hits(), 0);
    }

    function testDualSelfCallCannotBypassPendingUserOp() public {
        _direct(address(dual));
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
        assertEq(reason, abi.encodeWithSelector(Account4337.PendingExecution.selector));
    }

    function testFramesRejectsUnsupportedModesAndNoncanonicalBatches() public {
        _direct(address(onlyFrames));
        assertTrue(account.supportsExecutionMode(BASIC));
        bytes32 opData = hex"01000000000078210001";
        bytes32 nested = hex"01000000000078210002";
        assertFalse(account.supportsExecutionMode(opData));
        assertFalse(account.supportsExecutionMode(nested));
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        calls[1] = calls[0];
        vm.expectCall(address(marker), calls[0].callData, 0);
        _rejectBatch(abi.encodeCall(IERC7821.execute, (opData, abi.encode(calls))));
        _rejectBatch(abi.encodeCall(IERC7821.execute, (nested, abi.encode(calls))));
        _rejectBatch(abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(new Execution[](0)))));
        _rejectBatch(bytes.concat(_mark(), hex"00"));
        _rejectBatch(abi.encodeCall(IERC7821.execute, (BASIC, bytes.concat(abi.encode(calls), hex"00"))));
        calls[1] = Execution(address(0), 0, "");
        _rejectBatch(abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls))));
        calls[1] = Execution(proxy, 0, _code(address(dual), ""));
        _rejectBatch(abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls))));
        assertEq(_target(), address(onlyFrames));
    }

    function _rejectBatch(bytes memory batch) private {
        vm.prank(proxy);
        (bool ok, bytes memory reason) = proxy.call(batch);
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSelector(TransportAccount.InvalidApplication.selector));
    }

    function testFramesRevertsWholeBatchAndKeepsProtocolNonce() public {
        _direct(address(onlyFrames));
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
