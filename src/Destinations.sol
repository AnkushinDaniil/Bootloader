// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanAccount} from "lean/src/LeanAccount.sol";
import {SimpleBunkerModeAccount} from "bunker/SimpleBunkerModeAccount.sol";
import {BunkerAccount} from "leekt/BunkerAccount.sol";
import {BatchExecutionLib} from "leekt/lib/BatchExecutionLib.sol";
import {BATCH_MODE, BATCH_OPDATA_MODE} from "leekt/Constants.sol";
import {OneTimeVerifier} from "./LeanAuth.sol";

/// @notice Immutable, closed set of reviewed initializers. Deploy once per
/// release. Neither a signer nor a relayer can register arbitrary setup code.
contract Destinations {
    IEntryPoint private constant EP = IEntryPoint(0x433709009B8330FDa32311DF1C2AFA402eD8D009);
    LeanAccount public immutable lean;
    BunkerAccount public immutable bunker;
    SimpleBunkerModeAccount public immutable yoav;
    OneTimeVerifier public immutable oneTime;
    bytes4 public constant APP = bytes4("APP1");

    error UnsupportedDestination();
    error InvalidInitialization();
    error InvalidApplication();
    error UnavailableBunkerNonce(address key);

    constructor() {
        lean = new LeanAccount(EP);
        bunker = new BunkerAccount();
        yoav = new SimpleBunkerModeAccount(EP);
        oneTime = new OneTimeVerifier();
    }

    /// @dev Called from the proxy. Both Bunkers are terminal, explicit any-of
    /// policies. Match every address to the newly installed one-time list.
    function checkUpgrade(address active, address next, bytes calldata init, bool paired) external view {
        require(next != active && next.code.length != 0, UnsupportedDestination());
        if (next.codehash == active.codehash) {
            require(init.length == 0, InvalidInitialization());
            return;
        }
        LeanAccount.Signer[] memory list = LeanAccount(payable(msg.sender)).signers();
        if (next == address(lean)) {
            require(init.length == 0, InvalidInitialization());
            for (uint256 i; i < list.length; ++i) {
                require(list[i].verifier != oneTime, InvalidInitialization());
            }
            return;
        }
        require(next == address(bunker) || next == address(yoav), UnsupportedDestination());
        require(paired && list.length != 0, InvalidInitialization());
        address[] memory keys = new address[](list.length);
        for (uint256 i; i < list.length; ++i) {
            require(list[i].verifier == oneTime, InvalidInitialization());
            keys[i] = address(bytes20(list[i].key));
        }
        bytes memory expected;
        if (next == address(bunker)) {
            require(keys.length <= 2, InvalidInitialization());
            expected = abi.encodeCall(BunkerAccount.initialize, (keys[0], keys.length == 2 ? keys[1] : address(0)));
            // leekt's primary keys can only use sequence zero. Previously used
            // lanes would strand those keys. See ERC-7562 OP-054 in README.md.
            for (uint256 i; i < keys.length; ++i) {
                uint192 lane = uint192(uint160(keys[i]));
                require(EP.getNonce(msg.sender, lane) == uint256(lane) << 64, UnavailableBunkerNonce(keys[i]));
            }
        } else {
            expected = abi.encodeCall(SimpleBunkerModeAccount.initialize, keys);
        }
        require(keccak256(init) == keccak256(expected), InvalidInitialization());
    }

    /// @dev Validation checks only ABI and policy. It never calls an application.
    /// The original calldata will be dispatched once by EntryPoint.
    function checkApplication(address target, uint256 nonce, bytes calldata cd) external view {
        // v0.9 increments this operation's nonce *after* validateUserOp.
        // This applies even when there is no execution calldata.
        if (target == address(bunker) && nonce >> 224 == 0) {
            address key = address(uint160(nonce >> 64));
            require(!BunkerAccount(payable(msg.sender)).isRegisteredSigner(key), UnavailableBunkerNonce(key));
        }
        if (cd.length == 0) return;
        require(cd.length >= 4, InvalidApplication());
        BaseAccount.Call[] memory calls;
        bytes memory canonical;
        if (target == address(lean)) {
            if (bytes4(cd) == BaseAccount.execute.selector) {
                (address to, uint256 value, bytes memory data) = abi.decode(cd[4:], (address, uint256, bytes));
                _checkTarget(to);
                canonical = abi.encodeCall(BaseAccount.execute, (to, value, data));
                require(keccak256(cd) == keccak256(canonical), InvalidApplication());
                return;
            }
            calls = abi.decode(cd[4:], (BaseAccount.Call[]));
            canonical = abi.encodeCall(BaseAccount.executeBatch, calls);
        } else if (target == address(yoav)) {
            // Execution alone does not rotate Bunker keys. Require an
            // installed key in the ignored 'next' argument.
            address first;
            (first, calls) = abi.decode(cd[4:], (address, BaseAccount.Call[]));
            require(SimpleBunkerModeAccount(payable(msg.sender)).keys(first) == 1, InvalidApplication());
            canonical = abi.encodeCall(SimpleBunkerModeAccount.rotateAndExecute, (first, calls));
        } else {
            require(BatchExecutionLib.hasExecuteSelector(cd), InvalidApplication());
            (bytes32 mode, bytes memory payload) = abi.decode(cd[4:], (bytes32, bytes));
            if (mode == BATCH_OPDATA_MODE) {
                (bool ok, uint256 count, bytes calldata meta) = BatchExecutionLib.parseBatchOpData(cd);
                require(ok && count > 0 && meta.length == 4 && bytes4(meta) == APP, InvalidApplication());
                (calls,) = abi.decode(payload, (BaseAccount.Call[], bytes));
                payload = abi.encode(calls, abi.encodePacked(APP));
            } else {
                require(mode == BATCH_MODE, InvalidApplication());
                calls = abi.decode(payload, (BaseAccount.Call[]));
                payload = abi.encode(calls);
            }
            canonical = abi.encodeWithSelector(bytes4(cd), mode, payload);
        }
        require(calls.length != 0 && keccak256(cd) == keccak256(canonical), InvalidApplication());
        for (uint256 i; i < calls.length; ++i) {
            _checkTarget(calls[i].target);
        }
    }

    function _checkTarget(address to) private view {
        require(to != address(0) && to != msg.sender, InvalidApplication());
    }
}
