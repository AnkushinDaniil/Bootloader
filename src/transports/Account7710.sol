// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC7579Utils} from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {BootloaderFactory} from "../BootloaderFactory.sol";
import {
    DELEGATION_NONCE_SLOT,
    DELEGATION_TYPEHASH,
    DELEGATION_GAS_RESERVE,
    TRANSPORT_EXECUTOR_SLOT,
    SINGLE_DEFAULT,
    SINGLE_TRY
} from "../Constants.sol";
import {TransportAccount} from "./TransportAccount.sol";

interface ITransportRoutes {
    function transportFor(bytes4 selector) external view returns (address);
}

/// @notice The proxy is its own ERC-7710 manager. A permission covers one exact single call or atomic batch.
contract Account7710 is TransportAccount, ReentrancyGuardTransient {
    using TransientSlot for bytes32;
    using TransientSlot for TransientSlot.AddressSlot;

    error InvalidRedemption();
    error InsufficientOuterGas();

    event Redeemed(bytes32 indexed digest, address indexed redeemer, address indexed target, bool success);

    constructor(BootloaderFactory source) TransportAccount(source) {}

    function delegationNonce() public view returns (uint256) {
        return StorageSlot.getUint256Slot(DELEGATION_NONCE_SLOT).value;
    }

    function supportsDelegationMode(bytes32 mode) public pure returns (bool) {
        return mode == SINGLE_DEFAULT || mode == SINGLE_TRY || supportsExecutionMode(mode);
    }

    function delegationHash(
        address redeemer,
        bytes32 mode,
        bytes calldata execution,
        uint256 deadline,
        uint256 gasLimit,
        bytes calldata updates
    ) public view returns (bytes32) {
        return _typed(
            keccak256(
                abi.encode(
                    DELEGATION_TYPEHASH,
                    authorityHash(),
                    redeemer,
                    delegationNonce(),
                    mode,
                    keccak256(execution),
                    deadline,
                    gasLimit,
                    keccak256(updates)
                )
            )
        );
    }

    /// @dev Context = deadline[32] || gasLimit[32] || framed signature || optional executeUpdates calldata.
    /// Each tuple uses the authority and nonce left by the preceding tuple. A switch must be last.
    function redeemDelegations(bytes[] calldata contexts, bytes32[] calldata modes, bytes[] calldata executions)
        external
    {
        _idle();
        require(
            contexts.length != 0 && contexts.length == modes.length && modes.length == executions.length,
            InvalidRedemption()
        );
        address implementation = ERC1967Utils.getImplementation();
        for (uint256 i; i < contexts.length; ++i) {
            require(ERC1967Utils.getImplementation() == implementation, InvalidImplementation());
            if (implementation != SELF) {
                require(ITransportRoutes(address(this)).transportFor(msg.sig) == SELF, InvalidImplementation());
            }
            _redeem(contexts[i], modes[i], executions[i]);
        }
    }

    function _redeem(bytes calldata context, bytes32 mode, bytes calldata execution) private {
        require(supportsDelegationMode(mode) && context.length >= 66 && execution.length >= 52, InvalidRedemption());
        uint256 deadline = uint256(bytes32(context[:32]));
        uint256 gasLimit = uint256(bytes32(context[32:64]));
        uint256 end = 66 + uint256(uint16(bytes2(context[64:66])));
        require(end <= context.length, InvalidRedemption());
        require(block.timestamp <= deadline, Expired());
        bytes calldata updates = context[end:];
        bytes32 digest = delegationHash(msg.sender, mode, execution, deadline, gasLimit, updates);
        require(_valid(digest, context[64:end]), InvalidSignature());
        ++StorageSlot.getUint256Slot(DELEGATION_NONCE_SLOT).value;

        if (supportsExecutionMode(mode)) {
            require(updates.length == 0 && gasLimit != 0, InvalidRedemption());
            // Route only this authenticated self-call back to the same module, even alongside Frames.
            TRANSPORT_EXECUTOR_SLOT.asAddress().tstore(SELF);
            _call(address(this), 0, abi.encodeCall(this.execute, (mode, execution)), gasLimit, mode);
            TRANSPORT_EXECUTOR_SLOT.asAddress().tstore(address(0));
            emit Redeemed(digest, msg.sender, address(this), true);
            return;
        }

        (address target, uint256 value, bytes calldata data) = ERC7579Utils.decodeSingle(execution);
        bool success = true;
        if (target == address(this)) {
            // Update-only calls are mandatory. No other self-call is available to a delegate.
            require(mode == SINGLE_DEFAULT && value == 0 && gasLimit == 0 && updates.length == 0, InvalidRedemption());
            _apply(data);
        } else {
            require(target != address(0) && gasLimit != 0, InvalidRedemption());
            if (updates.length != 0) {
                require(mode == SINGLE_TRY, InvalidRedemption());
                _apply(updates);
            }
            success = _call(target, value, data, gasLimit, mode);
        }
        emit Redeemed(digest, msg.sender, target, success);
    }

    function _idle() internal view override nonReentrantView {}

    function _authorizeExecution() internal view override {
        require(msg.sender == address(this) && _reentrancyGuardEntered(), Unauthorized());
    }

    function _call(address target, uint256 value, bytes memory data, uint256 gasLimit, bytes32 mode)
        private
        nonReentrant
        returns (bool success)
    {
        // Leave room for EIP-150, value transfer, cleanup and the event. TRY never copies return data.
        require(gasleft() > gasLimit + gasLimit / 63 + DELEGATION_GAS_RESERVE, InsufficientOuterGas());
        assembly ("memory-safe") {
            success := call(gasLimit, target, value, add(data, 32), mload(data), 0, 0)
        }
        if (!success && mode != SINGLE_TRY) LowLevelCall.bubbleRevert();
    }
}
