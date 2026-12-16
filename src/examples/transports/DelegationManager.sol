// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7579Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {
    ATOMIC_BATCH_MODE,
    SINGLE_DEFAULT,
    SINGLE_TRY,
    SINGLE_HEADER_SIZE,
    DELEGATION_HEADER_SIZE,
    DELEGATION_TYPEHASH,
    DELEGATION_GAS_RESERVE
} from "../ExampleConstants.sol";
import {Signer, SignerLib} from "../../auth/Signer.sol";
import {TypedData} from "../../auth/SignerAuth.sol";
import {ITransportAccount} from "./ITransportAccount.sol";

/// @notice External ERC-7710 manager for exact, single-use permissions. Accounts opt in by registering this executor.
contract DelegationManager is TypedData, ReentrancyGuardTransient {
    mapping(address account => uint256) public delegationNonce;

    error InvalidSignature();
    error Expired();
    error InvalidRedemption();
    error InvalidRoute();
    error InsufficientOuterGas();

    event Redeemed(
        bytes32 indexed digest, address indexed account, address indexed redeemer, address target, bool success
    );

    function supportsDelegationMode(bytes4 callback, bytes32 mode) public pure returns (bool) {
        if (callback == IERC7821.execute.selector) return mode == ATOMIC_BATCH_MODE;
        return callback == IERC7579Execution.executeFromExecutor.selector
            && (mode == SINGLE_DEFAULT || mode == SINGLE_TRY || mode == ATOMIC_BATCH_MODE);
    }

    function delegationHash(
        address account,
        address redeemer,
        bytes4 callback,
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
                    account,
                    ITransportAccount(account).authorityHash(),
                    redeemer,
                    delegationNonce[account],
                    callback,
                    mode,
                    keccak256(execution),
                    deadline,
                    gasLimit,
                    keccak256(updates)
                )
            )
        );
    }

    /// @dev Context = account[20] || callback[4] || deadline[32] || gasLimit[32] || ordered framed signatures || updates.
    function redeemDelegations(bytes[] calldata contexts, bytes32[] calldata modes, bytes[] calldata executions)
        external
        nonReentrant
    {
        require(
            contexts.length != 0 && contexts.length == modes.length && modes.length == executions.length,
            InvalidRedemption()
        );
        for (uint256 i; i < contexts.length; ++i) {
            _redeem(contexts[i], modes[i], executions[i], i + 1 == contexts.length);
        }
    }

    function _redeem(bytes calldata context, bytes32 mode, bytes calldata execution, bool last) private {
        require(context.length >= DELEGATION_HEADER_SIZE && execution.length >= SINGLE_HEADER_SIZE, InvalidRedemption());
        address account = address(bytes20(context[:20]));
        bytes4 callback = bytes4(context[20:24]);
        uint256 deadline = uint256(bytes32(context[24:56]));
        uint256 gasLimit = uint256(bytes32(context[56:88]));
        require(supportsDelegationMode(callback, mode), InvalidRedemption());
        require(block.timestamp <= deadline, Expired());
        ITransportAccount wallet = ITransportAccount(account);
        Signer[] memory current = wallet.signers();
        // The signed updates start after exactly N framed proofs. Keep the singleton wire format.
        uint256 end = DELEGATION_HEADER_SIZE;
        for (uint256 i; i < current.length; ++i) {
            require(end + 2 <= context.length, InvalidRedemption());
            end += 2 + uint256(uint16(bytes2(context[end:end + 2])));
        }
        require(end <= context.length, InvalidRedemption());
        bytes calldata updates = context[end:];
        address module = _route(wallet, callback);
        address implementation = last ? address(0) : wallet.implementation();
        bytes32 digest = delegationHash(account, msg.sender, callback, mode, execution, deadline, gasLimit, updates);
        require(SignerLib.validate(current, digest, context[DELEGATION_HEADER_SIZE:end]), InvalidSignature());
        ++delegationNonce[account];

        bool batch = mode == ATOMIC_BATCH_MODE;
        bool optional = mode == SINGLE_TRY;
        address target = batch ? account : address(bytes20(execution));
        bool success = true;
        if (!batch && target == account) {
            // The transport permits only a zero-value executeUpdates self-call here.
            require(!optional && gasLimit == 0 && updates.length == 0, InvalidRedemption());
            IERC7579Execution(account).executeFromExecutor(SINGLE_DEFAULT, execution);
        } else {
            require(target != address(0) && gasLimit != 0, InvalidRedemption());
            if (updates.length != 0) {
                require(optional, InvalidRedemption());
                IERC7579Execution(account)
                    .executeFromExecutor(SINGLE_DEFAULT, abi.encodePacked(account, uint256(0), updates));
                require(_route(wallet, callback) == module, InvalidRoute());
            }
            // TRY is the manager's failure policy. Only the application callback may fail.
            bytes memory data = abi.encodeWithSelector(callback, optional ? SINGLE_DEFAULT : mode, execution);
            success = _call(account, data, gasLimit, optional);
        }
        // Never continue a redemption batch across an implementation switch or revocation.
        if (!last) {
            require(wallet.implementation() == implementation && _route(wallet, callback) == module, InvalidRoute());
        }
        emit Redeemed(digest, account, msg.sender, target, success);
    }

    function _route(ITransportAccount wallet, bytes4 callback) private view returns (address module) {
        module = wallet.executorFor(address(this));
        require(module.code.length != 0, InvalidRoute());
        if (callback == IERC7579Execution.executeFromExecutor.selector) {
            require(wallet.transportFor(callback) == module, InvalidRoute());
        }
    }

    function _call(address account, bytes memory data, uint256 gasLimit, bool optional) private returns (bool success) {
        // The signed budget includes the proxy and module. Keep gas for cleanup and never copy TRY revert data.
        require(gasleft() > gasLimit + gasLimit / 63 + DELEGATION_GAS_RESERVE, InsufficientOuterGas());
        assembly ("memory-safe") {
            success := call(gasLimit, account, 0, add(data, 32), mload(data), 0, 0)
        }
        if (!success && !optional) LowLevelCall.bubbleRevert();
    }
}
