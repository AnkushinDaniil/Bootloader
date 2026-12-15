// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount, PackedUserOperation} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IERC1822Proxiable} from "@openzeppelin/contracts/interfaces/draft-IERC1822.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {LeanAccount} from "lean/src/LeanAccount.sol";
import {BatchExecutionLib} from "leekt/lib/BatchExecutionLib.sol";
import {TransientAuthLib} from "leekt/lib/TransientAuthLib.sol";
import {BATCH_MODE, BATCH_OPDATA_MODE} from "leekt/Constants.sol";
import {LeanFrameAccount} from "lean/src/frame/LeanFrameAccount.sol";
import {LeanAuth, LeanSetup} from "./LeanAuth.sol";
import {Destinations} from "./Destinations.sol";

/// @notice An ERC-1967 account with independent signer and implementation updates.
///         Validation commits mandatory changes before EntryPoint dispatches the application.
contract Bootloader is LeanAuth, IAccount, IERC1822Proxiable, TokenCallbackHandler {
    using TransientSlot for TransientSlot.Bytes32Slot;
    using TransientSlot for TransientSlot.BooleanSlot;

    IEntryPoint public constant entryPoint = IEntryPoint(0x433709009B8330FDa32311DF1C2AFA402eD8D009);
    Destinations public immutable destinations;
    bytes4 public constant VERSION = bytes4("BL01");

    // One pending execution at most. A per-operation capability is checked
    // separately, as in AccountBase.updatePostBunkerSigner.
    bytes32 private constant AUTH = keccak256("bootloader.Execution");
    TransientSlot.Bytes32Slot private constant PENDING =
        TransientSlot.Bytes32Slot.wrap(keccak256("bootloader.storage.PendingExecution"));
    TransientSlot.BooleanSlot private constant PAIRED = TransientSlot.BooleanSlot.wrap(keccak256("bootloader.Paired"));
    TransientSlot.BooleanSlot private constant IN_ACTION =
        TransientSlot.BooleanSlot.wrap(keccak256("bootloader.InAction"));

    bytes32 private constant VALIDATION =
        keccak256("ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)");
    bytes32 private constant EXECUTION = keccak256("Execution(bytes32 state,bytes32 userOpHash)");
    bytes32 private constant SIGNED = keccak256("SignedUpdate(bytes32 state,bytes execution,uint256 deadline)");
    bytes32 private constant TRY = keccak256(
        "UpdateAndTry(bytes32 state,bytes execution,address executor,address redeemer,address target,uint256 value,uint256 gasLimit,bytes data,uint256 deadline)"
    );

    struct Action {
        address target;
        uint256 value;
        uint256 gasLimit;
        bytes data;
    }

    error Unauthorized();
    error InvalidUpdates();
    error BadNonce();
    error InvalidSignature();
    error PendingExecution();
    error Expired();
    error InsufficientOuterGas();
    error InvalidFrame();

    event SignersUpdated(uint256 indexed nonce, bytes32 indexed signersHash);
    event ImplementationUpdated(uint256 indexed nonce, address indexed implementation, bytes32 initHash);
    event ApplicationResult(bytes32 indexed executionHash, address indexed target, bool success);

    constructor(LeanSetup.Verifiers memory verifiers, Destinations targets) LeanAuth(verifiers, targets.oneTime()) {
        destinations = targets;
    }

    receive() external payable {}

    /// @dev The proxy may initialize only in its constructor. Leave the OZ
    /// Initializable namespace available for a later Bunker handoff.
    function initialize(LeanAccount.Signer[] calldata initial) external {
        require(address(this).code.length == 0 && ERC1967Utils.getImplementation() != address(0), Unauthorized());
        _initialize(initial);
        emit SignersUpdated(0, keccak256(abi.encode(initial)));
    }

    modifier onlySelf() {
        require(msg.sender == address(this), Unauthorized());
        _idle();
        _;
    }

    function _idle() private view {
        require(PENDING.tload() == 0 && !IN_ACTION.tload(), PendingExecution());
    }

    function proxiableUUID() external view returns (bytes32) {
        require(ERC1967Utils.getImplementation() == address(0), Unauthorized());
        return ERC1967Utils.IMPLEMENTATION_SLOT;
    }

    /// @dev A new reusable key requires a proof. Append abi.encode(bytes[] proofs)
    /// to the ordinary selector + arguments. The exact bytes are signed.
    function updateSigners(LeanAccount.Signer[] calldata next) external onlySelf {
        bytes memory prefix = abi.encodeCall(this.updateSigners, next);
        require(
            msg.data.length >= prefix.length && keccak256(msg.data[:prefix.length]) == keccak256(prefix),
            InvalidUpdates()
        );
        bytes calldata suffix = msg.data[prefix.length:];
        bytes[] memory proofs = new bytes[](0);
        if (suffix.length != 0) {
            proofs = abi.decode(suffix, (bytes[]));
            require(keccak256(abi.encode(proofs)) == keccak256(suffix), InvalidUpdates());
        }
        _replace(next, proofs);
        emit SignersUpdated(++_nonce().value, keccak256(abi.encode(next)));
    }

    function updateImplementation(address next, bytes calldata initData) external onlySelf {
        bool paired = PAIRED.tload();
        require(paired || !_hasOneTime(), RotationRequired());
        require(
            keccak256(msg.data) == keccak256(abi.encodeCall(this.updateImplementation, (next, initData))),
            InvalidUpdates()
        );
        destinations.checkUpgrade(ERC1967Utils.getImplementation(), next, initData, paired);
        // Only runtime-identical Bootloader code or a pinned UUPS implementation can
        // pass checkUpgrade. The latter may run its exact initializer once.
        emit ImplementationUpdated(++_nonce().value, next, keccak256(initData));
        ERC1967Utils.upgradeToAndCall(next, initData);
        require(ERC1967Utils.getImplementation() == next, InvalidUpdates());
    }

    /// @notice Single operation or signer replacement followed by code update.
    /// The old authority authorizes both. Never resume dispatch on new code.
    function executeUpdates(uint256 nonce, bytes[] calldata calls) external {
        bool executionPhase = msg.sender == address(entryPoint);
        if (executionPhase) _consumeExecution();
        else require(msg.sender == address(this), Unauthorized());
        _idle();
        require(nonce == updateNonce(), BadNonce());
        require(calls.length == 1 || calls.length == 2, InvalidUpdates());
        require(keccak256(msg.data) == keccak256(abi.encodeCall(this.executeUpdates, (nonce, calls))), InvalidUpdates());
        bool pair = calls.length == 2;
        if (pair || bytes4(calls[0]) == this.updateSigners.selector) {
            require(bytes4(calls[0]) == this.updateSigners.selector, InvalidUpdates());
            Address.functionCall(address(this), calls[0]);
            if (executionPhase) require(!_hasOneTime(), RotationRequired());
            if (!pair) return;
        }
        bytes calldata last = calls[calls.length - 1];
        require(bytes4(last) == this.updateImplementation.selector, InvalidUpdates());
        if (pair) PAIRED.tstore(true);
        Address.functionCall(address(this), last);
        if (pair) PAIRED.tstore(false);
    }

    function _apply(bytes calldata execution) private {
        _idle();
        require(bytes4(execution) == this.executeUpdates.selector, InvalidUpdates());
        Address.functionCall(address(this), execution);
    }

    function validationUpdateHash(bytes32 userOpHash, bytes calldata execution) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(VALIDATION, VERSION, authorityHash(), userOpHash, keccak256(execution))));
    }

    /// @dev The execution route also commits to the current authority.
    /// A pending approval cannot revive if a key is removed and later restored.
    function executionHash(bytes32 userOpHash) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(EXECUTION, authorityHash(), userOpHash)));
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingFunds)
        external
        returns (uint256)
    {
        require(
            msg.sender == address(entryPoint) && msg.sender.code.length != 0 && op.sender == address(this),
            Unauthorized()
        );
        _idle();
        uint256 result = _validate(op, userOpHash);
        if (missingFunds != 0) {
            (bool paid,) = payable(msg.sender).call{value: missingFunds}("");
            (paid); // EntryPoint enforces prefunding.
        }
        return result;
    }

    /// @dev Port of BunkerAccount._validatePrimaryUserOp's validation-time
    /// transition, replacing either-of-two recovery with the current Lean N-of-N.
    function _validate(PackedUserOperation calldata op, bytes32 hash) private returns (uint256) {
        bytes calldata sig = op.signature;
        if (bytes4(sig) == VERSION) {
            if (sig.length < 8) return 1;
            uint256 end = 8 + uint256(uint32(bytes4(sig[4:8])));
            if (end > sig.length) return 1;
            bytes calldata execution = sig[8:end];
            if (!_valid(validationUpdateHash(hash, execution), sig[end:])) return 1;
            _apply(execution);
            // A rejected ABI reverts every write above. No application CALL here.
            destinations.checkApplication(ERC1967Utils.getImplementation(), op.nonce, op.callData);
        } else {
            // Execution path for reusable keys. It offers no persistence
            // on execution failure and must never spend a one-time authority.
            require(!_hasOneTime(), RotationRequired());
            require(op.callData.length != 0, InvalidUpdates());
            if (!_valid(executionHash(hash), sig)) return 1;
            if (bytes4(op.callData) == this.executeUpdates.selector) {
                _checkExecution(op.callData);
            } else {
                destinations.checkApplication(ERC1967Utils.getImplementation(), op.nonce, op.callData);
            }
        }
        if (op.callData.length != 0) {
            PENDING.tstore(keccak256(abi.encode(hash, keccak256(op.callData))));
            TransientAuthLib.mark(AUTH, hash);
        }
        return 0;
    }

    function _checkExecution(bytes calldata cd) private view {
        (uint256 nonce, bytes[] memory calls) = abi.decode(cd[4:], (uint256, bytes[]));
        require(nonce == updateNonce(), BadNonce());
        require(calls.length == 1 || calls.length == 2, InvalidUpdates());
        if (bytes4(calls[0]) == this.updateSigners.selector) {
            // Validation-only for Bunker-style transitions in either direction.
            LeanAccount.Signer[] memory list = abi.decode(Bytes.slice(calls[0], 4), (LeanAccount.Signer[]));
            for (uint256 i; i < list.length; ++i) {
                require(list[i].verifier != oneTime, RotationRequired());
            }
        }
    }

    function _consumeExecution() private {
        require(msg.sender == address(entryPoint), Unauthorized());
        bytes32 hash = TransientAuthLib.currentUserOpHash();
        require(PENDING.tload() == keccak256(abi.encode(hash, keccak256(msg.data))), Unauthorized());
        require(hash != 0 && TransientAuthLib.isAuthorized(AUTH, hash), Unauthorized());
        PENDING.tstore(0);
    }

    /// @notice Application execution only. Validation checked the exact batch,
    /// including mode, targets, canonical byte layout and nonempty calls.
    function execute(bytes32 mode, bytes calldata data) external payable {
        _consumeExecution();
        IN_ACTION.tstore(true);
        if (mode == BATCH_MODE) BatchExecutionLib.executeBatchCalldata(data);
        else if (mode == BATCH_OPDATA_MODE) BatchExecutionLib.executeBatchOpDataCalldata(data);
        else revert InvalidUpdates();
        IN_ACTION.tstore(false);
    }

    function signedUpdateHash(bytes calldata execution, uint256 deadline) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(SIGNED, authorityHash(), keccak256(execution), deadline)));
    }

    function executeWithSignature(bytes calldata execution, uint256 deadline, bytes calldata signatures) external {
        require(block.timestamp <= deadline, Expired());
        require(_valid(signedUpdateHash(execution, deadline), signatures), InvalidSignature());
        _apply(execution);
    }

    function tryHash(
        bytes calldata execution,
        address executor,
        address redeemer,
        Action calldata action,
        uint256 deadline
    ) public view returns (bytes32) {
        return _typed(
            keccak256(
                abi.encode(
                    TRY,
                    authorityHash(),
                    keccak256(execution),
                    executor,
                    redeemer,
                    action.target,
                    action.value,
                    action.gasLimit,
                    keccak256(action.data),
                    deadline
                )
            )
        );
    }

    /// @notice Stateful direct or ERC-7710 permission. For direct use, the
    /// signers bind the relayer as executor and redeemer.
    function executeWithAction(
        bytes calldata execution,
        address redeemer,
        Action calldata action,
        uint256 deadline,
        bytes calldata signatures
    ) external returns (bool) {
        require(block.timestamp <= deadline, Expired());
        require(_valid(tryHash(execution, msg.sender, redeemer, action, deadline), signatures), InvalidSignature());
        return _updateAndTry(execution, action);
    }

    /// @notice Use a single SENDER self-call. Never rely on an independent
    /// second frame being conditional on the success of the first.
    function updateAndTry(bytes calldata execution, Action calldata action) external onlySelf returns (bool) {
        return _updateAndTry(execution, action);
    }

    function _updateAndTry(bytes calldata execution, Action calldata action) private returns (bool ok) {
        address target = action.target;
        require(target != address(0) && target != address(this), InvalidUpdates());
        bytes32 commitment = keccak256(execution);
        _apply(execution);
        IN_ACTION.tstore(true);
        bytes memory input = action.data;
        uint256 gasLimit = action.gasLimit;
        uint256 value = action.value;
        // Budget for EIP-150, cold/value CALL overhead, cleanup and the event.
        // Copy no return data, even if the application returns a very large blob.
        require(gasleft() > gasLimit + gasLimit / 63 + 60000, InsufficientOuterGas());
        assembly ("memory-safe") {
            ok := call(gasLimit, target, value, add(input, 32), mload(input), 0, 0)
        }
        IN_ACTION.tstore(false);
        emit ApplicationResult(commitment, target, ok);
    }

    /// @dev A view check can never retire a key. No off-chain signature
    /// authorizes ERC-1271 in this migration-only implementation.
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }

    /// @dev Pinned EIP-8141 draft. VERIFY must be followed by exactly one
    /// SENDER frame targeting this account. No unguarded subsequent action.
    function verifyFrame() external {
        require(msg.sender == address(0xaa), Unauthorized());
        uint256 next = _param(abi.encodePacked(uint8(1), uint256(10))) + 1;
        require(_param(abi.encodePacked(uint8(1), uint256(9))) == next + 1, InvalidFrame());
        require(_param(abi.encodePacked(uint8(2), uint256(2), next)) == 2, InvalidFrame());
        require(_param(abi.encodePacked(uint8(2), uint256(0), next)) == uint160(address(this)), InvalidFrame());
        Address.functionDelegateCall(address(frameLogic), abi.encodeCall(LeanFrameAccount.verifyFrame, ()));
    }

    function _param(bytes memory input) private returns (uint256) {
        return abi.decode(Address.functionDelegateCall(frameLogic.frameHelper(), input), (uint256));
    }
}
