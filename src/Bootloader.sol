// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount, PackedUserOperation} from "account-abstraction/interfaces/IAccount.sol";
import {IAccountExecute} from "account-abstraction/interfaces/IAccountExecute.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IERC1822Proxiable} from "@openzeppelin/contracts/interfaces/draft-IERC1822.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {ERC165Checker} from "@openzeppelin/contracts/utils/introspection/ERC165Checker.sol";
import {Signer, Signers, IBootloaderHandoff} from "./Signer.sol";
import {BatchExecutionLib} from "leekt/lib/BatchExecutionLib.sol";
import {TransientAuthLib} from "leekt/lib/TransientAuthLib.sol";
import {FrameLogic} from "./FrameLogic.sol";
import {IntegratedAuth, IntegratedSetup} from "./integrated/IntegratedAuth.sol";

/// @notice Local signature extension. Execution uses the exact ERC-7821 mode and payload.
interface ISignedERC7821 is IERC7821 {
    function executeWithSignature(
        bytes32 mode,
        bytes calldata executionData,
        uint256 deadline,
        bytes calldata signature
    ) external payable;
}

/// @notice An ERC-1967 account with independent signer and implementation updates.
///         Validation commits mandatory changes before EntryPoint dispatches the application.
contract Bootloader is IntegratedAuth, IAccount, IERC1822Proxiable, ISignedERC7821, TokenCallbackHandler {
    using TransientSlot for TransientSlot.Bytes32Slot;
    using TransientSlot for TransientSlot.BooleanSlot;

    IEntryPoint public constant entryPoint = IEntryPoint(0x433709009B8330FDa32311DF1C2AFA402eD8D009);
    address private immutable SELF = address(this);
    bytes32 private constant BATCH_MODE = bytes32(bytes1(0x01));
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
    bytes32 private constant BATCH =
        keccak256("SignedExecution(bytes32 state,bytes32 mode,bytes executionData,uint256 nonce,uint256 deadline)");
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
    error InvalidImplementation();
    error InvalidApplication();
    error BadNonce();
    error InvalidSignature();
    error PendingExecution();
    error Expired();
    error InsufficientOuterGas();

    event SignersUpdated(uint256 indexed nonce, bytes32 indexed signersHash);
    event ImplementationUpdated(uint256 indexed nonce, address indexed implementation, bytes32 initHash);
    event ApplicationResult(bytes32 indexed executionHash, address indexed target, bool success);

    constructor(IntegratedSetup.Verifiers memory verifiers) IntegratedAuth(verifiers) {}

    receive() external payable {}

    /// @dev The proxy may initialize only in its constructor. Leave the OZ
    /// Initializable namespace available for a future implementation.
    function initialize(Signer[] calldata initial) external {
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
        require(address(this) == SELF, Unauthorized());
        return ERC1967Utils.IMPLEMENTATION_SLOT;
    }

    /// @dev A new reusable key requires a proof. Append abi.encode(bytes[] proofs)
    /// to the ordinary selector + arguments. The exact bytes are signed.
    function updateSigners(Signer[] calldata next) external onlySelf {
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

    /// @dev Signers choose the UUPS code and exact mandatory initializer.
    /// The destination must revert if its own setup or proofs are invalid.
    function updateImplementation(address next, bytes calldata initData) external onlySelf {
        require(PAIRED.tload() || !_hasOneTime(), RotationRequired());
        require(
            keccak256(msg.data) == keccak256(abi.encodeCall(this.updateImplementation, (next, initData))),
            InvalidUpdates()
        );
        require(next != SELF && next != address(this) && next.code.length != 0, InvalidImplementation());
        try IERC1822Proxiable(next).proxiableUUID() returns (bytes32 uuid) {
            require(uuid == ERC1967Utils.IMPLEMENTATION_SLOT, InvalidImplementation());
        } catch {
            revert InvalidImplementation();
        }

        // The signed destination can opt into a stricter setup and a fixed signer representation.
        Signer[] storage active = Signers.layout().signers;
        address target = next;
        bytes32 expected;
        if (ERC165Checker.supportsInterface(next, type(IBootloaderHandoff).interfaceId)) {
            (target, expected) = IBootloaderHandoff(next).previewHandoff(active, PAIRED.tload(), initData);
        } else {
            expected = keccak256(abi.encode(active));
        }
        uint256 epoch = ++_nonce().value;
        ERC1967Utils.upgradeToAndCall(next, initData);
        require(
            ERC1967Utils.getImplementation() == target && updateNonce() == epoch
                && keccak256(abi.encode(active)) == expected,
            InvalidImplementation()
        );
        emit ImplementationUpdated(epoch, target, keccak256(initData));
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
            if (op.callData.length != 0) {
                if (ERC1967Utils.getImplementation() == SELF) _checkBatch(op.callData);
                else _checkDispatch(bytes4(op.callData));
            }
        } else {
            // Execution path for reusable keys. It offers no persistence
            // on execution failure and must never spend a one-time authority.
            require(!_hasOneTime(), RotationRequired());
            require(op.callData.length != 0, InvalidUpdates());
            if (!_valid(executionHash(hash), sig)) return 1;
            if (bytes4(op.callData) == this.executeUpdates.selector) {
                _checkExecution(op.callData);
            } else {
                _checkBatch(op.callData);
            }
        }
        if (op.callData.length != 0) {
            PENDING.tstore(keccak256(abi.encode(ERC1967Utils.getImplementation(), hash, keccak256(op.callData))));
            TransientAuthLib.mark(AUTH, hash);
        }
        return 0;
    }

    /// @dev The destination owns its ABI. Reserve the update selectors and
    /// the ERC-4337 selector that would cause EntryPoint to rewrite callData.
    function _checkDispatch(bytes4 selector) private pure {
        require(
            selector != Bootloader.executeUpdates.selector && selector != Bootloader.updateImplementation.selector
                && selector != Bootloader.updateSigners.selector && selector != IAccountExecute.executeUserOp.selector,
            InvalidApplication()
        );
    }

    function supportsExecutionMode(bytes32 mode) public pure returns (bool) {
        return mode == BATCH_MODE;
    }

    /// @dev Bootloader accepts only a canonical atomic batch, without opData.
    function _checkBatch(bytes calldata cd) private view {
        require(BatchExecutionLib.hasExecuteSelector(cd), InvalidApplication());
        (bytes32 mode, bytes memory payload) = abi.decode(cd[4:], (bytes32, bytes));
        _checkEnvelope(cd, mode, payload);
    }

    function _checkEnvelope(bytes calldata cd, bytes32 mode, bytes memory data) private view {
        require(keccak256(cd) == keccak256(abi.encodeCall(this.execute, (mode, data))), InvalidApplication());
        _checkCalls(mode, data);
    }

    function _checkCalls(bytes32 mode, bytes memory payload) private view {
        require(supportsExecutionMode(mode), InvalidApplication());
        Execution[] memory calls = abi.decode(payload, (Execution[]));
        require(calls.length != 0 && keccak256(payload) == keccak256(abi.encode(calls)), InvalidApplication());
        for (uint256 i; i < calls.length; ++i) {
            require(calls[i].target != address(0) && calls[i].target != address(this), InvalidApplication());
        }
    }

    function _checkExecution(bytes calldata cd) private view {
        (uint256 nonce, bytes[] memory calls) = abi.decode(cd[4:], (uint256, bytes[]));
        require(nonce == updateNonce(), BadNonce());
        require(calls.length == 1 || calls.length == 2, InvalidUpdates());
        if (bytes4(calls[0]) == this.updateSigners.selector) {
            // Validation-only for Bunker-style transitions in either direction.
            Signer[] memory list = abi.decode(Bytes.slice(calls[0], 4), (Signer[]));
            for (uint256 i; i < list.length; ++i) {
                require(list[i].verifier != oneTime, RotationRequired());
            }
        }
    }

    function _consumeExecution() private {
        require(msg.sender == address(entryPoint), Unauthorized());
        bytes32 hash = TransientAuthLib.currentUserOpHash();
        require(PENDING.tload() == keccak256(abi.encode(SELF, hash, keccak256(msg.data))), Unauthorized());
        require(hash != 0 && TransientAuthLib.isAuthorized(AUTH, hash), Unauthorized());
        PENDING.tstore(0);
    }

    /// @notice Enforce our batch rules even when another implementation validated the operation.
    function execute(bytes32 mode, bytes calldata executionData) external payable {
        _consumeExecution();
        _checkEnvelope(msg.data, mode, executionData);
        _runBatch(executionData);
    }

    function _runBatch(bytes calldata data) private {
        IN_ACTION.tstore(true);
        BatchExecutionLib.executeBatchCalldata(data);
        IN_ACTION.tstore(false);
    }

    function signedExecutionHash(bytes32 mode, bytes calldata executionData, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _typed(
            keccak256(abi.encode(BATCH, authorityHash(), mode, keccak256(executionData), executionNonce(), deadline))
        );
    }

    /// @dev A standalone atomic batch has no rotation. It can only use reusable keys.
    function executeWithSignature(
        bytes32 mode,
        bytes calldata executionData,
        uint256 deadline,
        bytes calldata signature
    ) external payable {
        _idle();
        require(block.timestamp <= deadline, Expired());
        require(!_hasOneTime(), RotationRequired());
        require(_valid(signedExecutionHash(mode, executionData, deadline), signature), InvalidSignature());
        _checkCalls(mode, executionData);
        ++_executionNonce().value;
        _runBatch(executionData);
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
    /// authorizes ERC-1271 in Bootloader.
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }

    /// @dev Pinned EIP-8141 draft. VERIFY must be followed by exactly one
    /// SENDER frame targeting this account. No unguarded subsequent action.
    function verifyFrame() external {
        require(msg.sender == address(0xaa), Unauthorized());
        Address.functionDelegateCall(address(frameLogic), abi.encodeCall(FrameLogic.verifyFrame, ()));
    }
}
