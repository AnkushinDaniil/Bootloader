// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount, PackedUserOperation} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IERC1822Proxiable} from "@openzeppelin/contracts/interfaces/draft-IERC1822.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {SlotDerivation} from "@openzeppelin/contracts/utils/SlotDerivation.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {LeanAccount} from "lean/src/LeanAccount.sol";
import {LeanAuth} from "./LeanAuth.sol";

/// @notice A migration-only ERC-1967 account. The two privileged operations are
///         self-calls. Each authorization route reaches the same two functions.
contract Bootloader is IAccount, IERC1822Proxiable, TokenCallbackHandler, EIP712, LeanAuth {
    // The v0.9 address is a trust assumption on supported ERC-4337 networks.
    IEntryPoint public constant entryPoint = IEntryPoint(0x433709009B8330FDa32311DF1C2AFA402eD8D009);
    address private immutable FACTORY = msg.sender;
    address private immutable SELF = address(this);

    bytes32 private constant SIGNED_UPDATE = keccak256("SignedUpdate(bytes execution,uint256 deadline)");
    bytes32 private constant VALIDATION_UPDATE = keccak256("ValidationUpdate(bytes32 userOpHash,bytes execution)");

    error Unauthorized();
    error InvalidImplementation();
    error InvalidUpdates();
    error BadNonce();
    error InvalidSignature();
    error Expired();
    error PendingExecution();
    error SignersNotPreserved();

    event SignersUpdated(uint256 indexed nonce, bytes32 indexed signersHash);
    event ImplementationUpdated(uint256 indexed nonce, address indexed implementation, bytes32 initHash);

    // EntryPoint validates the whole bundle before executing any operation. Do not
    // install different code underneath a pending execution in the same transaction.
    using TransientSlot for TransientSlot.Bytes32Slot;
    TransientSlot.Bytes32Slot private constant PENDING =
        TransientSlot.Bytes32Slot.wrap(keccak256("bootloader.storage.PendingExecution"));

    constructor() EIP712("Bootloader", "1") {}

    modifier onlySelf() {
        require(msg.sender == address(this) && ERC1967Utils.getImplementation() == SELF, Unauthorized());
        require(PENDING.tload() == 0, PendingExecution());
        _;
    }

    receive() external payable {}

    function proxiableUUID() external view returns (bytes32) {
        require(address(this) == SELF, Unauthorized());
        return ERC1967Utils.IMPLEMENTATION_SLOT;
    }

    /// @dev Constructor delegatecall only. Leave OZ Initializable storage untouched for Bunker.
    function initialize(LeanAccount.Signer[] calldata initial) external {
        require(msg.sender == FACTORY && ERC1967Utils.getImplementation() == SELF, Unauthorized());
        require(!_initialized(), LeanAccount.AlreadyInitialized());
        _replace(initial);
        emit SignersUpdated(0, keccak256(abi.encode(initial)));
    }

    /// @notice Replace the complete, ordered, all-of list. No implicit additions or removals.
    function updateSigners(LeanAccount.Signer[] calldata next) external onlySelf {
        _replace(next);
        emit SignersUpdated(++_nonce().value, keccak256(abi.encode(next)));
    }

    /// @notice Empty initData means the destination must expose the same Lean signer list.
    ///         For a different storage scheme, supply the entire atomic initialization call.
    function updateImplementation(address next, bytes calldata initData) external onlySelf {
        require(next != SELF && next.code.length != 0, InvalidImplementation());
        require(IERC1822Proxiable(next).proxiableUUID() == ERC1967Utils.IMPLEMENTATION_SLOT, InvalidImplementation());
        bytes32 beforeHash = 0;
        if (initData.length == 0) beforeHash = _signersHash();
        emit ImplementationUpdated(++_nonce().value, next, keccak256(initData));
        ERC1967Utils.upgradeToAndCall(next, initData);
        require(ERC1967Utils.getImplementation() == next, InvalidImplementation());
        if (initData.length == 0) {
            require(keccak256(abi.encode(this.signers())) == beforeHash, SignersNotPreserved());
        }
    }

    /// @notice Number of successful individual updates. A pair increments it twice.
    function updateNonce() public view returns (uint256) {
        return _nonce().value;
    }

    /// @notice EntryPoint execution, or a batch from this account. Never dispatch
    ///         another selector, or a second call after switching implementation.
    function executeUpdates(uint256 nonce, bytes[] calldata calls) external {
        if (msg.sender == address(entryPoint)) {
            require(PENDING.tload() == keccak256(msg.data), Unauthorized());
            PENDING.tstore(0);
        } else {
            require(msg.sender == address(this), Unauthorized());
        }
        require(nonce == updateNonce(), BadNonce());
        require(calls.length == 1 || calls.length == 2, InvalidUpdates());
        for (uint256 i; i < calls.length; ++i) {
            bytes4 selector = bytes4(calls[i]);
            bool signerUpdate = i == 0 && selector == this.updateSigners.selector;
            bool codeUpdate = i == calls.length - 1 && selector == this.updateImplementation.selector;
            require(signerUpdate || codeUpdate, InvalidUpdates());
            Address.functionCall(address(this), calls[i]);
        }
    }

    function signedUpdateHash(bytes calldata execution, uint256 deadline) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(SIGNED_UPDATE, keccak256(execution), deadline)));
    }

    /// @notice Relayed outside ERC-4337. The execution includes the signed update nonce.
    function executeWithSignature(bytes calldata execution, uint256 deadline, bytes calldata signatures) external {
        require(block.timestamp <= deadline, Expired());
        require(_valid(signedUpdateHash(execution, deadline), signatures), InvalidSignature());
        _execute(execution);
    }

    function validationUpdateHash(bytes32 userOpHash, bytes calldata execution) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(VALIDATION_UPDATE, userOpHash, keccak256(execution))));
    }

    /// @dev Nonempty callData uses ordinary Lean signatures on userOpHash. With empty
    ///      callData, signature is uint32(len) || execution || Lean signatures on
    ///      validationUpdateHash. EntryPoint v0.9 then skips the execution call.
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingFunds)
        external
        returns (uint256)
    {
        require(
            msg.sender == address(entryPoint) && msg.sender.code.length != 0 && op.sender == address(this),
            Unauthorized()
        );
        require(PENDING.tload() == 0, PendingExecution());
        uint256 result = _validate(op, userOpHash);
        if (missingFunds != 0) {
            // EntryPoint checks that the deposit covers the required prefund.
            (bool success,) = payable(msg.sender).call{value: missingFunds}("");
            (success);
        }
        return result;
    }

    function _validate(PackedUserOperation calldata op, bytes32 userOpHash) private returns (uint256) {
        bytes calldata sig = op.signature;
        if (op.callData.length != 0) {
            _checkExecution(op.callData);
            if (!_valid(userOpHash, sig)) return 1;
            PENDING.tstore(keccak256(op.callData));
        } else {
            if (sig.length < 4) return 1;
            uint256 end = 4 + uint256(uint32(bytes4(sig[:4])));
            if (end > sig.length) return 1;
            bytes calldata execution = sig[4:end];
            if (!_valid(validationUpdateHash(userOpHash, execution), sig[end:])) return 1;
            _execute(execution);
        }
        return 0;
    }

    function _execute(bytes calldata execution) private {
        _checkExecution(execution);
        Address.functionCall(address(this), execution);
    }

    function _checkExecution(bytes calldata execution) private view {
        require(execution.length >= 68 && bytes4(execution) == this.executeUpdates.selector, InvalidUpdates());
        require(uint256(bytes32(execution[4:36])) == updateNonce(), BadNonce());
    }

    function _nonce() private pure returns (StorageSlot.Uint256Slot storage) {
        return StorageSlot.getUint256Slot(SlotDerivation.erc7201Slot("bootloader.storage.UpdateNonce"));
    }
}
