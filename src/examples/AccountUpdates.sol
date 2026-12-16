// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1822Proxiable} from "@openzeppelin/contracts/interfaces/draft-IERC1822.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {ERC165Checker} from "@openzeppelin/contracts/utils/introspection/ERC165Checker.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {IAccountSigner} from "./IAccountSigner.sol";
import {ACTIVATION_SLOT, SIGNED_UPDATE_TYPEHASH} from "./ExampleConstants.sol";
import {AccountAuth} from "../auth/AccountAuth.sol";
import {Signer} from "../auth/Signer.sol";

/// @dev Signer and implementation updates for the installed account.
abstract contract AccountUpdates is AccountAuth, IERC1822Proxiable, IERC165, IAccountSigner {
    error Unauthorized();
    error InvalidUpdates();
    error BadNonce();
    error InvalidSignature();
    error InvalidSetup();
    error Expired();

    event ImplementationUpdated(uint256 indexed nonce, address indexed implementation, bytes32 initHash);

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(IERC165).interfaceId || id == type(IAccountSigner).interfaceId;
    }

    function _activation() internal pure returns (StorageSlot.Bytes32Slot storage) {
        return StorageSlot.getBytes32Slot(ACTIVATION_SLOT);
    }

    function signers() external view returns (Signer[] memory) {
        return _signers();
    }

    function authorityHash() public view returns (bytes32) {
        return _authorityHash(_signers());
    }

    function keyProofHash(bytes32 nextSigners, uint256 index) public view returns (bytes32) {
        return _keyProofAt(authorityHash(), nextSigners, index);
    }

    receive() external payable {}

    function proxiableUUID() external view returns (bytes32) {
        require(address(this) == SELF, Unauthorized());
        return ERC1967Utils.IMPLEMENTATION_SLOT;
    }

    function signerHash() public view returns (bytes32) {
        return keccak256(abi.encode(_signers()));
    }

    /// @dev Implementations may disallow an update while other work is pending.
    function _idle() internal view virtual {}

    modifier onlySelf() {
        require(msg.sender == address(this), Unauthorized());
        _idle();
        _;
    }

    /// @dev One raw proof per position. Retained pairs require an empty entry.
    function updateSigners(Signer[] calldata next, bytes[] calldata proofs) external onlySelf {
        require(keccak256(msg.data) == keccak256(abi.encodeCall(this.updateSigners, (next, proofs))), InvalidUpdates());
        _replace(next, proofs);
    }

    /// @notice After installation, an authenticated self-call needs no separate migration signature.
    function migrate(address next, bytes calldata initData) external {
        updateImplementation(next, initData);
    }

    function updateImplementation(address next, bytes calldata initData) public onlySelf {
        _upgrade(next, initData, msg.data);
    }

    function _upgrade(address next, bytes memory initData, bytes calldata raw) private {
        // The external dispatcher or executeUpdates has already checked the selector.
        require(keccak256(raw[4:]) == keccak256(abi.encode(next, initData)), InvalidUpdates());
        // An account advertising the signer profile must carry the complete ordered list.
        // Other targets define their own authority through an explicit, signed initializer.
        bool compatible = ERC165Checker.supportsInterface(next, type(IAccountSigner).interfaceId);
        require(compatible || initData.length >= 4, InvalidImplementation());
        bytes32 expected = compatible ? signerHash() : bytes32(0);
        uint256 epoch = ++_layout().updateNonce;
        _installImplementation(next, initData);
        require(updateNonce() == epoch, InvalidImplementation());
        if (compatible) {
            IAccountSigner wallet = IAccountSigner(address(this));
            require(
                wallet.signerHash() == expected && keccak256(abi.encode(wallet.signers())) == expected,
                InvalidImplementation()
            );
        }
        emit ImplementationUpdated(epoch, next, keccak256(initData));
    }

    /// @dev Installed implementations may add narrowly scoped, standalone updates.
    function _standaloneUpdate(bytes4 selector) internal pure virtual returns (bool) {
        return selector == this.updateSigners.selector || selector == this.updateImplementation.selector;
    }

    /// @notice One update, or signer replacement and then an implementation change.
    function executeUpdates(uint256 nonce, bytes[] calldata calls) external onlySelf {
        require(nonce == updateNonce(), BadNonce());
        require(calls.length == 1 || calls.length == 2, InvalidUpdates());
        require(keccak256(msg.data) == keccak256(abi.encodeCall(this.executeUpdates, (nonce, calls))), InvalidUpdates());
        bytes4 first = bytes4(calls[0]);
        if (calls.length == 1) {
            require(_standaloneUpdate(first), InvalidUpdates());
            Address.functionCall(address(this), calls[0]);
            return;
        }
        require(
            first == this.updateSigners.selector && bytes4(calls[1]) == this.updateImplementation.selector,
            InvalidUpdates()
        );
        Address.functionCall(address(this), calls[0]);
        (address next, bytes memory initData) = abi.decode(calls[1][4:], (address, bytes));
        _upgrade(next, initData, calls[1]);
    }

    function _apply(bytes calldata execution) internal {
        require(bytes4(execution) == this.executeUpdates.selector, InvalidUpdates());
        Address.functionCall(address(this), execution);
    }

    function signedUpdateHash(bytes calldata execution, uint256 deadline) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(SIGNED_UPDATE_TYPEHASH, authorityHash(), keccak256(execution), deadline)));
    }

    /// @notice Expiring, relayed updates on an existing account. No general-purpose signed calls.
    function executeWithSignature(bytes calldata execution, uint256 deadline, bytes calldata signatures) external {
        require(block.timestamp <= deadline, Expired());
        require(_valid(signedUpdateHash(execution, deadline), signatures), InvalidSignature());
        _apply(execution);
    }
}
