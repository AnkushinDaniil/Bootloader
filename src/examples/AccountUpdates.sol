// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1822Proxiable} from "@openzeppelin/contracts/interfaces/draft-IERC1822.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {ERC165Checker} from "@openzeppelin/contracts/utils/introspection/ERC165Checker.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {IAccountSigner} from "./IAccountSigner.sol";
import {ACTIVATION_SLOT, UPDATE_NONCE_SLOT, KEY_PROOF_TYPEHASH, SIGNED_UPDATE_TYPEHASH} from "./ExampleConstants.sol";
import {AccountAuth} from "../auth/AccountAuth.sol";
import {Signer, SignerLib} from "../auth/Signer.sol";

/// @dev Signer and implementation updates for the installed account.
abstract contract AccountUpdates is AccountAuth, IERC1822Proxiable, IERC165, IAccountSigner {
    error Unauthorized();
    error InvalidUpdates();
    error BadNonce();
    error InvalidSignature();
    error InvalidSetup();
    error Expired();
    error InvalidProof(uint256 index);
    error InvalidKeySet();

    event SignerUpdated(uint256 indexed nonce, bytes32 indexed signerHash);
    event ImplementationUpdated(uint256 indexed nonce, address indexed implementation, bytes32 initHash);

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(IERC165).interfaceId || id == type(IAccountSigner).interfaceId;
    }

    function _activation() internal pure returns (StorageSlot.Bytes32Slot storage) {
        return StorageSlot.getBytes32Slot(ACTIVATION_SLOT);
    }

    function _nonce() internal pure returns (StorageSlot.Uint256Slot storage) {
        return StorageSlot.getUint256Slot(UPDATE_NONCE_SLOT);
    }

    function signer() external view returns (Signer memory) {
        return _signer();
    }

    function updateNonce() public view returns (uint256) {
        return _nonce().value;
    }

    function authorityHash() public view returns (bytes32) {
        return _authorityAt(ERC1967Utils.getImplementation(), updateNonce());
    }

    function keyProofHash(bytes32 nextSigners, uint256 index) public view returns (bytes32) {
        return _keyProofAt(authorityHash(), nextSigners, index);
    }

    function _keyProofAt(bytes32 state, bytes32 nextSigners, uint256 index) private view returns (bytes32) {
        return _typed(keccak256(abi.encode(KEY_PROOF_TYPEHASH, state, nextSigners, index)));
    }

    receive() external payable {}

    function proxiableUUID() external view returns (bytes32) {
        require(address(this) == SELF, Unauthorized());
        return ERC1967Utils.IMPLEMENTATION_SLOT;
    }

    function signerHash() public view returns (bytes32) {
        return keccak256(abi.encode(_signer()));
    }

    /// @dev Implementations may disallow an update while other work is pending.
    function _idle() internal view virtual {}

    modifier onlySelf() {
        require(msg.sender == address(this), Unauthorized());
        _idle();
        _;
    }

    /// @dev Keep the existing update selector and proof suffix. Only a singleton is valid.
    function updateSigners(Signer[] calldata next) external onlySelf {
        require(next.length == 1, InvalidKeySet());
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
        require(proofs.length <= 1, InvalidKeySet());
        _replace(next[0], proofs.length == 0 ? bytes("") : proofs[0], authorityHash());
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
        // An account advertising the signer profile must carry the same logical key.
        // Other targets define their own authority through an explicit, signed initializer.
        bool compatible = ERC165Checker.supportsInterface(next, type(IAccountSigner).interfaceId);
        require(compatible || initData.length >= 4, InvalidImplementation());
        bytes32 expected = signerHash();
        uint256 epoch = ++_nonce().value;
        _installImplementation(next, initData);
        require(updateNonce() == epoch, InvalidImplementation());
        if (compatible) {
            IAccountSigner wallet = IAccountSigner(address(this));
            require(
                wallet.signerHash() == expected && keccak256(abi.encode(wallet.signer())) == expected,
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

    function _replace(Signer calldata next, bytes memory proof, bytes32 state) internal {
        SignerLib.check(next);
        bytes32 nextHash = keccak256(abi.encode(next));
        if (nextHash == signerHash()) {
            require(proof.length == 0, InvalidProof(0));
        } else {
            require(
                proof.length != 0 && SignerLib.verify(next, _keyProofAt(state, nextHash, 0), proof), InvalidProof(0)
            );
        }
        _setSigner(next);
        emit SignerUpdated(++_nonce().value, nextHash);
    }
}
