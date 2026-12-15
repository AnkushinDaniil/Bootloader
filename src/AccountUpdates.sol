// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1822Proxiable} from "@openzeppelin/contracts/interfaces/draft-IERC1822.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {LeanAuth, LeanSetup} from "./LeanAuth.sol";
import {Signer, Signers} from "./Signer.sol";

/// @dev Shared by the installed accounts. No ongoing operation calls the Bootloader.
abstract contract AccountUpdates is LeanAuth, IERC1822Proxiable {
    bytes32 private constant PROOF = keccak256("AcceptKey(bytes32 state,bytes32 nextSigners,uint256 index)");

    bytes32 private constant SIGNED = keccak256("SignedUpdate(bytes32 state,bytes execution,uint256 deadline)");

    error Unauthorized();
    error InvalidUpdates();
    error BadNonce();
    error InvalidSignature();
    error InvalidSetup();
    error Expired();

    event SignersUpdated(uint256 indexed nonce, bytes32 indexed signersHash);
    event ImplementationUpdated(uint256 indexed nonce, address indexed implementation, bytes32 initHash);

    constructor(LeanSetup.Verifiers memory v) LeanAuth(v) {}

    function verifierSetHash() public view returns (bytes32) {
        return VERIFIER_SET;
    }

    function signers() external view returns (Signer[] memory) {
        return Signers.layout().signers;
    }

    function updateNonce() public view returns (uint256) {
        return _nonce().value;
    }

    function isRetired(address key) public view returns (bool) {
        return _isRetired(key);
    }

    function authorityHash() public view returns (bytes32) {
        return _authorityHash();
    }

    function keyProofHash(bytes32 nextSigners, uint256 index) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(PROOF, authorityHash(), nextSigners, index)));
    }

    receive() external payable {}

    function proxiableUUID() external view returns (bytes32) {
        require(address(this) == SELF, Unauthorized());
        return ERC1967Utils.IMPLEMENTATION_SLOT;
    }

    function signersHash() public view returns (bytes32) {
        return keccak256(abi.encode(Signers.layout().signers));
    }

    /// @dev Implementations may disallow an update while other work is pending.
    function _idle() internal view virtual {}

    modifier onlySelf() {
        require(msg.sender == address(this), Unauthorized());
        _idle();
        _;
    }

    /// @dev Append abi.encode(bytes[] proofs) after the ordinary selector and arguments.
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

    function updateImplementation(address next, bytes calldata initData) external onlySelf {
        require(!_hasOneTime(), RotationRequired());
        _upgrade(next, initData, msg.data);
    }

    function _upgrade(address next, bytes memory initData, bytes calldata raw) private {
        require(
            keccak256(raw) == keccak256(abi.encodeCall(this.updateImplementation, (next, initData))), InvalidUpdates()
        );
        _checkImplementation(next);
        uint256 epoch = ++_nonce().value;
        bytes32 expected = keccak256(abi.encode(next, epoch, Signers.layout().signers));
        ERC1967Utils.upgradeToAndCall(next, initData);
        // Reads the proxy's slots with the outgoing code, even after the switch.
        require(authorityHash() == expected, InvalidImplementation());
        emit ImplementationUpdated(epoch, next, keccak256(initData));
    }

    /// @notice One update, or signer replacement and then an implementation change.
    function executeUpdates(uint256 nonce, bytes[] calldata calls) external onlySelf {
        require(nonce == updateNonce(), BadNonce());
        require(calls.length == 1 || calls.length == 2, InvalidUpdates());
        require(keccak256(msg.data) == keccak256(abi.encodeCall(this.executeUpdates, (nonce, calls))), InvalidUpdates());
        bytes4 first = bytes4(calls[0]);
        if (calls.length == 1) {
            require(
                first == this.updateSigners.selector || first == this.updateImplementation.selector, InvalidUpdates()
            );
            Address.functionCall(address(this), calls[0]);
            return;
        }
        require(
            first == this.updateSigners.selector && bytes4(calls[1]) == this.updateImplementation.selector,
            InvalidUpdates()
        );
        Address.functionCall(address(this), calls[0]);
        // The old one-time keys have already been retired. A fresh successor need not sign.
        (address next, bytes memory initData) = abi.decode(calls[1][4:], (address, bytes));
        _upgrade(next, initData, calls[1]);
    }

    function _apply(bytes calldata execution) internal {
        require(bytes4(execution) == this.executeUpdates.selector, InvalidUpdates());
        Address.functionCall(address(this), execution);
    }

    function signedUpdateHash(bytes calldata execution, uint256 deadline) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(SIGNED, authorityHash(), keccak256(execution), deadline)));
    }

    /// @notice Expiring, relayed updates on an existing account. No general-purpose signed calls.
    function executeWithSignature(bytes calldata execution, uint256 deadline, bytes calldata signatures) external {
        require(block.timestamp <= deadline, Expired());
        require(_valid(signedUpdateHash(execution, deadline), signatures), InvalidSignature());
        _apply(execution);
    }

    /// @dev Retire designated credentials first, so even the same replacement
    /// cannot reinstall one. Any invalid proof or failed handoff unwinds the writes.
    function _replace(Signer[] calldata next, bytes[] memory proofs) internal {
        Signer[] storage old = Signers.layout().signers;
        require(proofs.length == 0 || proofs.length == next.length, InvalidKeySet());
        for (uint256 i; i < old.length; ++i) {
            if (old[i].verifier == ONE_TIME) {
                address key = address(bytes20(old[i].key));
                require(!isRetired(key), Retired(key));
                _history().spent[key] = true;
            }
        }
        _checkSigners(next);
        bytes32 nextHash = keccak256(abi.encode(next));
        for (uint256 i; i < next.length; ++i) {
            Signer calldata s = next[i];
            bool fresh = true;
            for (uint256 j; j < old.length; ++j) {
                if (keccak256(old[j].key) != keccak256(s.key)) continue;
                require(s.verifier != ONE_TIME || !_ecdsa(old[j].verifier), InvalidKeySet());
                if (s.verifier == old[j].verifier) fresh = false;
            }
            if (fresh && s.verifier != ONE_TIME) {
                require(
                    proofs.length != 0 && proofs[i].length != 0
                        && Signers.verify(s, keyProofHash(nextHash, i), proofs[i]),
                    InvalidProof(i)
                );
            } else {
                require(proofs.length == 0 || proofs[i].length == 0, InvalidProof(i));
            }
        }
        delete Signers.layout().signers;
        for (uint256 i; i < next.length; ++i) {
            old.push(next[i]);
        }
    }
}
