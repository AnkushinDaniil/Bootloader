// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {BATCH_OPDATA_MODE, EXECUTE_TYPEHASH, NAME_HASH} from "./Constants.sol";
import {Call, IPortableAccount, UpdateExecution} from "./IPortableAccount.sol";
import {AccountAuth} from "./auth/AccountAuth.sol";
import {Signer, SignerLib} from "./auth/Signer.sol";
import {NativeFrames} from "./frames/NativeFrames.sol";

interface IProxyIssuer {
    function getAddress(Signer[] calldata initial, uint256 deploymentNonce) external view returns (address);
}

/// @notice The initial implementation accepts native claims or ordered ERC-7913 signatures.
contract Bootloader is AccountAuth, IERC7821 {
    using TransientSlot for bytes32;
    using TransientSlot for TransientSlot.BooleanSlot;

    address private immutable FACTORY = msg.sender;
    bytes32 private constant SIGNED_ROTATION = keccak256("bootloader.storage.SignedRotation");
    bytes32 private constant MIGRATE_TYPEHASH =
        keccak256("Migrate(address bootloader,address implementation,bytes initData,uint256 deadline)");

    error Unauthorized();
    error InvalidSignature();
    error InvalidCalls();
    error WrongInitialSigners();
    error InvalidAuthorization();

    modifier onlySelf() {
        require(msg.sender == address(this), Unauthorized());
        _requireProxy();
        _;
    }

    function implementation() external view returns (address) {
        return _implementation();
    }

    function signers() external view returns (Signer[] memory) {
        return _signers();
    }

    function _requireProxy() private view {
        require(_isProxy(), Unauthorized());
    }

    function _requireActivationOpen() private view {
        _requireProxy();
        require(updateNonce() == 0, AlreadyInitialized());
    }

    function _requireInitial(Signer[] calldata initial, uint256 deploymentNonce) private view {
        _requireActivationOpen();
        require(IProxyIssuer(FACTORY).getAddress(initial, deploymentNonce) == address(this), WrongInitialSigners());
    }

    /// @notice Anyone can finish a deferred deployment. Eager creation uses this same check.
    function initializeProxy(Signer[] calldata initial, uint256 deploymentNonce) external {
        _requireInitial(initial, deploymentNonce);
        if (_layout().signers.length == 0) _setSigners(initial);
    }

    /// @notice VERIFY checks the committed policy without writing it. SENDER calls initializeProxy.
    function verifyInitialFrame(Signer[] calldata initial, uint256 deploymentNonce) external {
        _requireInitial(initial, deploymentNonce);
        NativeFrames.verify(initial);
    }

    function verifyFrame() external {
        _requireProxy();
        NativeFrames.verify(_signers());
    }

    /// @notice SENDER must prove both policies against this transaction's signing hash.
    function setSigners(Signer[] calldata next) external onlySelf {
        _rotateWithClaims(next);
    }

    function setSignersAndMigrate(Signer[] calldata next, address target, bytes calldata initData) external onlySelf {
        _rotateWithClaims(next);
        _installImplementation(target, initData);
    }

    function _rotateWithClaims(Signer[] calldata next) private {
        SignerLib.check(next);
        NativeFrames.requireRotation(_signers(), next);
        _rotate(next, keccak256(abi.encode(next)));
    }

    /// @notice The initial, permissionlessly relayed installation is bound to this implementation and proxy.
    function migrationHash(address account, address target, bytes calldata initData, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        bytes32 message = keccak256(abi.encode(MIGRATE_TYPEHASH, SELF, target, keccak256(initData), deadline));
        return _typedFor(NAME_HASH, account, message);
    }

    function _initialMigrationHash(address target, bytes calldata initData, uint256 deadline)
        private
        view
        returns (bytes32)
    {
        _requireActivationOpen();
        require(_layout().signers.length != 0, SignerLib.NoSigners());
        require(block.timestamp <= deadline, InvalidAuthorization());
        return migrationHash(address(this), target, initData, deadline);
    }

    function migrateSigned(address target, bytes calldata initData, uint256 deadline, bytes calldata signatures)
        external
    {
        bytes32 digest = _initialMigrationHash(target, initData, deadline);
        require(_valid(digest, signatures), InvalidAuthorization());
        _installImplementation(target, initData);
    }

    function migrateWithClaim(address target, bytes calldata initData, uint256 deadline) external {
        bytes32 digest = _initialMigrationHash(target, initData, deadline);
        NativeFrames.requireInstallation(_signers(), digest);
        _installImplementation(target, initData);
    }

    function supportsExecutionMode(bytes32 mode) public pure returns (bool) {
        return mode == BATCH_OPDATA_MODE;
    }

    /// @notice Current signers approve setSigners, migrate, or both in that order, even after a rotation.
    /// @dev The factory supplies its caller as route at creation. A later relay must be the signed route.
    function execute(bytes32 mode, bytes calldata executionData) external payable {
        require(supportsExecutionMode(mode) && msg.value == 0, InvalidCalls());
        (Call[] calldata calls, UpdateExecution.OpData calldata op) = UpdateExecution.decode(executionData);
        require(calls.length == 0, InvalidCalls());
        require(msg.sender == FACTORY || msg.sender == op.route, Unauthorized());
        _requireProxy();
        Signer[] memory current = _signers();
        bytes32 digest = _typed(
            keccak256(abi.encode(EXECUTE_TYPEHASH, _authorityHash(current), op.route, _hashUpdates(op.updates)))
        );
        require(SignerLib.validate(current, digest, op.authorization), InvalidSignature());

        // Only this verified request may enter the possession-proof overload. A native SENDER
        // self-call must instead prove the incoming policy using the transaction's claims.
        if (bytes4(op.updates[0]) == IPortableAccount.setSigners.selector) SIGNED_ROTATION.asBoolean().tstore(true);
        for (uint256 i; i < op.updates.length; ++i) {
            Address.functionCall(address(this), op.updates[i]);
        }
    }

    /// @dev The original EIP-712 Execute.calls field contains only the ordered updates.
    function _hashUpdates(bytes[] calldata updates) private pure returns (bytes32) {
        if (updates.length == 1) {
            bytes4 selector = bytes4(updates[0]);
            require(
                selector == IPortableAccount.setSigners.selector || selector == this.migrate.selector, InvalidCalls()
            );
            return keccak256(abi.encode(keccak256(updates[0])));
        }
        require(
            updates.length == 2 && bytes4(updates[0]) == IPortableAccount.setSigners.selector
                && bytes4(updates[1]) == this.migrate.selector,
            InvalidCalls()
        );
        return keccak256(abi.encode(keccak256(updates[0]), keccak256(updates[1])));
    }

    function setSigners(Signer[] calldata next, bytes[] calldata proofs) external onlySelf {
        require(SIGNED_ROTATION.asBoolean().tload(), Unauthorized());
        SIGNED_ROTATION.asBoolean().tstore(false);
        _replace(next, proofs);
    }

    function migrate(address target, bytes calldata initData) external onlySelf {
        _installImplementation(target, initData);
    }
}
