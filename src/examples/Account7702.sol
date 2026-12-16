// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Signer, SignerLib} from "../auth/Signer.sol";
import {AccountModular} from "./AccountModular.sol";
import {Transport4337, erc4337Selectors, ERC4337_SELECTOR_COUNT} from "./transports/Transport4337.sol";
import {ENTRY_POINT_V09} from "./ExampleConstants.sol";

/// @notice Dedicated EIP-7702 delegate. The initial ERC-4337 module is fixed by this deployment.
/// @dev No proxy, factory or Frames instructions are involved. The EOA retains its legacy authority.
contract Account7702 is AccountModular {
    bytes32 private constant SIGNER_TYPEHASH = keccak256("Signer(address verifier,bytes key)");
    bytes32 private constant INITIALIZE_TYPEHASH =
        keccak256("Initialize4337(address implementation,Signer[] signers)Signer(address verifier,bytes key)");

    address private immutable SENDER_CREATOR;
    address private immutable TRANSPORT;

    error NotInitializer();
    error InvalidAuthorization();

    constructor(Transport4337 transport) {
        require(address(transport.entryPoint()) == ENTRY_POINT_V09, InvalidTransport());
        TRANSPORT = address(transport);
        SENDER_CREATOR = address(IEntryPoint(ENTRY_POINT_V09).senderCreator());
        require(SENDER_CREATOR.code.length != 0, InvalidTransport());
    }

    /// @notice A self-transaction from the delegated EOA can set up the account once.
    function initialize4337(Signer[] calldata initial) external {
        require(msg.sender == address(this), NotInitializer());
        _requireFresh();
        _initialize(initial);
    }

    /// @notice SenderCreator supplies the EOA's approval. The incoming signers separately sign the UserOp.
    function initializeSponsored4337(Signer[] calldata initial, bytes calldata authorization) external {
        require(msg.sender == SENDER_CREATOR, NotInitializer());
        _requireFresh();
        (address recovered, ECDSA.RecoverError err,) =
            ECDSA.tryRecoverCalldata(sponsoredSetupHash(address(this), initial), authorization);
        require(err == ECDSA.RecoverError.NoError && recovered == address(this), InvalidAuthorization());
        _initialize(initial);
    }

    function sponsoredSetupHash(address eoa, Signer[] calldata initial) public view returns (bytes32) {
        bytes32[] memory hashes = new bytes32[](initial.length);
        for (uint256 i; i < hashes.length; ++i) {
            hashes[i] = keccak256(abi.encode(SIGNER_TYPEHASH, initial[i].verifier, keccak256(initial[i].key)));
        }
        return _typedFor(
            keccak256("LeanAccount"),
            eoa,
            keccak256(abi.encode(INITIALIZE_TYPEHASH, SELF, keccak256(abi.encodePacked(hashes))))
        );
    }

    function _requireDelegate() private view {
        require(
            address(this).codehash == keccak256(abi.encodePacked(hex"ef0100", SELF))
                && ERC1967Utils.getImplementation() == address(0),
            NotInitializer()
        );
    }

    function _requireFresh() private view {
        _requireDelegate();
        require(_activation().value == 0 && _layout().signers.length == 0 && updateNonce() == 0, AlreadyInitialized());
    }

    function _initialize(Signer[] calldata initial) private {
        SignerLib.check(initial);
        _setSigners(initial);
        _install(Transport(TRANSPORT, erc4337Selectors(), ENTRY_POINT_V09));
        _activation().value = authorityHash();
    }

    /// @dev The hardcoded initial selectors are already packed together in the module record.
    /// Avoid four redundant SSTOREs during sponsored validation. Later installs use the normal index.
    function _indexSelectors(address module) internal view override returns (bool) {
        return module != TRANSPORT || _activation().value != 0;
    }

    function transportFor(bytes4 selector) public view override returns (address module) {
        module = super.transportFor(selector);
        if (module != address(0)) return module;
        bytes4[] storage installed = _routes().installed[TRANSPORT].selectors;
        if (installed.length == ERC4337_SELECTOR_COUNT) {
            for (uint256 i; i < ERC4337_SELECTOR_COUNT; ++i) {
                if (installed[i] == selector) return TRANSPORT;
            }
        }
    }

    function _implementation() internal view override returns (address) {
        if (address(this) != SELF) _requireDelegate();
        return SELF;
    }

    /// @dev A dedicated delegate is never a portable proxy destination.
    function checkSigners(Signer[] calldata) external pure override returns (bytes32) {
        revert InvalidImplementation();
    }

    function proxiableUUID() external pure override returns (bytes32) {
        revert InvalidImplementation();
    }

    function _reserved(bytes4 s) internal pure override returns (bool) {
        return s == this.initialize4337.selector || s == this.initializeSponsored4337.selector
            || s == this.sponsoredSetupHash.selector || super._reserved(s);
    }
}
