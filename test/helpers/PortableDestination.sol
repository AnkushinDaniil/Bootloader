// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {AccountAuth} from "../../src/auth/AccountAuth.sol";
import {Signer, SignerLib} from "../../src/auth/Signer.sol";
import {SIGNER_STORAGE} from "../../src/Constants.sol";

/// @dev A destination that is ready with inherited state. It can restrict the exact ordered policy.
/// Its optional setup deliberately exercises the source's postconditions against shared storage.
contract PortableDestination is AccountAuth {
    bytes32 private immutable accepted;
    address public caller;
    address public activeCode;
    uint256 public observedNonce;
    bytes32 public observedSigners;
    error SetupFailed();

    constructor(bytes32 acceptedPolicy) {
        accepted = acceptedPolicy;
    }

    function checkSigners(Signer[] calldata list) external view override returns (bytes32) {
        require(address(this) == SELF);
        SignerLib.check(list);
        require(accepted == 0 || keccak256(abi.encode(list)) == accepted);
        return SIGNER_STORAGE;
    }

    function signers() public view returns (Signer[] memory) {
        return _signers();
    }

    function implementation() public view returns (address) {
        return ERC1967Utils.getImplementation();
    }

    function setup() public {
        require(msg.sender == address(this) && implementation() == SELF);
        caller = msg.sender;
        activeCode = implementation();
        observedNonce = updateNonce();
        observedSigners = keccak256(abi.encode(_signers()));
    }

    function migrate(address target, bytes calldata initData) external {
        require(msg.sender == address(this));
        _installImplementation(target, initData);
    }

    enum Mutation {
        Fail,
        ReplaceKey,
        Reorder,
        Clear,
        ChangeNonce,
        Redirect,
        Nested
    }

    function change(Mutation action, address target) external {
        setup();
        Layout storage state = _layout();
        if (action == Mutation.Fail) revert SetupFailed();
        if (action == Mutation.ReplaceKey) state.signers[0].key = hex"0102";
        if (action == Mutation.Reorder) {
            Signer memory first = state.signers[0];
            state.signers[0] = state.signers[1];
            state.signers[1] = first;
        }
        if (action == Mutation.Clear) delete state.signers;
        if (action == Mutation.ChangeNonce) ++state.updateNonce;
        if (action == Mutation.Redirect) ERC1967Utils.upgradeToAndCall(target, "");
        if (action == Mutation.Nested) this.migrate(target, "");
    }
}
