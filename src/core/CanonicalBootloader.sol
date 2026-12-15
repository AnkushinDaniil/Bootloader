// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {LeanSetup} from "../LeanAuth.sol";
import {Signer} from "../Signer.sol";
import {AccountUpdates} from "./AccountUpdates.sol";

/// @notice Initial proxy implementation. The deployer can deliver an approval, never authorize one.
contract CanonicalBootloader is AccountUpdates {
    address private immutable DEPLOYER = msg.sender;
    bytes32 private constant INSTALL = keccak256("Install(bytes32 state,address route,bytes execution)");

    constructor(LeanSetup.Verifiers memory v) AccountUpdates(v) {}

    function initialize(Signer[] calldata initial) external {
        require(
            msg.sender == DEPLOYER && address(this).code.length == 0 && ERC1967Utils.getImplementation() == SELF,
            Unauthorized()
        );
        _initialize(initial);
        emit SignersUpdated(0, keccak256(abi.encode(initial)));
    }

    /// @dev Only the proxy authenticates the initial authority. The signed execution includes
    /// the epoch, ordered update selectors, destination and complete initialization calldata.
    function install(address route, bytes calldata execution, bytes calldata signatures) external {
        require(msg.sender == DEPLOYER && updateNonce() == 0, Unauthorized());
        bytes32 digest = _typed(keccak256(abi.encode(INSTALL, authorityHash(), route, keccak256(execution))));
        require(_valid(digest, signatures), InvalidSignature());
        _apply(execution);
        require(ERC1967Utils.getImplementation() != SELF && _activation().value == authorityHash(), InvalidSetup());
    }
}
