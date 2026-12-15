// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {FrameCode} from "lean/src/frame/FrameCode.sol";
import {IFrameVerifier} from "lean/src/frame/IFrameVerifier.sol";
import {Signer, Signers} from "./Signer.sol";

/// @notice Pinned Lean Frame instructions and claim rules, independent of ERC-7913 verification.
/// The account delegatecalls this code in VERIFY. Only the final SENDER can mutate account state.
contract FrameLogic {
    address public immutable frameHelper;
    address public immutable sphincsProof;
    IERC7913SignatureVerifier private immutable ECDSA;
    IERC7913SignatureVerifier private immutable ONE_TIME;
    IERC7913SignatureVerifier private immutable SPHINCS;

    error InvalidFrame();
    error NoFrameVerifier(uint256 index);
    error MissingClaim(uint256 index, address verifier, bytes32 key);

    constructor(IERC7913SignatureVerifier ecdsa, IERC7913SignatureVerifier oneTime, IERC7913SignatureVerifier sphincs) {
        ECDSA = ecdsa;
        ONE_TIME = oneTime;
        SPHINCS = sphincs;
        frameHelper = _deploy(FrameCode.FRAME_HELPER);
        sphincsProof = _deploy(FrameCode.LEAN_SPHINCS_PROOF);
    }

    function _deploy(bytes memory code) private returns (address target) {
        assembly ("memory-safe") {
            target := create(0, add(code, 32), mload(code))
        }
        require(target.code.length != 0, InvalidFrame());
    }

    function frameClaim(IERC7913SignatureVerifier verifier, bytes memory key) public view returns (address, bytes32) {
        if (verifier == ECDSA || verifier == ONE_TIME) {
            return (address(0x81a1), bytes32(uint256(uint160(bytes20(key)))));
        }
        if (verifier == SPHINCS) return (sphincsProof, keccak256(key));
        (bool ok, bytes memory data) = address(verifier).staticcall(abi.encodeCall(IFrameVerifier.frameClaim, key));
        if (!ok || data.length != 64) return (address(0), 0);
        return abi.decode(data, (address, bytes32));
    }

    /// @dev Preserve LeanFrameAccount.verifyFrame's scope and claims, with exactly one final self-call.
    function verifyFrame() external {
        require(msg.sender == address(0xaa), InvalidFrame());
        uint256 current = _param(abi.encodePacked(uint8(1), uint256(10)));
        uint256 next = current + 1;
        require(_param(abi.encodePacked(uint8(1), uint256(9))) == next + 1, InvalidFrame());
        require(_param(abi.encodePacked(uint8(2), uint256(2), next)) == 2, InvalidFrame());
        require(_param(abi.encodePacked(uint8(2), uint256(0), next)) == uint160(address(this)), InvalidFrame());

        Signer[] storage active = Signers.layout().signers;
        require(active.length != 0, InvalidFrame());
        uint256 digest = _param(abi.encodePacked(uint8(1), uint256(8)));
        for (uint256 i; i < active.length; ++i) {
            (address proof, bytes32 key) = frameClaim(active[i].verifier, active[i].key);
            require(proof != address(0), NoFrameVerifier(i));
            require(
                _param(abi.encodePacked(uint8(3), uint256(uint160(proof)), key, digest)) == 1,
                MissingClaim(i, proof, key)
            );
        }
        uint256 scope = _param(abi.encodePacked(uint8(2), uint256(6), current));
        require(scope != 0, InvalidFrame());
        Address.functionDelegateCall(frameHelper, abi.encodePacked(uint8(4), scope));
    }

    function _param(bytes memory input) private returns (uint256) {
        return abi.decode(Address.functionDelegateCall(frameHelper, input), (uint256));
    }
}
