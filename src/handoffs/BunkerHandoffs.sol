// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BunkerAccount} from "leekt/BunkerAccount.sol";
import {SimpleBunkerModeAccount} from "bunker/SimpleBunkerModeAccount.sol";
import {BATCH_MODE} from "leekt/Constants.sol";
import {TransientAuthLib} from "leekt/lib/TransientAuthLib.sol";
import {Signer, IBootloaderHandoff} from "../Signer.sol";
import {Bootloader} from "../Bootloader.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";

/// @dev The outgoing N-of-N authority must explicitly install fresh one-time
/// keys and sign the exact initializer for the destination's independent keys.
abstract contract BunkerHandoff is IBootloaderHandoff {
    address private immutable ONE_TIME;

    error InvalidBunkerInitialization();

    constructor(Bootloader source) {
        ONE_TIME = address(source.oneTime());
    }

    function previewHandoff(Signer[] calldata active, bool paired, bytes calldata initData)
        external
        view
        returns (address, bytes32)
    {
        require(paired && active.length != 0, InvalidBunkerInitialization());
        address[] memory keys = new address[](active.length);
        for (uint256 i; i < active.length; ++i) {
            require(address(active[i].verifier) == ONE_TIME, InvalidBunkerInitialization());
            keys[i] = address(bytes20(active[i].key));
        }
        require(keccak256(initData) == keccak256(_initializer(keys)), InvalidBunkerInitialization());
        return (address(this), keccak256(abi.encode(active)));
    }

    function _initializer(address[] memory keys) internal pure virtual returns (bytes memory);
}

contract LeektBunkerHandoff is BunkerAccount, BunkerHandoff {
    constructor(Bootloader source) BunkerHandoff(source) {}

    function supportsInterface(bytes4 id) public view override returns (bool) {
        return id == type(IBootloaderHandoff).interfaceId || super.supportsInterface(id);
    }

    function _initializer(address[] memory keys) internal pure override returns (bytes memory) {
        require(keys.length <= 2, InvalidBunkerInitialization());
        return abi.encodeCall(BunkerAccount.initialize, (keys[0], keys.length == 2 ? keys[1] : address(0)));
    }

    /// @dev Only later operations validated by Bunker may use its legacy rotation payload.
    function execute(bytes32 mode, bytes calldata data) public payable override {
        if (mode != BATCH_MODE && msg.sender == address(entryPoint())) {
            bytes32 hash = TransientAuthLib.currentUserOpHash();
            require(!TransientAuthLib.isAuthorized(keccak256("bootloader.Execution"), hash), UnsupportedExecutionMode());
        }
        super.execute(mode, data);
    }
}

contract YoavBunkerHandoff is SimpleBunkerModeAccount, BunkerHandoff {
    constructor(Bootloader source) SimpleBunkerModeAccount(source.entryPoint()) BunkerHandoff(source) {}

    function supportsInterface(bytes4 id) external pure override returns (bool) {
        // The inherited callback handler exposes this method only externally.
        return id == type(IBootloaderHandoff).interfaceId || id == type(IERC165).interfaceId
            || id == type(IERC721Receiver).interfaceId || id == type(IERC1155Receiver).interfaceId;
    }

    function _initializer(address[] memory keys) internal pure override returns (bytes memory) {
        return abi.encodeCall(SimpleBunkerModeAccount.initialize, keys);
    }
}
