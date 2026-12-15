// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Signer} from "./Signer.sol";
import {Bootloader} from "./Bootloader.sol";
import {LeanAuth} from "./LeanAuth.sol";
import {IntegratedSetup} from "./integrated/IntegratedAuth.sol";

/// @notice One CREATE2 address per ordered initial signer list, even after updates.
contract BootloaderFactory {
    Bootloader public immutable implementation;
    // The first CREATE by EntryPoint v0.9. No external lookup at deployment.
    address public constant senderCreator = 0x0A630a99Df908A81115A3022927Be82f9299987e;

    event AccountCreated(address indexed account, bytes32 indexed initialSignersHash);

    constructor() {
        implementation = new Bootloader(IntegratedSetup.deploy());
    }

    /// @dev Pure address derivation with respect to signer data. A verifier may have
    ///      vanished since deployment. Only creation requires a usable list today.
    function getAddress(Signer[] calldata initial) public view returns (address) {
        bytes memory constructorArgs =
            abi.encode(address(implementation), abi.encodeCall(Bootloader.initialize, initial));
        return Create2.computeAddress(0, keccak256(bytes.concat(type(ERC1967Proxy).creationCode, constructorArgs)));
    }

    /// @notice Shared first use from the v0.9 SenderCreator or a Frames DEFAULT frame.
    function createAccount(Signer[] calldata initial) external returns (address account) {
        require(msg.sender == senderCreator || msg.sender == address(0xaa), Bootloader.Unauthorized());
        account = getAddress(initial);
        if (account.code.length == 0) _deploy(initial, account);
    }

    /// @notice Counterfactual alternative to initCode. A failed authorization
    ///         reverts creation, so an outsider cannot force an early deployment.
    function createAndMigrate(
        Signer[] calldata initial,
        bytes calldata execution,
        uint256 deadline,
        bytes calldata signature
    ) external returns (address account) {
        account = getAddress(initial);
        require(account.code.length == 0, LeanAuth.AlreadyInitialized());
        _deploy(initial, account);
        Bootloader(payable(account)).executeWithSignature(execution, deadline, signature);
    }

    function _deploy(Signer[] calldata initial, address account) private {
        ERC1967Proxy proxy =
            new ERC1967Proxy{salt: 0}(address(implementation), abi.encodeCall(Bootloader.initialize, initial));
        assert(address(proxy) == account);
        emit AccountCreated(account, keccak256(abi.encode(initial)));
    }
}
