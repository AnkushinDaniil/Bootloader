// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {LeanAccount} from "lean/src/LeanAccount.sol";
import {Bootloader} from "./Bootloader.sol";
import {LeanSetup} from "./LeanAuth.sol";
import {Destinations} from "./Destinations.sol";

/// @notice One CREATE2 address per ordered initial signer list, even after updates.
contract BootloaderFactory {
    Bootloader public immutable implementation;
    // The first CREATE by EntryPoint v0.9. No external lookup at deployment.
    address public constant senderCreator = 0x0A630a99Df908A81115A3022927Be82f9299987e;

    event AccountCreated(address indexed account, bytes32 indexed initialSignersHash);

    /// @dev One shared destination registry is deployed identically on every chain.
    /// It is independent of the user's selected account and transport.
    constructor(Destinations destinations) {
        implementation = new Bootloader(LeanSetup.deploy(), destinations);
    }

    /// @dev Pure address derivation with respect to signer data. A verifier may have
    ///      vanished since deployment. Only creation requires a usable list today.
    function getAddress(LeanAccount.Signer[] calldata initial) public view returns (address) {
        bytes memory constructorArgs =
            abi.encode(address(implementation), abi.encodeCall(Bootloader.initialize, initial));
        return Create2.computeAddress(0, keccak256(bytes.concat(type(ERC1967Proxy).creationCode, constructorArgs)));
    }

    function createAccount(LeanAccount.Signer[] calldata initial) external returns (address account) {
        require(msg.sender == senderCreator, Bootloader.Unauthorized());
        account = getAddress(initial);
        if (account.code.length == 0) _deploy(initial, account);
    }

    /// @notice EIP-8141 DEFAULT deploy frame, before VERIFY. No caller-supplied
    ///         implementation, no EntryPoint dependency, no unsigned updates.
    function deployForFrame(LeanAccount.Signer[] calldata initial) external returns (address account) {
        require(msg.sender == address(0xaa), Bootloader.Unauthorized());
        account = getAddress(initial);
        _deploy(initial, account);
    }

    /// @notice Counterfactual alternative to initCode. A failed authorization
    ///         reverts creation, so an outsider cannot force an early deployment.
    function deployWithSignature(
        LeanAccount.Signer[] calldata initial,
        bytes calldata execution,
        uint256 deadline,
        bytes calldata signatures
    ) external returns (address account) {
        account = getAddress(initial);
        require(account.code.length == 0, LeanAccount.AlreadyInitialized());
        _deploy(initial, account);
        Bootloader(payable(account)).executeWithSignature(execution, deadline, signatures);
    }

    function _deploy(LeanAccount.Signer[] calldata initial, address account) private {
        ERC1967Proxy proxy =
            new ERC1967Proxy{salt: 0}(address(implementation), abi.encodeCall(Bootloader.initialize, initial));
        assert(address(proxy) == account);
        emit AccountCreated(account, keccak256(abi.encode(initial)));
    }
}
