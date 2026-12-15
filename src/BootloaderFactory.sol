// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ACCOUNT_SALT} from "./Constants.sol";
import {Bootloader} from "./Bootloader.sol";
import {AccountAuth} from "./auth/AccountAuth.sol";
import {Signer} from "./auth/Signer.sol";

/// @notice One CREATE2 issuer for every route. Only the initial verifier and key vary by account.
contract BootloaderFactory {
    Bootloader public immutable bootloader = new Bootloader();

    event AccountCreated(address indexed account, bytes32 indexed initialSignerHash);

    function _creationCode(Signer calldata initial) private view returns (bytes memory) {
        bytes memory args = abi.encode(address(bootloader), abi.encodeCall(Bootloader.initialize, initial));
        return bytes.concat(type(ERC1967Proxy).creationCode, args);
    }

    function getAddress(Signer calldata initial) public view returns (address) {
        return Create2.computeAddress(ACCOUNT_SALT, keccak256(_creationCode(initial)));
    }

    /// @notice First use is atomic. A signer-only approval leaves the proxy on Bootloader.
    function createAccount(Signer calldata initial, bytes[] calldata calls, bytes calldata signature)
        external
        returns (address account)
    {
        bytes memory code = _creationCode(initial);
        account = Create2.computeAddress(ACCOUNT_SALT, keccak256(code));
        require(account.code.length == 0, AccountAuth.AlreadyInitialized());
        address deployed = Create2.deploy(0, ACCOUNT_SALT, code);
        assert(deployed == account);
        emit AccountCreated(account, keccak256(abi.encode(initial)));
        Bootloader(account).executeWithSignature(msg.sender, calls, signature);
    }
}
