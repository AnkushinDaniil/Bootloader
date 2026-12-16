// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ACCOUNT_SALT} from "./Constants.sol";
import {Bootloader} from "./Bootloader.sol";
import {AccountAuth} from "./auth/AccountAuth.sol";
import {Signer, SignerLib} from "./auth/Signer.sol";

/// @notice One CREATE2 issuer for every route. Only the ordered initial credentials vary by account.
contract BootloaderFactory {
    Bootloader public immutable bootloader = new Bootloader();

    event AccountCreated(address indexed account, bytes32 indexed initialSignerHash);

    function _creationCode(Signer[] calldata initial) private view returns (bytes memory) {
        SignerLib.check(initial);
        bytes memory args = abi.encode(address(bootloader), abi.encodeCall(Bootloader.initializeBootloader, initial));
        return bytes.concat(type(ERC1967Proxy).creationCode, args);
    }

    function getAddress(Signer[] calldata initial) public view returns (address) {
        return Create2.computeAddress(ACCOUNT_SALT, keccak256(_creationCode(initial)));
    }

    /// @notice Permissionless deployment only. Existing accounts are returned without a call.
    function create(Signer[] calldata initial) external returns (address) {
        return _create(initial, false);
    }

    /// @notice First use is atomic. A signer-only approval leaves the proxy on Bootloader.
    function createAccount(Signer[] calldata initial, bytes[] calldata calls, bytes calldata signature)
        external
        returns (address account)
    {
        account = _create(initial, true);
        Bootloader(account).executeWithSignature(msg.sender, calls, signature);
    }

    function _create(Signer[] calldata initial, bool fresh) private returns (address account) {
        bytes memory code = _creationCode(initial);
        account = Create2.computeAddress(ACCOUNT_SALT, keccak256(code));
        if (account.code.length != 0) {
            require(!fresh, AccountAuth.AlreadyInitialized());
            return account;
        }
        address deployed = Create2.deploy(0, ACCOUNT_SALT, code);
        assert(deployed == account);
        emit AccountCreated(account, keccak256(abi.encode(initial)));
    }
}
