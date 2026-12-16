// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {BATCH_OPDATA_MODE} from "./Constants.sol";
import {Call, IPortableAccount, UpdateExecution} from "./IPortableAccount.sol";
import {Bootloader} from "./Bootloader.sol";
import {AccountAuth} from "./auth/AccountAuth.sol";
import {Signer, SignerLib} from "./auth/Signer.sol";

/// @notice One CREATE2 issuer for every route. The ordered initial credentials and salt nonce vary by account.
contract BootloaderFactory {
    Bootloader public immutable bootloader = new Bootloader();

    event AccountCreated(address indexed account, bytes32 indexed initialSignerHash);

    function _creationCode(Signer[] calldata initial) private view returns (bytes memory) {
        SignerLib.check(initial);
        bytes memory args = abi.encode(address(bootloader), abi.encodeCall(Bootloader.initializeBootloader, initial));
        return bytes.concat(type(ERC1967Proxy).creationCode, args);
    }

    function getAddress(Signer[] calldata initial, uint256 nonce) public view returns (address) {
        return Create2.computeAddress(bytes32(nonce), keccak256(_creationCode(initial)));
    }

    /// @notice Permissionless deployment only. Existing accounts are returned without a call.
    function create(Signer[] calldata initial, uint256 nonce) external returns (address) {
        return _create(initial, nonce, false);
    }

    /// @notice First use is atomic. A signer-only approval leaves the proxy on Bootloader.
    /// @param calls The ordered Bootloader updates carried inside ERC-7821 opData.
    function createAccount(Signer[] calldata initial, uint256 nonce, bytes[] calldata calls, bytes calldata signature)
        external
        returns (address account)
    {
        account = _create(initial, nonce, true);
        bytes memory opData = UpdateExecution.encodeOpData(msg.sender, calls, signature);
        IPortableAccount(account).execute(BATCH_OPDATA_MODE, abi.encode(new Call[](0), opData));
    }

    function _create(Signer[] calldata initial, uint256 nonce, bool fresh) private returns (address account) {
        bytes memory code = _creationCode(initial);
        bytes32 salt = bytes32(nonce);
        account = Create2.computeAddress(salt, keccak256(code));
        if (account.code.length != 0) {
            require(!fresh, AccountAuth.AlreadyInitialized());
            return account;
        }
        address deployed = Create2.deploy(0, salt, code);
        assert(deployed == account);
        emit AccountCreated(account, keccak256(abi.encode(initial)));
    }
}
