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

    function getAddress(Signer calldata initial) public view returns (address) {
        bytes memory args = abi.encode(address(bootloader), abi.encodeCall(Bootloader.setSigner, initial));
        return Create2.computeAddress(ACCOUNT_SALT, keccak256(bytes.concat(type(ERC1967Proxy).creationCode, args)));
    }

    function createAndMigrate(
        Signer calldata initial,
        address implementation,
        bytes calldata initData,
        bytes calldata signature
    ) external returns (address account) {
        account = getAddress(initial);
        require(account.code.length == 0, AccountAuth.AlreadyInitialized());
        ERC1967Proxy proxy =
            new ERC1967Proxy{salt: ACCOUNT_SALT}(address(bootloader), abi.encodeCall(Bootloader.setSigner, initial));
        assert(address(proxy) == account);
        Bootloader(account).migrate(msg.sender, implementation, initData, signature);
        emit AccountCreated(account, keccak256(abi.encode(initial)));
    }
}
