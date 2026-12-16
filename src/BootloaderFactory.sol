// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {BATCH_OPDATA_MODE} from "./Constants.sol";
import {Call, IPortableAccount, UpdateExecution} from "./IPortableAccount.sol";
import {Bootloader} from "./Bootloader.sol";
import {AccountAuth} from "./auth/AccountAuth.sol";
import {Signer, SignerLib} from "./auth/Signer.sol";

/// @notice The factory is the only CREATE2 issuer, including for both transport adapters.
contract BootloaderFactory {
    Bootloader public immutable bootloader = new Bootloader();
    bytes32 private immutable PROXY_HASH;

    event AccountCreated(address indexed account, bytes32 indexed initialSignerHash);
    event ProxyDeployed(address indexed account, bytes32 indexed salt);

    constructor() {
        PROXY_HASH =
            keccak256(abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(bootloader), bytes(""))));
    }

    function _salt(Signer[] calldata initial, uint256 deploymentNonce) private view returns (bytes32) {
        SignerLib.check(initial);
        return keccak256(abi.encode(initial, deploymentNonce));
    }

    function getAddress(Signer[] calldata initial, uint256 deploymentNonce) public view returns (address) {
        return Create2.computeAddress(_salt(initial, deploymentNonce), PROXY_HASH);
    }

    /// @notice Deferred deployment. The proxy has only its implementation slot until initializeProxy.
    /// @dev No policy is accepted here. The proxy checks the preimage against its address.
    function deploy(bytes32 salt) external returns (address account) {
        account = _deploy(salt);
        emit ProxyDeployed(account, salt);
    }

    function _deploy(bytes32 salt) private returns (address) {
        return address(new ERC1967Proxy{salt: salt}(address(bootloader), ""));
    }

    /// @notice An existing address is always returned untouched, even after deferred deployment.
    function create(Signer[] calldata initial, uint256 deploymentNonce) external returns (address) {
        return _create(initial, deploymentNonce, false);
    }

    /// @notice Route-bound first use. Keep the adapter path independent of relay deadlines.
    function createAccount(
        Signer[] calldata initial,
        uint256 deploymentNonce,
        bytes[] calldata calls,
        bytes calldata signature
    ) external returns (address account) {
        account = _create(initial, deploymentNonce, true);
        bytes memory opData = UpdateExecution.encodeOpData(msg.sender, calls, signature);
        IPortableAccount(account).execute(BATCH_OPDATA_MODE, abi.encode(new Call[](0), opData));
    }

    function createAndMigrateWithSig(
        Signer[] calldata initial,
        uint256 deploymentNonce,
        address target,
        bytes calldata initData,
        uint256 deadline,
        bytes calldata signatures
    ) external returns (address account) {
        account = _create(initial, deploymentNonce, true);
        Bootloader(account).migrateSigned(target, initData, deadline, signatures);
    }

    function createAndMigrateWithClaim(
        Signer[] calldata initial,
        uint256 deploymentNonce,
        address target,
        bytes calldata initData,
        uint256 deadline
    ) external returns (address account) {
        account = _create(initial, deploymentNonce, true);
        Bootloader(account).migrateWithClaim(target, initData, deadline);
    }

    function _create(Signer[] calldata initial, uint256 deploymentNonce, bool fresh) private returns (address account) {
        bytes32 salt = _salt(initial, deploymentNonce);
        account = Create2.computeAddress(salt, PROXY_HASH);
        if (account.code.length != 0) {
            require(!fresh, AccountAuth.AlreadyInitialized());
            return account;
        }
        address deployed = _deploy(salt);
        assert(deployed == account);
        Bootloader(account).initializeProxy(initial, deploymentNonce);
        emit AccountCreated(account, keccak256(abi.encode(initial)));
    }
}
