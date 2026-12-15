// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {LeanAuth, LeanSetup} from "../LeanAuth.sol";
import {Signer} from "../Signer.sol";
import {CanonicalBootloader} from "./CanonicalBootloader.sol";

/// @notice The sole CREATE2 issuer. Call directly or through any new adapter.
contract CanonicalDeployer {
    CanonicalBootloader public immutable implementation;

    event AccountCreated(address indexed account, bytes32 indexed initialSignersHash);

    constructor() {
        implementation = new CanonicalBootloader(LeanSetup.deploy());
    }

    function getAddress(Signer[] calldata initial) public view returns (address) {
        bytes memory args = abi.encode(address(implementation), abi.encodeCall(CanonicalBootloader.initialize, initial));
        return Create2.computeAddress(0, keccak256(bytes.concat(type(ERC1967Proxy).creationCode, args)));
    }

    /// @dev Always fresh. No path can leave a deployed but uninstalled proxy behind.
    function createAndMigrate(Signer[] calldata initial, bytes calldata execution, bytes calldata signature)
        external
        returns (address account)
    {
        account = getAddress(initial);
        require(account.code.length == 0, LeanAuth.AlreadyInitialized());
        ERC1967Proxy proxy =
            new ERC1967Proxy{salt: 0}(address(implementation), abi.encodeCall(CanonicalBootloader.initialize, initial));
        assert(address(proxy) == account);
        CanonicalBootloader(payable(account)).install(msg.sender, execution, signature);
        emit AccountCreated(account, keccak256(abi.encode(initial)));
    }
}
