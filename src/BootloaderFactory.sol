// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {Bootloader} from "./Bootloader.sol";
import {LeanAuth, LeanSetup} from "./LeanAuth.sol";
import {Signer} from "./Signer.sol";

/// @notice One CREATE2 issuer for every route. Only the ordered initial signers vary by account.
contract BootloaderFactory {
    Bootloader public immutable bootloader;
    IERC7913SignatureVerifier public immutable ecdsaVerifier;
    IERC7913SignatureVerifier public immutable leanSphincsVerifier;
    IERC7913SignatureVerifier public immutable oneTime;

    event AccountCreated(address indexed account, bytes32 indexed initialSignersHash);

    constructor() {
        LeanSetup.Verifiers memory v = LeanSetup.deploy();
        ecdsaVerifier = v.ecdsa;
        leanSphincsVerifier = v.sphincs;
        oneTime = v.oneTime;
        bootloader = new Bootloader(v);
    }

    function getAddress(Signer[] calldata initial) public view returns (address) {
        bytes memory args = abi.encode(address(bootloader), abi.encodeCall(Bootloader.setSigners, initial));
        return Create2.computeAddress(0, keccak256(bytes.concat(type(ERC1967Proxy).creationCode, args)));
    }

    function createAndMigrate(
        Signer[] calldata initial,
        address implementation,
        bytes calldata initData,
        bytes calldata signatures
    ) external returns (address account) {
        account = getAddress(initial);
        require(account.code.length == 0, LeanAuth.AlreadyInitialized());
        ERC1967Proxy proxy =
            new ERC1967Proxy{salt: 0}(address(bootloader), abi.encodeCall(Bootloader.setSigners, initial));
        assert(address(proxy) == account);
        Bootloader(account).migrate(msg.sender, implementation, initData, signatures);
        emit AccountCreated(account, keccak256(abi.encode(initial)));
    }
}
