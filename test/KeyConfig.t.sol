// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {KEY_CONFIG_SLOT} from "../src/Constants.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {Signer, SignerLib} from "../src/auth/Signer.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

/// @dev Test-only alternative. Store the whole credential in one ABI-encoded bytes value.
contract EncodedKeyAccount is AccountModular {
    bytes32 private constant SLOT = keccak256("test.encodedKey");

    constructor(BootloaderFactory factory) AccountModular(factory) {}

    function _signer() internal view override returns (Signer memory current) {
        bytes memory data = StorageSlot.getBytesSlot(SLOT).value;
        if (data.length != 0) current = abi.decode(data, (Signer));
    }

    function _setSigner(Signer memory next) internal override {
        StorageSlot.getBytesSlot(SLOT).value = abi.encode(next);
    }

    function importSigner() external onlySelf {
        Signer memory initial = super._signer();
        SignerLib.check(initial);
        _setSigner(initial);
        delete _keyConfig().current;
    }
}

contract KeyConfigTest is AccountSetup {
    function testStorageChangePreservesSignerThenRotatesAndValidates() public {
        _direct(_aa());
        address next = _deploy("KeyConfig.t.sol:EncodedKeyAccount", abi.encode(issuer));
        bytes32 hash = account.signerHash();
        assertEq(address(uint160(uint256(vm.load(proxy, KEY_CONFIG_SLOT)))), address(ecdsaVerifier));
        bytes memory setup = abi.encodeCall(EncodedKeyAccount.importSigner, ());
        _signed(_single(1, _code(next, setup)), OWNER_KEY);
        assertEq(_target(), next);
        assertEq(account.signerHash(), hash);
        assertEq(account.updateNonce(), 2);
        assertEq(vm.load(proxy, KEY_CONFIG_SLOT), 0);
        assertEq(vm.load(proxy, bytes32(uint256(KEY_CONFIG_SLOT) + 1)), 0);
        _receipt(_ordinary(), true);
        _signed(_single(2, _proven(other, OTHER_KEY)), OWNER_KEY);
        assertEq(account.signerHash(), keccak256(abi.encode(_ecdsa(other))));
        assertEq(account.updateNonce(), 3);
        assertEq(vm.load(proxy, KEY_CONFIG_SLOT), 0);
        assertEq(issuer.getAddress(_ecdsa(owner)), proxy);
        bytes memory change = _single(3, _proven(owner, OWNER_KEY));
        _receipt(_update(change, "", OTHER_KEY), true);
        assertEq(account.signerHash(), hash);
        assertEq(account.updateNonce(), 4);
        assertEq(vm.load(proxy, KEY_CONFIG_SLOT), 0);
    }

    function testChangingStorageWithoutImportingTheKeyReverts() public {
        _direct(_aa());
        address next = _deploy("KeyConfig.t.sol:EncodedKeyAccount", abi.encode(issuer));
        bytes memory execution = _single(1, _code(next, ""));
        bytes memory approval = _sig(OWNER_KEY, account.signedUpdateHash(execution, DEADLINE));
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        account.executeWithSignature(execution, DEADLINE, approval);
        assertEq(account.updateNonce(), 1);
        assertEq(account.authorityHash(), account.initialAuthority());
        assertEq(_target(), implementation);
        _receipt(_ordinary(), true);
    }
}
