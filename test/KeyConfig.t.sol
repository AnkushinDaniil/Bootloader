// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {SIGNER_STORAGE} from "../src/Constants.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Signer, SignerLib} from "../src/auth/Signer.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

/// @dev Test-only alternative. Store the complete ordered list in one ABI-encoded bytes value.
contract EncodedKeyAccount is AccountModular {
    bytes32 private constant SLOT = keccak256("test.encodedKey");

    // This wallet implements the same ABI but needs an explicit key import.
    function checkSigners(Signer[] calldata current) external view override returns (bytes32) {
        require(address(this) == SELF, InvalidImplementation());
        SignerLib.check(current);
        return SLOT;
    }

    function _signers() internal view override returns (Signer[] memory current) {
        bytes memory data = StorageSlot.getBytesSlot(SLOT).value;
        if (data.length != 0) current = abi.decode(data, (Signer[]));
    }

    function _setSigners(Signer[] memory next) internal override {
        StorageSlot.getBytesSlot(SLOT).value = abi.encode(next);
    }

    function importSigner() external onlySelf {
        Signer[] memory initial = super._signers();
        require(initial.length > 0);
        _setSigners(initial);
        delete _layout().signers;
    }
}

contract KeyConfigTest is AccountSetup {
    function testStorageChangePreservesSignerThenRotatesAndValidates() public {
        _direct(_aa());
        address next = _deploy("KeyConfig.t.sol:EncodedKeyAccount", "");
        bytes32 hash = account.signerHash();
        assertEq(
            address(uint160(uint256(vm.load(proxy, keccak256(abi.encode(SIGNER_STORAGE)))))), address(ecdsaVerifier)
        );
        bytes memory setup = abi.encodeCall(EncodedKeyAccount.importSigner, ());
        _signed(_single(1, _code(next, setup)), OWNER_KEY);
        assertEq(_target(), next);
        assertEq(account.signerHash(), hash);
        assertEq(account.updateNonce(), 2);
        assertEq(vm.load(proxy, SIGNER_STORAGE), 0);
        assertEq(uint256(vm.load(proxy, bytes32(uint256(SIGNER_STORAGE) + 1))), 2);
        _receipt(_ordinary(), true);
        _signed(_single(2, _proven(other, OTHER_KEY)), OWNER_KEY);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(other)))));
        assertEq(account.updateNonce(), 3);
        assertEq(vm.load(proxy, SIGNER_STORAGE), 0);
        assertEq(issuer.getAddress(_list(_ecdsa(owner)), 0), proxy);
        bytes memory change = _single(3, _proven(owner, OWNER_KEY));
        _receipt(_update(change, "", OTHER_KEY), true);
        assertEq(account.signerHash(), hash);
        assertEq(account.updateNonce(), 4);
        assertEq(vm.load(proxy, SIGNER_STORAGE), 0);
    }

    function testChangingStorageWithoutImportingTheKeyReverts() public {
        _direct(_aa());
        address next = _deploy("KeyConfig.t.sol:EncodedKeyAccount", "");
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
