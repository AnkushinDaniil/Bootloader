// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {SimpleBunkerModeAccount} from "bunker/SimpleBunkerModeAccount.sol";
import {BunkerAccount} from "leekt/BunkerAccount.sol";
import {Signer} from "../src/auth/Signer.sol";
import {SIGNER_STORAGE} from "../src/Constants.sol";
import {ACTIVATION_SLOT} from "../src/examples/ExampleConstants.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {IAccountSigner} from "../src/examples/IAccountSigner.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

/// @dev An initializer with the signer-list selector must see the live list, including any rotation.
contract ListDestination {
    address private immutable SELF = address(this);
    error InvalidList();

    function initialize(Signer[] calldata expected) external {
        require(msg.sender == address(this) && ERC1967Utils.getImplementation() == SELF);
        Signer[] storage current;
        assembly ("memory-safe") { current.slot := SIGNER_STORAGE }
        require(keccak256(abi.encode(current)) == keccak256(abi.encode(expected)), InvalidList());
    }
}

/// @dev No ERC-165, ERC-1822, shared storage or account-specific postcondition.
contract IndependentDestination {
    address immutable SELF = address(this);
    address public owner;
    error InvalidSetup();

    function initialize(address key) external {
        require(msg.sender == address(this) && ERC1967Utils.getImplementation() == SELF, InvalidSetup());
        owner = key;
        require(key != address(0), InvalidSetup());
    }

    function redirect(address other) external {
        ERC1967Utils.upgradeToAndCall(other, "");
    }
}

/// @dev Shares only the two credential getters. The destination stores the list in its own bytes slot.
contract ReadableDestination is IAccountSigner, IERC165 {
    bytes private encoded;
    bytes32 public signerHash;

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(IERC165).interfaceId || id == type(IAccountSigner).interfaceId;
    }

    function initialize(Signer[] calldata key, bytes32 reported) external {
        require(msg.sender == address(this) && encoded.length == 0);
        encoded = abi.encode(key);
        signerHash = reported;
    }

    function signers() external view returns (Signer[] memory) {
        return abi.decode(encoded, (Signer[]));
    }
}

contract DestinationsTest is AccountSetup {
    uint256 constant NEXT_KEY = 0xD00D;
    uint256 constant BACKUP_KEY = 0xCAFE;

    function _first(address target, bytes memory setup) private {
        bytes memory approval = _approval(address(this), target, setup);
        assertEq(issuer.createAccount(_list(_ecdsa(owner)), 0, _migration(target, setup), approval), proxy);
        assertEq(_target(), target);
    }

    function _switch(address target, bytes memory setup) private {
        _direct(_aa());
        _receipt(_update(_single(1, _code(target, setup)), "", OWNER_KEY), true);
        assertEq(_target(), target);
    }

    function testNoDestinationInterfaceRequiredOnEitherPath() public {
        address target = address(new IndependentDestination());
        bytes memory setup = abi.encodeCall(IndependentDestination.initialize, other);
        uint256 snapshot = vm.snapshotState();
        _first(target, setup);
        assertEq(vm.load(proxy, ACTIVATION_SLOT), bytes32(0));
        // Bootloader consumes its signed migration even for a destination that ignores the nonce.
        assertEq(uint256(vm.load(proxy, bytes32(uint256(SIGNER_STORAGE) + 1))), 1);
        assertEq(IndependentDestination(proxy).owner(), other);
        assertTrue(vm.revertToState(snapshot));
        _switch(target, setup);
        assertEq(IndependentDestination(proxy).owner(), other);
    }

    function testSignedUpgradeChecksBothGettersWithoutAnAuthorityHashOrSharedKeyStore() public {
        _direct(_aa());
        bytes32 expected = account.signerHash();
        address target = address(new ReadableDestination());
        for (uint256 i; i < 2; ++i) {
            bytes memory bad = abi.encodeCall(
                ReadableDestination.initialize, (_list(_ecdsa(i == 0 ? other : owner)), i == 0 ? expected : bytes32(0))
            );
            bytes[] memory update = _updates(_code(target, bad));
            bytes memory sig = _sig(OWNER_KEY, _updateHash(account, update, DEADLINE));
            vm.expectRevert(AccountAuth.InvalidImplementation.selector);
            account.execute(OPDATA, _signedData(update, DEADLINE, sig));
            assertEq(_target(), implementation);
            assertEq(account.updateNonce(), 1);
            assertEq(account.signerHash(), expected);
        }
        bytes memory setup = abi.encodeCall(ReadableDestination.initialize, (_list(_ecdsa(owner)), expected));
        _signed(_updates(_code(target, setup)), OWNER_KEY);
        assertEq(_target(), target);
        assertEq(IAccountSigner(proxy).signerHash(), expected);
        assertEq(IAccountSigner(proxy).signers()[0].key, abi.encodePacked(owner));
    }

    function testRejectEmptyExternalUpgradeAndRedirectOnBothPaths() public {
        address target = address(new IndependentDestination());
        bytes memory init = abi.encodeCall(IndependentDestination.redirect, nextImplementation);
        bytes memory approval = _approval(address(this), target, init);
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        issuer.createAccount(_list(_ecdsa(owner)), 0, _migration(target, init), approval);
        assertEq(proxy.code.length, 0);
        _direct(_aa());
        for (uint256 i; i < 2; ++i) {
            bytes[] memory change = _updates(_code(target, i == 0 ? bytes("") : init));
            bytes memory signature = _sig(OWNER_KEY, _updateHash(account, change, DEADLINE));
            vm.expectRevert(AccountAuth.InvalidImplementation.selector);
            account.execute(OPDATA, _signedData(change, DEADLINE, signature));
            assertEq(_target(), implementation);
            assertEq(account.updateNonce(), 1);
        }
    }

    function testForeignSetupRevertUnwindsDeploymentAndRuntimeUpgrade() public {
        address target = address(new IndependentDestination());
        bytes memory init = abi.encodeCall(IndependentDestination.initialize, address(0));
        bytes memory approval = _approval(address(this), target, init);
        vm.expectRevert(IndependentDestination.InvalidSetup.selector);
        issuer.createAccount(_list(_ecdsa(owner)), 0, _migration(target, init), approval);
        assertEq(proxy.code.length, 0);
        _direct(_aa());
        assertTrue(account.supportsInterface(type(IAccountSigner).interfaceId));
        assertEq(type(IAccountSigner).interfaceId, bytes4(0x585b99f7));
        assertFalse(account.supportsInterface(0xffffffff));
        bytes32 before = account.authorityHash();
        PackedUserOperation memory op = _update(_single(1, _code(target, init)), _mark(), OWNER_KEY);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(IndependentDestination.InvalidSetup.selector)
            )
        );
        _handle(op);
        assertEq(_target(), implementation);
        assertEq(account.authorityHash(), before);
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(marker.hits(), 0);
    }

    function testListInitializerCannotImplicitlyClearSigners() public {
        address target = address(new ListDestination());
        bytes memory init = abi.encodeCall(ListDestination.initialize, _list(_ecdsa(owner)));
        uint256 snapshot = vm.snapshotState();
        _first(target, init);
        assertEq(uint256(vm.load(proxy, SIGNER_STORAGE)), 1);
        assertEq(uint256(vm.load(proxy, bytes32(uint256(SIGNER_STORAGE) + 1))), 1);
        assertTrue(vm.revertToState(snapshot));

        _direct(_aa());
        bytes memory rotation = _proven(other, OTHER_KEY);
        bytes[] memory change = _updates(rotation, _code(target, init));
        bytes memory signature = _sig(OWNER_KEY, _updateHash(account, change, DEADLINE));
        vm.expectRevert(ListDestination.InvalidList.selector);
        account.execute(OPDATA, _signedData(change, DEADLINE, signature));
        assertEq(_target(), implementation);
        assertEq(account.updateNonce(), 1);
        assertEq(abi.encode(account.signers()), abi.encode(_list(_ecdsa(owner))));

        init = abi.encodeCall(ListDestination.initialize, _list(_ecdsa(other)));
        _signed(_updates(rotation, _code(target, init)), OWNER_KEY);
        assertEq(_target(), target);
        assertEq(uint256(vm.load(proxy, SIGNER_STORAGE)), 1);
        assertEq(uint256(vm.load(proxy, bytes32(uint256(SIGNER_STORAGE) + 1))), 3);
    }

    function _yoav(bool first) private {
        address target = _deploy("SimpleBunkerModeAccount.sol:SimpleBunkerModeAccount", abi.encode(EP));
        address[] memory keys = new address[](2);
        keys[0] = other;
        keys[1] = vm.addr(BACKUP_KEY);
        bytes memory setup = abi.encodeCall(SimpleBunkerModeAccount.initialize, keys);
        if (first) _first(target, setup);
        else _switch(target, setup);
        SimpleBunkerModeAccount bunker = SimpleBunkerModeAccount(payable(proxy));
        assertEq(bunker.keys(owner), 0);
        assertEq(bunker.keys(other), 1);
        assertEq(bunker.keys(keys[1]), 1);
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](1);
        calls[0] = BaseAccount.Call(address(marker), 0, abi.encodeCall(marker.mark, ()));
        address next = vm.addr(NEXT_KEY);
        PackedUserOperation memory op = _op(proxy, "", abi.encodeCall(bunker.rotateAndExecute, (next, calls)));
        op.signature = _raw(OTHER_KEY, ep.getUserOpHash(op));
        _receipt(op, true);
        assertEq(bunker.keys(other), 2);
        assertEq(bunker.keys(next), 1);
        assertEq(bunker.keys(keys[1]), 1);
        assertEq(marker.lastCaller(), proxy);
        // Even an independently authorized second key cannot reinstall the retired one.
        op = _op(proxy, "", abi.encodeCall(bunker.rotateAndExecute, (other, calls)));
        op.signature = _raw(BACKUP_KEY, ep.getUserOpHash(op));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
        assertEq(marker.hits(), 1);
        assertEq(bunker.keys(keys[1]), 1);
    }

    function testDirectYoavBunkerFirstUseAndRotation() public {
        _yoav(true);
    }

    function testRuntimeToYoavBunkerAndRotation() public {
        _yoav(false);
    }

    function _leekt(bool first) private {
        address target = _deploy("BunkerAccount.sol:BunkerAccount", "");
        address backup = vm.addr(BACKUP_KEY);
        bytes memory setup = abi.encodeCall(BunkerAccount.initialize, (other, backup));
        if (first) _first(target, setup);
        else _switch(target, setup);
        BunkerAccount bunker = BunkerAccount(payable(proxy));
        assertEq(bunker.signer0(), other);
        assertEq(bunker.signer1(), backup);
        address next = vm.addr(NEXT_KEY);
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        bytes memory data = abi.encode(calls, abi.encodePacked(next));
        PackedUserOperation memory op =
            _op(proxy, "", abi.encodeCall(bunker.execute, (bunker.BATCH_OPDATA_MODE(), data)));
        op.nonce = bunker.encodeSignerNonce(other);
        op.signature = _raw(OTHER_KEY, ep.getUserOpHash(op));
        _handle(op);
        assertEq(marker.lastCaller(), proxy);
        assertEq(marker.hits(), 1);
        assertEq(bunker.signer0(), next);
        assertEq(bunker.signer1(), backup);
        assertEq(ep.getNonce(proxy, uint192(uint160(other))), op.nonce + 1);
        bytes32 hash = keccak256("offchain");
        assertNotEq(IERC1271(proxy).isValidSignature(hash, _raw(NEXT_KEY, hash)), IERC1271.isValidSignature.selector);
    }

    function testDirectLeektBunkerFirstUseAndRotation() public {
        _leekt(true);
    }

    function testRuntimeToLeektBunkerAndRotation() public {
        _leekt(false);
    }
}
