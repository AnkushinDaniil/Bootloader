// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {SimpleBunkerModeAccount} from "bunker/SimpleBunkerModeAccount.sol";
import {BunkerAccount} from "leekt/BunkerAccount.sol";
import {Signer} from "../src/auth/Signer.sol";
import {SIGNER_STORAGE} from "../src/Constants.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {IPortableAccount} from "../src/IPortableAccount.sol";
import {IAccountSigner} from "../src/examples/IAccountSigner.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";
import {PortableDestination as Wallet} from "./helpers/PortableDestination.sol";

/// @dev A claimed ERC-165 profile and a working initializer do not constitute a portable destination.
contract UncheckedDestination is IAccountSigner, IERC165 {
    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(IERC165).interfaceId || id == type(IAccountSigner).interfaceId;
    }
    function initialize(address) external {}

    function signers() external pure returns (Signer[] memory) {
        return new Signer[](0);
    }

    function signerHash() external pure returns (bytes32) {
        return 0;
    }
}

/// @dev A regular CALL could return the right namespace here. STATICCALL must reject the write.
contract WritingDestination {
    uint256 public calls;

    function checkSigners(Signer[] calldata) external returns (bytes32) {
        ++calls;
        return SIGNER_STORAGE;
    }
}

/// @dev Always start with the expected word. Only the exact 32-byte response is valid.
contract MalformedDestination {
    uint256 private immutable length;

    constructor(uint256 size) {
        length = size;
    }

    function checkSigners(Signer[] calldata) external view returns (bytes32) {
        uint256 size = length;
        assembly ("memory-safe") {
            mstore(0, SIGNER_STORAGE)
            mstore(32, 0)
            return(0, size)
        }
    }
}

contract DestinationsTest is AccountSetup {
    function _initial() private view returns (Signer[] memory) {
        return _list(_ecdsa(owner));
    }

    function _rejectFirst(address target, bytes memory setup, bytes4 errorSelector) private {
        bytes memory approval = _approval(address(this), target, setup);
        vm.expectRevert(errorSelector);
        issuer.createAccount(_initial(), 0, _migration(target, setup), approval);
        assertEq(proxy.code.length, 0);
        assertEq(vm.getNonce(proxy), 0);
        assertEq(_target(), address(0));
    }

    function _rejectInstalled(bytes[] memory changes, bytes4 errorSelector) private {
        bytes32 before = account.authorityHash();
        bytes memory approval = _sig(OWNER_KEY, _updateHash(account, changes, DEADLINE));
        vm.expectRevert(errorSelector);
        account.execute(OPDATA, _signedData(changes, DEADLINE, approval));
        assertEq(_target(), implementation);
        assertEq(account.authorityHash(), before);
        assertEq(account.updateNonce(), 1);
        assertEq(vm.load(proxy, bytes32(0)), 0);
    }

    function _rejectBoth(address target, bytes memory setup) private {
        vm.expectCall(target, setup, 0);
        _rejectFirst(target, setup, AccountAuth.InvalidImplementation.selector);
        _direct(_aa());
        _rejectInstalled(_updates(_code(target, setup)), AccountAuth.InvalidImplementation.selector);
        _rejectInstalled(_migration(target, setup), AccountAuth.InvalidImplementation.selector);
        assertEq(account.executorFor(EP), module4337);
        _receipt(_ordinary(), true);
    }

    function testUnmodifiedYoavBunkerRejectedBeforeSetup() public {
        address target = _deploy("SimpleBunkerModeAccount.sol:SimpleBunkerModeAccount", abi.encode(EP));
        address[] memory keys = new address[](2);
        keys[0] = other;
        keys[1] = vm.addr(0xcafe);
        _rejectBoth(target, abi.encodeCall(SimpleBunkerModeAccount.initialize, keys));
    }

    function testUnmodifiedLeektBunkerRejectedBeforeSetup() public {
        address target = _deploy("BunkerAccount.sol:BunkerAccount", "");
        _rejectBoth(target, abi.encodeCall(BunkerAccount.initialize, (other, vm.addr(0xcafe))));
    }

    function testSignerProfileCannotReplaceCompatibilityCheck() public {
        UncheckedDestination target = new UncheckedDestination();
        assertTrue(target.supportsInterface(type(IAccountSigner).interfaceId));
        _rejectBoth(address(target), abi.encodeCall(target.initialize, other));
        assertTrue(account.supportsInterface(type(IAccountSigner).interfaceId));
        assertEq(type(IAccountSigner).interfaceId, bytes4(0x585b99f7));
        assertFalse(account.supportsInterface(0xffffffff));
    }

    function testRejectMissingRevertingMalformedAndDelegatedDestinations() public {
        _rejectFirst(other, "", AccountAuth.InvalidImplementation.selector);
        _rejectFirst(address(marker), "", AccountAuth.InvalidImplementation.selector);
        _rejectFirst(address(new Wallet(keccak256("another policy"))), "", AccountAuth.InvalidImplementation.selector);
        uint256[5] memory lengths = [uint256(0), 1, 31, 33, 64];
        for (uint256 i; i < lengths.length; ++i) {
            _rejectFirst(address(new MalformedDestination(lengths[i])), "", AccountAuth.InvalidImplementation.selector);
        }
        vm.setEvmVersion("prague");
        Wallet compatible = new Wallet(0);
        vm.signAndAttachDelegation(address(compatible), OTHER_KEY);
        assertEq(other.code, abi.encodePacked(hex"ef0100", address(compatible)));
        vm.expectCall(other, abi.encodePacked(IPortableAccount.checkSigners.selector), 0);
        _rejectFirst(other, "", AccountAuth.InvalidImplementation.selector);
    }

    function testCompatibilityMustBeStaticForFreshAndInstalledAccounts() public {
        WritingDestination writing = new WritingDestination();
        vm.expectCall(address(writing), abi.encodeCall(writing.checkSigners, _initial()), 2);
        _rejectFirst(address(writing), "", AccountAuth.InvalidImplementation.selector);
        _direct(_aa());
        _rejectInstalled(_migration(address(writing), ""), AccountAuth.InvalidImplementation.selector);
        assertEq(writing.calls(), 0);
    }

    function testReadyWalletSupportsEmptySetupAndPostSwitchSelfCall() public {
        Wallet target = new Wallet(keccak256(abi.encode(_initial())));
        uint256 snap = vm.snapshotState();
        bytes memory sig = _approval(address(this), address(target), "");
        vm.expectCall(address(target), abi.encodeCall(target.checkSigners, _initial()), 2);
        issuer.createAccount(_initial(), 0, _migration(address(target), ""), sig);
        assertEq(_target(), address(target));
        assertEq(Wallet(proxy).updateNonce(), 1);
        assertEq(abi.encode(Wallet(proxy).signers()), abi.encode(_initial()));
        assertTrue(vm.revertToState(snap));
        _direct(_aa());
        _signed(_migration(address(target), abi.encodeCall(target.setup, ())), OWNER_KEY);
        assertEq(Wallet(proxy).activeCode(), address(target));
        assertEq(Wallet(proxy).caller(), proxy);
        assertEq(Wallet(proxy).observedNonce(), 2);
        assertEq(Wallet(proxy).observedSigners(), keccak256(abi.encode(_initial())));
    }

    function testSetupCannotChangeImplementationSignersOrNonceAndCanRetry() public {
        Wallet target = new Wallet(0);
        for (uint256 i; i <= uint256(type(Wallet.Mutation).max); ++i) {
            if (i == uint256(Wallet.Mutation.Reorder)) continue;
            bytes memory setup = abi.encodeCall(target.change, (Wallet.Mutation(i), nextImplementation));
            bytes4 reason = i == 0 ? Wallet.SetupFailed.selector : AccountAuth.InvalidImplementation.selector;
            _rejectFirst(address(target), setup, reason);
        }
        _direct(_aa());
        for (uint256 i; i <= uint256(type(Wallet.Mutation).max); ++i) {
            if (i == uint256(Wallet.Mutation.Reorder)) continue;
            bytes memory setup = abi.encodeCall(target.change, (Wallet.Mutation(i), nextImplementation));
            bytes4 reason = i == 0 ? Wallet.SetupFailed.selector : AccountAuth.InvalidImplementation.selector;
            _rejectInstalled(_updates(_proven(other, OTHER_KEY), _code(address(target), setup)), reason);
        }
        _signed(
            _updates(_proven(other, OTHER_KEY), _code(address(target), abi.encodeCall(target.setup, ()))), OWNER_KEY
        );
        assertEq(Wallet(proxy).observedNonce(), 3);
        assertEq(Wallet(proxy).observedSigners(), keccak256(abi.encode(_list(_ecdsa(other)))));
    }

    function testDestinationSeesOrderedReplacementAndReorderUnwindsFreshPair() public {
        Signer[] memory next = new Signer[](2);
        next[0] = _ecdsa(other);
        next[1] = _ecdsa(owner);
        Wallet target = new Wallet(keccak256(abi.encode(next)));
        bytes[] memory proofs = new bytes[](2);
        bytes32 state = keccak256(abi.encode(address(core), uint256(0), _initial()));
        proofs[0] = _raw(OTHER_KEY, _proofDigest(state, next, 0));
        bytes memory rotate = abi.encodeCall(IPortableAccount.setSigners, (next, proofs));
        bytes memory bad = abi.encodeCall(target.change, (Wallet.Mutation.Reorder, implementation));
        bytes[] memory pair = _updates(rotate, _migration(address(target), bad)[0]);
        bytes memory approval = _sig(OWNER_KEY, _bootHash(proxy, address(this), _initial(), 0, pair));
        vm.expectCall(address(target), abi.encodeCall(target.checkSigners, next), 2);
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        issuer.createAccount(_initial(), 0, pair, approval);
        assertEq(proxy.code.length, 0);
        pair[1] = _migration(address(target), abi.encodeCall(target.setup, ()))[0];
        approval = _sig(OWNER_KEY, _bootHash(proxy, address(this), _initial(), 0, pair));
        issuer.createAccount(_initial(), 0, pair, approval);
        assertEq(Wallet(proxy).observedNonce(), 2);
        assertEq(abi.encode(Wallet(proxy).signers()), abi.encode(next));
    }

    function testValidationChecksReplacementAndRollsBackOnRejectionOrSetupFailure() public {
        _direct(_aa());
        Wallet acceptsA = new Wallet(keccak256(abi.encode(_initial())));
        Wallet acceptsB = new Wallet(keccak256(abi.encode(_list(_ecdsa(other)))));
        bytes32 before = account.authorityHash();
        for (uint256 i; i < 2; ++i) {
            address target = i == 0 ? address(acceptsA) : address(acceptsB);
            bytes memory init = abi.encodeCall(Wallet.change, (Wallet.Mutation.Fail, address(0)));
            bytes memory change = _pair(1, _proven(other, OTHER_KEY), _code(target, init));
            PackedUserOperation memory op = _update(change, "", OWNER_KEY);
            bytes4 reason = i == 0 ? AccountAuth.InvalidImplementation.selector : Wallet.SetupFailed.selector;
            vm.expectRevert(
                abi.encodeWithSelector(
                    IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", abi.encodeWithSelector(reason)
                )
            );
            _handle(op);
            assertEq(account.authorityHash(), before);
            assertEq(ep.getNonce(proxy, 0), 0);
            assertEq(account.executorFor(EP), module4337);
        }
        bytes memory pair = _pair(1, _proven(other, OTHER_KEY), _migration(address(acceptsB), "")[0]);
        _receipt(_update(pair, "", OWNER_KEY), true);
        assertEq(_target(), address(acceptsB));
        assertEq(account.updateNonce(), 3);
        assertEq(abi.encode(account.signers()), abi.encode(_list(_ecdsa(other))));
    }
}
