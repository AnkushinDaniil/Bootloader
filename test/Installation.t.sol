// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {IPortableAccount} from "../src/IPortableAccount.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Signer, SignerLib} from "../src/auth/Signer.sol";
import {NativeFrames} from "../src/frames/NativeFrames.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";
import {PortableDestination} from "./helpers/PortableDestination.sol";
import {StandardOnly} from "./helpers/StandardOnly.sol";

contract InstallationTest is AccountSetup {
    Bootloader private boot;
    Signer[] private initial;
    bytes private setup;

    function setUp() public override {
        _base(); // Neither EntryPoint nor the optional instruction helper exists.
        boot = Bootloader(proxy);
        initial.push(_ecdsa(owner));
        setup = _activate(_ecdsa(owner));
    }

    function _predicted(Signer[] memory list, uint256 index) private view returns (address) {
        bytes32 hash =
            keccak256(abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(core), bytes(""))));
        return vm.computeCreate2Address(keccak256(abi.encode(list, index)), hash, address(issuer));
    }

    function testFuzzSaltAndOrderedDeployment(uint256 index) public {
        address predicted = _predicted(initial, index);
        assertEq(issuer.getAddress(initial, index), predicted);
        assertNotEq(issuer.getAddress(initial, index ^ 1), predicted);
        assertEq(issuer.create(initial, index), predicted);
        assertEq(Bootloader(predicted).implementation(), address(core));
        assertEq(Bootloader(predicted).updateNonce(), 0);
        assertEq(abi.encode(Bootloader(predicted).signers()), abi.encode(initial));
        assertEq(issuer.create(initial, index), predicted);
    }

    function testIndependentVectorsAcrossDeploymentOrders() public {
        Signer[] memory list = new Signer[](2);
        list[0] = _ecdsa(owner);
        list[1] = Signer(sphincsVerifier, hex"111111111111111111111111111111111111111111111111111111111111111111111111");
        assertEq(issuer.getAddress(initial, 7), 0xa9719984f9da49f33da6F4fE053C9DF1380A3638);
        assertEq(issuer.getAddress(list, 42), 0xc29Fd873F4be836A99B4B57Ab806a72A49f919Ae);
        assertEq(
            keccak256(abi.encode(initial, uint256(0))),
            0x16d96c2e318708cf083fdc96418d87d03fabcfb9b9923189e616eb4b38c3da2b
        );
        uint256[4] memory indices = [uint256(42), 0, type(uint256).max, 7];
        address[4] memory predicted;
        uint256 snap = vm.snapshotState();
        for (uint256 i; i < indices.length; ++i) {
            predicted[i] = _predicted(list, indices[i]);
            assertEq(issuer.create(list, indices[i]), predicted[i]);
        }
        assertTrue(vm.revertToState(snap));
        vm.chainId(block.chainid + 1);
        for (uint256 i = indices.length; i > 0;) {
            --i;
            assertEq(issuer.create(list, indices[i]), predicted[i]);
        }
        (list[0], list[1]) = (list[1], list[0]);
        assertEq(issuer.create(list, 0), 0xb5E2F1B90C032cd55Bed47eFcDf1fd260020eA9F);
        assertNotEq(issuer.getAddress(list, 0), predicted[1]);
    }

    function testBareDeploymentHasOneWriteAndOnlyExactPreimageCanInitializeOnce() public {
        vm.record();
        assertEq(issuer.deploy(keccak256(abi.encode(initial, uint256(0)))), proxy);
        (, bytes32[] memory written) = vm.accesses(proxy);
        assertEq(written.length, 1);
        assertEq(written[0], ERC1967Utils.IMPLEMENTATION_SLOT);
        assertEq(proxy.balance, 5 ether);
        assertEq(issuer.create(initial, 0), proxy);
        assertEq(boot.signers().length, 0);
        vm.expectRevert(Bootloader.WrongInitialSigners.selector);
        boot.initializeProxy(initial, 7);
        vm.expectRevert(Bootloader.WrongInitialSigners.selector);
        boot.initializeProxy(_list(_ecdsa(other)), 0);
        vm.expectRevert(SignerLib.NoSigners.selector);
        boot.initializeProxy(new Signer[](0), 0);
        vm.expectRevert(Bootloader.WrongInitialSigners.selector);
        new ERC1967Proxy(address(core), abi.encodeCall(boot.initializeProxy, (initial, 0)));
        address unrelated = address(new ERC1967Proxy(address(core), ""));
        vm.expectRevert(Bootloader.WrongInitialSigners.selector);
        Bootloader(unrelated).initializeProxy(initial, 0);
        vm.prank(other);
        boot.initializeProxy(initial, 0);
        vm.record();
        boot.initializeProxy(initial, 0);
        (, written) = vm.accesses(proxy);
        assertEq(written.length, 0);
        vm.expectRevert(Bootloader.WrongInitialSigners.selector);
        boot.initializeProxy(initial, 1);
        vm.expectRevert(Bootloader.WrongInitialSigners.selector);
        boot.initializeProxy(_list(_ecdsa(other)), 0);
        assertEq(abi.encode(boot.signers()), abi.encode(initial));
        assertEq(boot.updateNonce(), 0);
    }

    function _approvalForSetup() private view returns (bytes memory) {
        return _sig(OWNER_KEY, core.migrationHash(proxy, implementation, setup, DEADLINE));
    }

    function testSignedInstallationMatchesEthersAndCannotReopenOnReturn() public {
        vm.chainId(31337);
        assertEq(core.implementation(), address(core));
        assertEq(NativeFrames.HELPER.code.length, 0);
        assertEq(EP.code.length, 0);
        bytes32 digest = core.migrationHash(proxy, implementation, setup, DEADLINE);
        assertEq(digest, 0x750f61a70fceb8cdccd8be2851b9f1e2db93f2b1b062a04ac3eacee626356848);
        bytes memory approval = _approvalForSetup();
        vm.prank(other);
        assertEq(issuer.createAndMigrateWithSig(initial, 0, implementation, setup, DEADLINE, approval), proxy);
        assertEq(_target(), implementation);
        assertEq(account.updateNonce(), 1);
        assertEq(account.initialAuthority(), account.authorityHash());
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        issuer.createAndMigrateWithSig(initial, 0, implementation, setup, DEADLINE, approval);
        _signed(_migration(address(core), ""), OWNER_KEY);
        assertEq(_target(), address(core));
        assertEq(boot.updateNonce(), 2);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        boot.initializeProxy(initial, 0);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        boot.verifyInitialFrame(initial, 0);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        boot.migrateSigned(implementation, setup, DEADLINE, approval);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        boot.migrateWithClaim(implementation, setup, DEADLINE);
        assertEq(issuer.create(initial, 0), proxy);
        assertEq(boot.updateNonce(), 2);
    }

    function testFuzzPredeployedProxyCanFinishWithOriginalSignature(bool eager) public {
        bytes memory sig = _approvalForSetup();
        if (eager) issuer.create(initial, 0);
        else issuer.deploy(keccak256(abi.encode(initial, uint256(0))));
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        issuer.createAndMigrateWithSig(initial, 0, implementation, setup, DEADLINE, sig);
        if (!eager) {
            vm.expectRevert(SignerLib.NoSigners.selector);
            boot.migrateSigned(implementation, setup, DEADLINE, sig);
            vm.expectRevert(SignerLib.NoSigners.selector);
            boot.migrateWithClaim(implementation, setup, DEADLINE);
            boot.initializeProxy(initial, 0);
        }
        vm.warp(DEADLINE);
        vm.prank(other);
        boot.migrateSigned(implementation, setup, DEADLINE, sig);
        assertEq(_target(), implementation);
        assertEq(account.updateNonce(), 1);
        assertEq(abi.encode(account.signers()), abi.encode(initial));
    }

    function _bad(uint256 index, address target, bytes memory init, uint256 deadline, bytes memory sig) private {
        address predicted = issuer.getAddress(initial, index);
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrateWithSig(initial, index, target, init, deadline, sig);
        assertEq(predicted.code.length, 0);
        assertEq(vm.getNonce(predicted), 0);
    }

    function testApprovalBindsAccountChainBootloaderTargetSetupDeadlineAndCannotRotate() public {
        bytes memory sig = _approvalForSetup();
        _bad(1, implementation, setup, DEADLINE, sig);
        _bad(0, nextImplementation, setup, DEADLINE, sig);
        _bad(0, implementation, bytes.concat(setup, hex"00"), DEADLINE, sig);
        _bad(0, implementation, setup, DEADLINE - 1, sig);
        _bad(0, implementation, setup, DEADLINE, bytes.concat(sig, hex"00"));
        _bad(
            0,
            implementation,
            setup,
            DEADLINE,
            _sig(OTHER_KEY, core.migrationHash(proxy, implementation, setup, DEADLINE))
        );
        Bootloader another = Bootloader(_deployCode(vm.getCode("Bootloader.sol:Bootloader")));
        _bad(
            0,
            implementation,
            setup,
            DEADLINE,
            _sig(OWNER_KEY, another.migrationHash(proxy, implementation, setup, DEADLINE))
        );
        bytes[] memory rotate = _updates(abi.encodeCall(IPortableAccount.setSigners, (initial, _proofs(""))));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(initial, 0, rotate, sig);
        _bad(0, implementation, setup, DEADLINE, _approval(address(this), implementation, setup));
        uint256 chain = block.chainid;
        vm.chainId(chain + 1);
        _bad(0, implementation, setup, DEADLINE, sig);
        vm.chainId(chain);
        vm.warp(DEADLINE + 1);
        _bad(0, implementation, setup, DEADLINE, sig);
    }

    function testPlainERC7913DoesNotNeedFrameMappingOrEntryPoint() public {
        Signer[] memory list = _list(Signer(new StandardOnly(), hex"1234"));
        address predicted = issuer.getAddress(list, 12);
        address target = address(new PortableDestination(0));
        bytes32 digest = core.migrationHash(predicted, target, "", DEADLINE);
        bytes memory proof = _pack(abi.encodePacked(bytes1(0xa5), keccak256(hex"1234"), digest));
        assertEq(issuer.createAndMigrateWithSig(list, 12, target, "", DEADLINE, proof), predicted);
        assertEq(PortableDestination(predicted).updateNonce(), 1);
        assertEq(abi.encode(PortableDestination(predicted).signers()), abi.encode(list));
    }

    function testEveryOrderedSignatureIsRequired() public {
        initial.push(_ecdsa(other));
        address predicted = issuer.getAddress(initial, 0);
        address target = address(new PortableDestination(0));
        bytes32 digest = core.migrationHash(predicted, target, "", DEADLINE);
        bytes memory first = _sig(OWNER_KEY, digest);
        bytes memory second = _sig(OTHER_KEY, digest);
        _bad(0, target, "", DEADLINE, first);
        _bad(0, target, "", DEADLINE, bytes.concat(second, first));
        assertEq(
            issuer.createAndMigrateWithSig(initial, 0, target, "", DEADLINE, bytes.concat(first, second)), predicted
        );
    }
}
