// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {IAccount, PackedUserOperation} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {AccountAuth} from "../src/AccountAuth.sol";
import {AccountUpdates} from "../src/AccountUpdates.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {Signer} from "../src/Signer.sol";
import {AccountModular} from "../src/transports/AccountModular.sol";
import {TransportAccount} from "../src/transports/TransportAccount.sol";
import {Account4337} from "../src/transports/Account4337.sol";
import {Account7710} from "../src/transports/Account7710.sol";
import {FramesSupport} from "../src/transports/AccountFrames.sol";
import {FactoryAdapter} from "../src/transports/FactoryAdapters.sol";
import {TransportConfigs} from "../examples/TransportConfigs.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// @dev An independent transport. The installing owner explicitly authorizes a second caller for batches.
contract CustomTransport is TransportAccount {
    address private immutable CALLER;

    constructor(BootloaderFactory factory, address caller) TransportAccount(factory) {
        CALLER = caller;
    }

    function context() external view returns (address, address, bytes32) {
        return (address(this), msg.sender, signerHash());
    }

    function _authorizeExecution() internal view override {
        require(msg.sender == CALLER, Unauthorized());
    }
}

abstract contract ModularSetup is FrameSetup {
    AccountModular internal router;
    address internal implementation;
    address internal delegation;

    function setUp() public virtual override {
        super.setUp();
        implementation = _deploy("AccountModular.sol:AccountModular", abi.encode(issuer));
        delegation = _deploy("Account7710.sol:Account7710", abi.encode(issuer));
        router = AccountModular(payable(proxy));
    }

    function _aa() internal view returns (AccountModular.Transport memory) {
        return TransportConfigs.erc4337(address(only4337));
    }

    function _frames() internal view returns (AccountModular.Transport memory) {
        return TransportConfigs.frames(address(onlyFrames), proxy);
    }

    function _delegation() internal view returns (AccountModular.Transport memory) {
        return TransportConfigs.erc7710(delegation);
    }

    function _install(AccountModular.Transport memory config) internal pure returns (bytes memory) {
        return abi.encodeCall(AccountModular.installTransport, config);
    }

    function _remove(address module) internal pure returns (bytes memory) {
        return abi.encodeCall(AccountModular.removeTransport, module);
    }

    function _manage(bytes memory change) internal {
        _signed(_single(account.updateNonce(), change), OWNER_KEY);
    }

    function _setup(AccountModular.Transport[] memory configs) internal view returns (bytes memory) {
        return abi.encodeCall(AccountModular.activateWithTransports, (keccak256(abi.encode(_ecdsa(owner))), configs));
    }

    function _installInitial(AccountModular.Transport[] memory configs) internal {
        bytes memory setup = _setup(configs);
        bytes memory signature = _approval(address(this), implementation, setup);
        assertEq(issuer.createAndMigrate(_ecdsa(owner), implementation, setup, signature), proxy);
    }

    function _assertState(uint256 nonce) internal view {
        assertEq(_target(), implementation);
        assertEq(issuer.getAddress(_ecdsa(owner)), proxy);
        assertEq(router.updateNonce(), nonce);
        assertEq(router.signerHash(), keccak256(abi.encode(_ecdsa(owner))));
        assertEq(router.authorityHash(), keccak256(abi.encode(implementation, nonce, _ecdsa(owner))));
    }
}

contract ModularLifecycleTest is ModularSetup {
    function _stage(uint256 nonce, string memory transports) private view {
        _assertState(nonce);
        console2.log("Available transports", transports);
        console2.log("Proxy", proxy);
        console2.log("Implementation", _target());
        console2.log("Signer hash");
        console2.logBytes32(router.signerHash());
        console2.log("Update nonce", router.updateNonce());
    }

    function _firstUse() private {
        AccountModular.Transport[] memory configs = new AccountModular.Transport[](1);
        configs[0] = _aa();
        bytes memory setup = _setup(configs);
        bytes memory approval = _approval(address(adapter4337), implementation, setup);
        bytes memory initCode = abi.encodePacked(
            address(adapter4337),
            abi.encodeCall(FactoryAdapter.createAccount, (_ecdsa(owner), implementation, setup, approval))
        );
        PackedUserOperation memory op = _op(proxy, initCode, _mark());
        op.accountGasLimits = bytes32((uint256(1_200_000) << 128) | 220_000);
        bytes32 state = keccak256(abi.encode(implementation, uint256(1), _ecdsa(owner)));
        op.signature = _sig(OWNER_KEY, _executionHash(op, state));
        _receipt(op, true);
        assertEq(address(Account4337(payable(proxy)).entryPoint()), EP);
    }

    function testAddFramesAndRemove4337WithoutChangingImplementation() public {
        assertEq(implementation, 0x83Ef2735CA8f95D52Ccbb49a15e029CA9c11205d);
        _firstUse();
        _stage(1, "ERC-4337");
        assertEq(marker.hits(), 1);
        assertEq(router.transportFor(FramesSupport.verifyFrame.selector), address(0));
        assertEq(router.executorFor(EP), address(only4337));
        assertEq(router.executorFor(proxy), address(0));
        _receipt(_update(_single(1, _install(_frames())), "", OWNER_KEY), true);
        _stage(2, "ERC-4337 + Frames (modeled)");
        assertEq(router.executorFor(proxy), address(onlyFrames));
        _receipt(_ordinary(), true);
        _sender(_mark());
        assertEq(marker.hits(), 3);
        _sender(_remove(address(only4337)));
        _stage(3, "Frames (modeled)");
        assertEq(router.transportFor(IAccount.validateUserOp.selector), address(0));
        assertEq(router.executorFor(EP), address(0));
        _sender(_mark());
        assertEq(marker.hits(), 4);
        PackedUserOperation memory fresh = _ordinary();
        bytes memory cause =
            abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, IAccount.validateUserOp.selector);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", cause));
        _handle(fresh);
        assertEq(ep.getNonce(proxy, 0), fresh.nonce);
        _assertState(3);
    }

    function testUninstallLastRouteAndRestoreWithCurrentSigner() public {
        _direct(implementation);
        bytes memory install = _single(1, _install(_frames()));
        bytes memory sig = _sig(OWNER_KEY, account.signedUpdateHash(install, DEADLINE));
        account.executeWithSignature(install, DEADLINE, sig);
        _sender(_remove(address(onlyFrames)));
        _assertState(3);
        Request memory request = _request("", _mark(), OWNER_KEY);
        bytes memory cause =
            abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, FramesSupport.verifyFrame.selector);
        vm.expectRevert(abi.encodeWithSelector(VerificationFailed.selector, cause));
        this.processFrame(request);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(install, DEADLINE, sig);
        _manage(_install(_frames()));
        _sender(_mark());
        _assertState(4);
    }
}

contract ModularPermissionsTest is ModularSetup {
    function setUp() public override {
        super.setUp();
        _direct(implementation);
    }

    function _custom(address caller) private returns (AccountModular.Transport memory) {
        address module = _deploy("AccountModular.t.sol:CustomTransport", abi.encode(issuer, caller));
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = CustomTransport.context.selector;
        return AccountModular.Transport(module, module.codehash, selectors, caller);
    }

    function _reject(bytes memory call, bytes memory reason) private {
        bytes32 state = account.authorityHash();
        bytes memory change = _single(account.updateNonce(), call);
        bytes memory sig = _sig(OWNER_KEY, account.signedUpdateHash(change, DEADLINE));
        vm.expectRevert(reason);
        account.executeWithSignature(change, DEADLINE, sig);
        assertEq(account.authorityHash(), state);
    }

    function testThirdPartyTransportCanBeAddedAndRemoved() public {
        AccountModular.Transport memory config = _custom(other);
        vm.prank(owner);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        router.installTransport(config);
        _manage(_install(config));
        _assertState(2);
        assertEq(abi.encode(router.transport(config.module)), abi.encode(config));
        assertEq(router.transportFor(CustomTransport.context.selector), config.module);
        assertEq(router.executorFor(other), config.module);
        vm.prank(other);
        (address sender, address caller, bytes32 keys) = CustomTransport(payable(proxy)).context();
        assertEq(sender, proxy);
        assertEq(caller, other);
        assertEq(keys, account.signerHash());
        bytes memory mark = _mark();
        vm.prank(other);
        (bool ok,) = proxy.call(mark);
        assertTrue(ok);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), proxy);
        vm.prank(other);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        router.removeTransport(config.module);
        _manage(_remove(config.module));
        _assertState(3);
        assertEq(router.transportFor(CustomTransport.context.selector), address(0));
        assertEq(router.executorFor(other), address(0));
        vm.prank(other);
        (ok,) = proxy.call(mark);
        assertFalse(ok);
        assertEq(marker.hits(), 1);
    }

    function testOwnerApprovalBindsModuleCodeSelectorsAndCaller() public {
        AccountModular.Transport memory config = _custom(other);
        bytes memory change = _single(1, _install(config));
        bytes memory approval = _sig(OWNER_KEY, account.signedUpdateHash(change, DEADLINE));
        config.executor = owner;
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(_single(1, _install(config)), DEADLINE, approval);
        config.executor = other;
        config.selectors[0] = 0x01234567;
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(_single(1, _install(config)), DEADLINE, approval);
        config.selectors[0] = CustomTransport.context.selector;
        config.codeHash = bytes32(uint256(1));
        _reject(_install(config), abi.encodeWithSelector(AccountModular.InvalidTransport.selector));
        config.module = other;
        config.codeHash = other.codehash;
        _reject(_install(config), abi.encodeWithSelector(AccountModular.InvalidTransport.selector));
        _assertState(1);
        account.executeWithSignature(change, DEADLINE, approval);
        _assertState(2);
    }

    function testNoSelectorOrExecutorTakeoverAndNoPartialRoutes() public {
        _manage(_install(_aa()));
        AccountModular.Transport memory config = _custom(other);
        config.selectors = new bytes4[](2);
        config.selectors[0] = CustomTransport.context.selector;
        config.selectors[1] = IAccount.validateUserOp.selector;
        _reject(
            _install(config), abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, config.selectors[1])
        );
        config.selectors[1] = router.removeTransport.selector;
        _reject(
            _install(config), abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, config.selectors[1])
        );
        config.selectors[1] = router.updateSigners.selector;
        _reject(
            _install(config), abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, config.selectors[1])
        );
        config.selectors[1] = config.selectors[0];
        _reject(
            _install(config), abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, config.selectors[0])
        );
        config.selectors[1] = bytes4(0x01234567);
        config.executor = EP;
        _reject(_install(config), abi.encodeWithSelector(AccountModular.ExecutorUnavailable.selector, EP));
        _reject(_install(_aa()), abi.encodeWithSelector(AccountModular.InvalidTransport.selector));
        _reject(_remove(config.module), abi.encodeWithSelector(AccountModular.InvalidTransport.selector));
        assertEq(router.transportFor(CustomTransport.context.selector), address(0));
        assertEq(router.executorFor(EP), address(only4337));
        _assertState(2);
        _receipt(_ordinary(), true);
    }

    function testChangedModuleCannotRunAndRemovalNeedsNoModuleCall() public {
        AccountModular.Transport memory config = _custom(other);
        _manage(_install(config));
        vm.etch(config.module, hex"00");
        vm.expectRevert(AccountModular.InvalidTransport.selector);
        CustomTransport(payable(proxy)).context();
        vm.etch(config.module, "");
        _manage(_remove(config.module));
        _assertState(3);
        assertEq(router.executorFor(other), address(0));
    }

    function testInstallRequiresCurrentSignerAfterRotation() public {
        bytes memory change = _single(1, _install(_aa()));
        bytes memory stale = _sig(OWNER_KEY, account.signedUpdateHash(change, DEADLINE));
        _manage(_proven(other, OTHER_KEY));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.executeWithSignature(change, DEADLINE, stale);
        _signed(_single(2, _install(_aa())), OTHER_KEY);
        assertEq(router.updateNonce(), 3);
        assertEq(router.signerHash(), keccak256(abi.encode(_ecdsa(other))));
        assertEq(_target(), implementation);
    }
}

contract ModularValidationTest is ModularSetup {
    function setUp() public override {
        super.setUp();
        AccountModular.Transport[] memory configs = new AccountModular.Transport[](1);
        configs[0] = _aa();
        _installInitial(configs);
    }

    function testInstallationSurvivesRevertingApplication() public {
        bytes memory fail = abi.encodeCall(marker.fail, ());
        vm.expectCall(address(marker), fail, 1);
        _receipt(_update(_single(1, _install(_frames())), _app(fail), OWNER_KEY), false);
        _assertState(2);
        assertEq(router.executorFor(proxy), address(onlyFrames));
        assertEq(ep.getNonce(proxy, 0), 1);
    }

    function testSharedModuleKeepsIndependentRoutesAndSignersPerProxy() public {
        AccountModular.Transport[] memory configs = new AccountModular.Transport[](1);
        configs[0] = _aa();
        Signer memory initial = _ecdsa(other);
        bytes memory init =
            abi.encodeCall(AccountModular.activateWithTransports, (keccak256(abi.encode(initial)), configs));
        bytes memory sig = _sig(OTHER_KEY, _installationHash(address(this), initial, implementation, init));
        address second = issuer.createAndMigrate(initial, implementation, init, sig);
        AccountModular otherAccount = AccountModular(payable(second));
        assertNotEq(proxy, second);
        _manage(_remove(address(only4337)));
        _assertState(2);
        assertEq(router.executorFor(EP), address(0));
        assertEq(otherAccount.executorFor(EP), address(only4337));
        assertEq(otherAccount.signerHash(), keccak256(abi.encode(initial)));
        assertEq(otherAccount.updateNonce(), 1);
        vm.deal(second, 5 ether);
        PackedUserOperation memory op = _op(second, "", _mark());
        op.signature = _sig(OTHER_KEY, _executionHash(op, otherAccount.authorityHash()));
        _receipt(op, true);
        assertEq(marker.lastCaller(), second);
    }

    function testPendingUserOpBlocksAnotherInstalledExecutor() public {
        _manage(_install(_frames()));
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(this), 0, abi.encodeCall(this.checkPendingExecutor, ()));
        PackedUserOperation memory op = _op(proxy, "", abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls))));
        op.signature = _sig(OWNER_KEY, _executionHash(op, account.authorityHash()));
        vm.expectCall(address(this), calls[0].callData, 1);
        _receipt(op, true);
        assertEq(marker.hits(), 0);
        _sender(_mark());
        assertEq(marker.hits(), 1);
    }

    function checkPendingExecutor() external {
        require(msg.sender == proxy);
        bytes memory call = _mark();
        vm.prank(proxy);
        (bool ok, bytes memory reason) = proxy.call(call);
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSelector(AccountModular.PendingExecution.selector));
    }

    function testRemovingValidatingRouteRequiresEmptyApplication() public {
        bytes memory removal = _single(1, _remove(address(only4337)));
        PackedUserOperation memory bad = _update(removal, _mark(), OWNER_KEY);
        bytes memory reason =
            abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, Account4337.entryPoint.selector);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", reason));
        _handle(bad);
        _assertState(1);
        assertEq(marker.hits(), 0);
        assertEq(ep.getNonce(proxy, 0), 0);
        _receipt(_update(removal, "", OWNER_KEY), true);
        assertEq(router.executorFor(EP), address(0));
        _assertState(2);
    }

    function testPendingUserOpBlocksTransportRemovalAndBundleRollsBack() public {
        PackedUserOperation memory first = _ordinary();
        PackedUserOperation memory second = _op(proxy, "", "");
        second.nonce++;
        _authorize(second, _single(1, _remove(address(only4337))), OWNER_KEY);
        bytes memory reason = abi.encodeWithSelector(AccountModular.PendingExecution.selector);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 1, "AA23 reverted", reason));
        _bundle(first, second);
        _assertState(1);
        assertEq(marker.hits(), 0);
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(router.executorFor(EP), address(only4337));
    }

    function testLaterInvalidApprovalRollsBackInstalledRoutes() public {
        PackedUserOperation memory first = _update(_single(1, _install(_frames())), "", OWNER_KEY);
        PackedUserOperation memory second = _op(proxy, "", _mark());
        second.nonce++;
        // The second operation needs a fresh signature against the newly installed route set.
        second.signature = _sig(OWNER_KEY, _executionHash(second, account.authorityHash()));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
        _bundle(first, second);
        _assertState(1);
        assertEq(router.executorFor(proxy), address(0));
        assertEq(router.transportFor(FramesSupport.verifyFrame.selector), address(0));
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(marker.hits(), 0);

        bytes32 installed = keccak256(abi.encode(implementation, uint256(2), _ecdsa(owner)));
        second.signature = _sig(OWNER_KEY, _executionHash(second, installed));
        _bundle(first, second);
        _assertState(2);
        assertEq(router.executorFor(proxy), address(onlyFrames));
        assertEq(ep.getNonce(proxy, 0), 2);
        assertEq(marker.hits(), 1);
    }

    function testStaleUserOpDoesNotReviveAfterReinstall() public {
        PackedUserOperation memory stale = _ordinary();
        _manage(_remove(address(only4337)));
        _manage(_install(_aa()));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(stale);
        _receipt(_ordinary(), true);
        _assertState(3);
    }
}

contract ModularIntegrationTest is ModularSetup {
    function _redeem(bytes32 mode, bytes memory execution, uint256 gasLimit) private {
        Account7710 manager = Account7710(payable(proxy));
        bytes32 digest = manager.delegationHash(address(this), mode, execution, DEADLINE, gasLimit, "");
        bytes[] memory contexts = new bytes[](1);
        bytes32[] memory modes = new bytes32[](1);
        bytes[] memory executions = new bytes[](1);
        contexts[0] = abi.encodePacked(DEADLINE, gasLimit, _sig(OWNER_KEY, digest));
        modes[0] = mode;
        executions[0] = execution;
        manager.redeemDelegations(contexts, modes, executions);
    }

    function testAllThreeTransportsShareOneSignerButCheckTheirOwnCallers() public {
        AccountModular.Transport[] memory configs = new AccountModular.Transport[](3);
        configs[0] = _aa();
        configs[1] = _frames();
        configs[2] = _delegation();
        _installInitial(configs);
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        _receipt(_ordinary(), true);
        vm.expectCall(delegation, abi.encodePacked(IERC7821.execute.selector), 1);
        vm.expectCall(address(onlyFrames), abi.encodePacked(IERC7821.execute.selector), 1);
        _redeem(BASIC, abi.encode(calls), 200_000);
        _sender(_mark());
        assertEq(marker.hits(), 3);
        assertEq(marker.lastCaller(), proxy);
        assertEq(Account7710(payable(proxy)).delegationNonce(), 1);
        _assertState(1);

        bytes memory removal = _single(1, _remove(address(onlyFrames)));
        _redeem(bytes32(0), abi.encodePacked(proxy, uint256(0), removal), 0);
        assertEq(router.executorFor(proxy), address(0));
        _assertState(2);
        vm.prank(proxy);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        router.execute(BASIC, abi.encode(calls));

        _manage(_remove(delegation));
        _assertState(3);
        vm.expectRevert(
            abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, Account7710.delegationNonce.selector)
        );
        Account7710(payable(proxy)).delegationNonce();
        _manage(_install(_delegation()));
        assertEq(Account7710(payable(proxy)).delegationNonce(), 2);
        _receipt(_ordinary(), true);
        _assertState(4);
    }

    function testRemovalCannotContinueWithAnotherDelegation() public {
        AccountModular.Transport[] memory configs = new AccountModular.Transport[](1);
        configs[0] = _delegation();
        _installInitial(configs);
        Account7710 manager = Account7710(payable(proxy));
        bytes[] memory contexts = new bytes[](2);
        bytes32[] memory modes = new bytes32[](2);
        bytes[] memory executions = new bytes[](2);
        executions[0] = abi.encodePacked(proxy, uint256(0), _single(1, _remove(delegation)));
        bytes32 digest = manager.delegationHash(address(this), modes[0], executions[0], DEADLINE, 0, "");
        contexts[0] = abi.encodePacked(DEADLINE, uint256(0), _sig(OWNER_KEY, digest));
        // The route must be checked before even parsing the second context.
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        manager.redeemDelegations(contexts, modes, executions);
        _assertState(1);
        assertEq(router.transportFor(Account7710.redeemDelegations.selector), delegation);
        assertEq(manager.delegationNonce(), 0);
        _redeem(modes[0], executions[0], 0);
        _assertState(2);
        assertEq(router.transportFor(Account7710.redeemDelegations.selector), address(0));
    }

    function testSignedFirstUseBindsAllRoutesAndFailedInstallRollsBackDeployment() public {
        AccountModular.Transport[] memory configs = new AccountModular.Transport[](2);
        configs[0] = _aa();
        configs[1] = _frames();
        bytes memory sig = _approval(address(this), implementation, _setup(configs));
        configs[1].executor = owner;
        bytes memory forged = _setup(configs);
        Signer memory initial = _ecdsa(owner);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrate(initial, implementation, forged, sig);
        assertEq(proxy.code.length, 0);
        configs[1] = configs[0];
        bytes memory duplicate = _setup(configs);
        sig = _approval(address(this), implementation, duplicate);
        vm.expectRevert(AccountModular.InvalidTransport.selector);
        issuer.createAndMigrate(initial, implementation, duplicate, sig);
        assertEq(proxy.code.length, 0);
        configs[1] = _frames();
        _installInitial(configs);
        _assertState(1);
    }

    function testModularDeploymentThroughFrames() public {
        AccountModular.Transport[] memory configs = new AccountModular.Transport[](1);
        configs[0] = _frames();
        bytes memory setup = _setup(configs);
        bytes memory approval = _approval(address(adapterFrames), implementation, setup);
        bytes memory deploy =
            abi.encodeCall(FactoryAdapter.createAccount, (_ecdsa(owner), implementation, setup, approval));
        Request memory req = _request(deploy, _mark(), OWNER_KEY);
        req.authority = keccak256(abi.encode(implementation, uint256(1), _ecdsa(owner)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, _frameHash(req));
        req.proof = abi.encodePacked(v - 27, r, s);
        (bool success,) = this.processFrame(req);
        assertTrue(success);
        _assertState(1);
        assertEq(marker.hits(), 1);
        assertEq(router.transportFor(IAccount.validateUserOp.selector), address(0));
    }

    function testOptInFromExistingAccountThenReturnToFixedImplementation() public {
        _direct(address(only4337));
        _receipt(_update(_single(1, _code(implementation, "")), "", OWNER_KEY), true);
        _assertState(2);
        _manage(_install(_aa()));
        _receipt(_ordinary(), true);
        _assertState(3);
        _receipt(_update(_single(3, _code(address(dual), "")), _mark(), OWNER_KEY), true);
        assertEq(_target(), address(dual));
        assertEq(account.updateNonce(), 4);
        assertEq(marker.hits(), 2);
    }
}
