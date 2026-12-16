// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC7579Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {TransportConfigs} from "../src/examples/TransportConfigs.sol";
import {Transport} from "../src/examples/transports/Transport.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";
import {DelegationSetup, IMetaMask} from "./helpers/DelegationSetup.sol";

contract Transport1271Test is AccountSetup, DelegationSetup {
    bytes4 constant MAGIC = 0x1626ba7e;
    bytes4 constant INVALID = 0xffffffff;
    address module1271;

    function setUp() public override {
        _base();
        module1271 = _deploy("Transport1271.sol:Transport1271", "");
        _setup7710();
    }

    function _digest(address caller, bytes32 hash) private view returns (bytes32) {
        return _digestFor(proxy, caller, hash);
    }

    function _digestFor(address wallet, address caller, bytes32 hash) private view returns (bytes32) {
        return _typed(
            wallet,
            keccak256(
                abi.encode(
                    keccak256("AccountSignature(bytes32 state,address caller,bytes32 hash)"),
                    account.authorityHash(),
                    caller,
                    hash
                )
            )
        );
    }

    function testOptInStaticCheckBindsCallerAccountChainAndAuthority() public {
        assertEq(module1271, 0x3682DD728BDE19BCC8016a7b9C5087Cfb13FBFbB);
        _direct();
        assertEq(account.transportFor(MAGIC), address(0));
        vm.expectRevert(abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, MAGIC));
        IERC1271(proxy).isValidSignature(bytes32(0), "");
        _manage(_install(TransportConfigs.erc1271(module1271)));
        assertEq(account.transportFor(MAGIC), module1271);
        assertEq(account.transport(module1271).executor, address(0));
        bytes32 hash = keccak256("request");
        bytes32 state = account.authorityHash();
        bytes32 digest = _digest(address(this), hash);
        bytes memory sig = _sig(OWNER_KEY, digest);
        IERC1271 wallet = IERC1271(proxy);
        assertEq(wallet.isValidSignature(hash, sig), MAGIC);
        assertEq(wallet.isValidSignature(hash, sig), MAGIC);
        assertEq(account.authorityHash(), state);
        assertEq(account.updateNonce(), 2);
        assertEq(wallet.isValidSignature(hash, _sig(OTHER_KEY, digest)), INVALID);
        assertEq(wallet.isValidSignature(hash, _sig(OWNER_KEY, _digestFor(other, address(this), hash))), INVALID);
        assertEq(wallet.isValidSignature(hash, _sig(OWNER_KEY, hash)), INVALID);
        assertEq(wallet.isValidSignature(hash, _raw(OWNER_KEY, digest)), INVALID);
        assertEq(wallet.isValidSignature(hash, bytes.concat(sig, sig)), INVALID);
        assertEq(wallet.isValidSignature(bytes32(0), sig), INVALID);
        vm.prank(other);
        assertEq(wallet.isValidSignature(hash, sig), INVALID);
        uint256 original = block.chainid;
        vm.chainId(original + 1);
        assertEq(wallet.isValidSignature(hash, sig), INVALID);
        vm.chainId(original);
        vm.expectRevert(Transport.Unauthorized.selector);
        IERC1271(module1271).isValidSignature(hash, sig);
        _manage(_remove(module1271));
        assertEq(account.transportFor(MAGIC), address(0));
        _manage(_install(TransportConfigs.erc1271(module1271)));
        assertEq(wallet.isValidSignature(hash, sig), INVALID);
        assertEq(wallet.isValidSignature(hash, _sig(OWNER_KEY, _digest(address(this), hash))), MAGIC);
    }

    function _installMetaMask() private {
        _deployManager();
        _deployEnforcers();
        _direct(TransportConfigs.erc1271(module1271), TransportConfigs.erc7710(module7710, address(MM)));
        assertEq(account.executorFor(address(MM)), module7710);
        assertEq(account.transportFor(IERC7579Execution.executeFromExecutor.selector), module7710);
        assertEq(account.executorFor(module1271), address(0));
    }

    function _grant(bytes memory action) private view returns (IMetaMask.Delegation memory grant) {
        grant = _exactGrant(proxy, other, EXACT, action);
        grant.signature = _sig(OWNER_KEY, _typed(proxy, _delegationMessage(grant)));
    }

    function _redeem(IMetaMask.Delegation memory grant, bytes memory execution) private {
        vm.prank(other);
        Address.functionCall(address(MM), _redemption(_context(grant), 0, execution));
    }

    function testMetaMaskRedeemsOneExactExecutionThroughExternalManager() public {
        _installMetaMask();
        bytes memory data = abi.encodePacked(address(marker), uint256(0), abi.encodeCall(marker.mark, ()));
        IMetaMask.Delegation memory grant = _grant(data);
        vm.expectRevert(bytes("ExactExecutionEnforcer:invalid-execution"));
        _redeem(grant, abi.encodePacked(address(marker), uint256(0), abi.encodeCall(marker.fail, ())));
        vm.expectCall(proxy, abi.encodeCall(IERC7579Execution.executeFromExecutor, (bytes32(0), data)), 1);
        _redeem(grant, data);
        assertEq(marker.lastCaller(), proxy);
        assertEq(marker.hits(), 1);
        vm.expectRevert(bytes("LimitedCallsEnforcer:limit-exceeded"));
        _redeem(grant, data);
        assertEq(marker.hits(), 1);
        assertEq(account.updateNonce(), 1);
    }

    function testMetaMaskRejectsTamperingAndStaleApprovalAfterSignerRoundTrip() public {
        _installMetaMask();
        bytes memory data = abi.encodePacked(address(marker), uint256(0), abi.encodeCall(marker.mark, ()));
        IMetaMask.Delegation memory grant = _grant(data);
        grant.salt++;
        vm.expectRevert(IMetaMask.InvalidERC1271Signature.selector);
        _redeem(grant, data);
        grant.salt--;
        _signed(_single(1, _proven(other, OTHER_KEY)), OWNER_KEY);
        _signed(_single(2, _proven(owner, OWNER_KEY)), OTHER_KEY);
        vm.expectRevert(IMetaMask.InvalidERC1271Signature.selector);
        _redeem(grant, data);
        assertEq(marker.hits(), 0);
        _redeem(_grant(data), data);
        assertEq(marker.hits(), 1);
    }
}
