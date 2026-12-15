// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC7579Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {TransportConfigs} from "../src/examples/TransportConfigs.sol";
import {Transport} from "../src/examples/transports/Transport.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

interface IMetaMask {
    struct Caveat {
        address enforcer;
        bytes terms;
        bytes args;
    }

    struct Delegation {
        address delegate;
        address delegator;
        bytes32 authority;
        Caveat[] caveats;
        uint256 salt;
        bytes signature;
    }

    error InvalidERC1271Signature();
    function getDomainHash() external view returns (bytes32);
    function getDelegationHash(Delegation calldata delegation) external pure returns (bytes32);
    function redeemDelegations(bytes[] calldata permissions, bytes32[] calldata modes, bytes[] calldata executions)
        external;
}

contract Transport1271Test is AccountSetup {
    IMetaMask constant MM = IMetaMask(0xdb9B1e94B5b69Df7e401DDbedE43491141047dB3);
    address constant EXACT = 0x146713078D39eCC1F5338309c28405ccf85Abfbb;
    address constant LIMIT = 0x04658B29F6b82ed55274221a06Fc97D318E25416;
    bytes4 constant MAGIC = 0x1626ba7e;
    bytes4 constant INVALID = 0xffffffff;
    address module1271;

    function setUp() public override {
        _base();
        module1271 = _deploy("Transport1271.sol:Transport1271", "");
        module7710 = _deploy("Transport7710.sol:Transport7710", "");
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
        assertEq(module1271, 0x1CFF1fc230c3fa5E94004891b0c26964D36daEAB);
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

    function _deployPublished(string memory json, string memory field, address expected) private {
        (bool ok, bytes memory result) = CREATE2_FACTORY.call(vm.parseJsonBytes(json, field));
        assertTrue(ok);
        assertEq(address(bytes20(result)), expected);
        assertGt(expected.code.length, 0);
    }

    /// @dev Replay the exact v1.3.0 CREATE2 transactions, including the two upstream caveat enforcers.
    function _installMetaMask() private {
        string memory json = vm.readFile("test/fixtures/MetaMask.json");
        _deployPublished(json, ".DelegationManager", address(MM));
        _deployPublished(json, ".ExactExecutionEnforcer", EXACT);
        _deployPublished(json, ".LimitedCallsEnforcer", LIMIT);
        _direct(TransportConfigs.erc1271(module1271), TransportConfigs.erc7710(module7710, address(MM)));
        assertEq(account.executorFor(address(MM)), module7710);
        assertEq(account.transportFor(IERC7579Execution.executeFromExecutor.selector), module7710);
        assertEq(account.executorFor(module1271), address(0));
    }

    function _grant(bytes memory action) private view returns (IMetaMask.Delegation[] memory chain) {
        IMetaMask.Caveat[] memory caveats = new IMetaMask.Caveat[](2);
        caveats[0] = IMetaMask.Caveat(EXACT, action, "");
        caveats[1] = IMetaMask.Caveat(LIMIT, abi.encode(uint256(1)), "");
        chain = new IMetaMask.Delegation[](1);
        chain[0] = IMetaMask.Delegation(other, proxy, bytes32(type(uint256).max), caveats, 42, "");
        bytes32 hash = keccak256(abi.encodePacked(hex"1901", MM.getDomainHash(), MM.getDelegationHash(chain[0])));
        chain[0].signature = _sig(OWNER_KEY, _digest(address(MM), hash));
    }

    function _redeem(IMetaMask.Delegation[] memory chain, bytes memory execution) private {
        bytes[] memory permissions = new bytes[](1);
        permissions[0] = abi.encode(chain);
        bytes32[] memory modes = new bytes32[](1);
        bytes[] memory calls = new bytes[](1);
        calls[0] = execution;
        vm.prank(other);
        MM.redeemDelegations(permissions, modes, calls);
    }

    function testMetaMaskRedeemsOneExactExecutionThroughExternalManager() public {
        _installMetaMask();
        bytes memory data = abi.encodePacked(address(marker), uint256(0), abi.encodeCall(marker.mark, ()));
        IMetaMask.Delegation[] memory chain = _grant(data);
        vm.expectRevert(bytes("ExactExecutionEnforcer:invalid-execution"));
        _redeem(chain, abi.encodePacked(address(marker), uint256(0), abi.encodeCall(marker.fail, ())));
        vm.expectCall(proxy, abi.encodeCall(IERC7579Execution.executeFromExecutor, (bytes32(0), data)), 1);
        _redeem(chain, data);
        assertEq(marker.lastCaller(), proxy);
        assertEq(marker.hits(), 1);
        vm.expectRevert(bytes("LimitedCallsEnforcer:limit-exceeded"));
        _redeem(chain, data);
        assertEq(marker.hits(), 1);
        assertEq(account.updateNonce(), 1);
    }

    function testMetaMaskRejectsTamperingAndStaleApprovalAfterSignerRoundTrip() public {
        _installMetaMask();
        bytes memory data = abi.encodePacked(address(marker), uint256(0), abi.encodeCall(marker.mark, ()));
        IMetaMask.Delegation[] memory chain = _grant(data);
        chain[0].salt++;
        vm.expectRevert(IMetaMask.InvalidERC1271Signature.selector);
        _redeem(chain, data);
        chain[0].salt--;
        _signed(_single(1, _proven(other, OTHER_KEY)), OWNER_KEY);
        _signed(_single(2, _proven(owner, OWNER_KEY)), OTHER_KEY);
        vm.expectRevert(IMetaMask.InvalidERC1271Signature.selector);
        _redeem(chain, data);
        assertEq(marker.hits(), 0);
        _redeem(_grant(data), data);
        assertEq(marker.hits(), 1);
    }
}
