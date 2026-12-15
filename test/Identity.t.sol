// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BootSetup} from "./Bootloader.t.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";
import {LeanAccount} from "lean/src/LeanAccount.sol";

contract IdentityTest is BootSetup {
    function _canonical() private returns (BootloaderFactory f) {
        // Standard deterministic deployment proxy, matching script/Deploy.s.sol.
        vm.etch(
            CREATE2_FACTORY,
            hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
        );
        bytes memory init = vm.getCode("BootloaderFactory.sol:BootloaderFactory");
        (bool ok, bytes memory out) = CREATE2_FACTORY.call(bytes.concat(bytes32(0), init));
        assertTrue(ok);
        f = BootloaderFactory(address(bytes20(out)));
        assertEq(address(f), 0xF36C392a077Ad02DF8Dc1869177b69769FD41042);
        assertEq(address(f.implementation()), 0xc5576576921c279C47431724f1F7D1E02c5A932f);
        LeanAccount.Signer[] memory pq = new LeanAccount.Signer[](1);
        pq[0] = _signer(
            f.implementation().leanSphincsVerifier(),
            hex"111111111111111111111111111111111111111111111111111111111111111111111111"
        );
        assertEq(f.getAddress(pq), 0xED04d87F8fcEF36C0d197930b250E6368984913d);
    }

    function testSameIdentityIndependentAuthorities() public {
        uint256 beforeDeploy = vm.snapshotState();
        vm.chainId(1);
        deployer = _canonical();
        ecdsaVerifier = deployer.implementation().ecdsaVerifier();
        LeanAccount.Signer[] memory initial = _list(alice);
        address predicted = deployer.getAddress(initial);
        account = Bootloader(payable(_deployBoot(initial)));
        assertEq(address(account), predicted);
        vm.deal(predicted, 1 ether);
        _handle(_operation(BootloaderCalls.both(0, _list(bob), address(implementation), ""), false, aliceKey));
        _assertSigners(LeanAccount(payable(predicted)), _list(bob));
        assertEq(deployer.getAddress(initial), predicted);

        assertTrue(vm.revertToState(beforeDeploy));
        vm.chainId(424242);
        vm.etch(address(entryPoint.senderCreator()), "");
        vm.etch(address(entryPoint), "");
        BootloaderFactory other = _canonical();
        assertEq(predicted.code.length, 0);
        assertEq(other.getAddress(initial), predicted);
        vm.prank(address(0xaa));
        assertEq(other.deployForFrame(initial), predicted);
        _assertSigners(LeanAccount(payable(predicted)), initial);
        assertEq(Bootloader(payable(predicted)).updateNonce(), 0);
    }
}
