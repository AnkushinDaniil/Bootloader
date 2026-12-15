// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Signer} from "../src/Signer.sol";
import {BootSetup} from "./BootSetup.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {BootloaderCalls} from "../src/BootloaderCalls.sol";

contract IdentityTest is BootSetup {
    function _canonical() private returns (BootloaderFactory f) {
        // Standard deterministic deployment proxy, matching script/Deploy.s.sol.
        vm.etch(
            CREATE2_FACTORY,
            hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
        );
        bytes memory init = vm.getCode("BootloaderFactory.sol:BootloaderFactory");
        assertEq(keccak256(init), 0xe419430feef30b68c10f5dd12bb5840f1940819d908ce828e2101a4d7a758eb2);
        (bool ok, bytes memory out) = CREATE2_FACTORY.call(bytes.concat(bytes32(0), init));
        assertTrue(ok);
        f = BootloaderFactory(address(bytes20(out)));
        assertEq(address(f), 0x5cEbd9b2a0f0888b571962D09cF69933dDaB509F);
        assertEq(address(f.implementation()), 0x076B1Dc02551340BdA88C9F39a8e40EC8aEB8Fa0);
        assertEq(address(f.implementation().ecdsaVerifier()), 0xe9C88Dc3A0A4867a2c554fD887222935EaE32F90);
        assertEq(address(f.implementation().oneTime()), 0x2e9cbd29abe91553B722f1419E9105EB07C61C98);
        assertEq(address(f.implementation().leanSphincsVerifier()), 0x6b2d75503CE9eFFD23ae138264ae6432FAB0EA75);
        Signer[] memory pq = new Signer[](1);
        pq[0] = Signer(
            f.implementation().leanSphincsVerifier(),
            hex"111111111111111111111111111111111111111111111111111111111111111111111111"
        );
        assertEq(f.getAddress(pq), 0x2C44ba90F2392eb08400f91A05E4eC36E5BfCBE4);
    }

    function testSameIdentityIndependentAuthorities() public {
        uint256 beforeDeploy = vm.snapshotState();
        vm.chainId(1);
        deployer = _canonical();
        boot = deployer.implementation();
        nativeEcdsa = boot.ecdsaVerifier();
        leanHandoff = _leanDestination();
        Signer[] memory initial = _list(alice);
        address predicted = deployer.getAddress(initial);
        account = Bootloader(payable(_deployBoot(initial)));
        assertEq(address(account), predicted);
        vm.deal(predicted, 1 ether);
        _handle(
            _operation(
                BootloaderCalls.pair(0, _proven(bob, bobKey), address(leanHandoff), _leanInit()), false, aliceKey
            )
        );
        _assertMapped(predicted, _list(bob));
        assertEq(deployer.getAddress(initial), predicted);

        assertTrue(vm.revertToState(beforeDeploy));
        vm.chainId(424242);
        vm.etch(address(entryPoint.senderCreator()), "");
        vm.etch(address(entryPoint), "");
        BootloaderFactory other = _canonical();
        assertEq(predicted.code.length, 0);
        assertEq(other.getAddress(initial), predicted);
        vm.prank(address(0xaa));
        assertEq(other.createAccount(initial), predicted);
        _assertNative(predicted, initial);
        assertEq(Bootloader(payable(predicted)).updateNonce(), 0);
    }
}
