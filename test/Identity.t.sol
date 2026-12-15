// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BootSetup} from "./BootSetup.sol";
import {Destinations} from "../src/Destinations.sol";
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
        (bool created, bytes memory output) =
            CREATE2_FACTORY.call(bytes.concat(bytes32(0), vm.getCode("Destinations.sol:Destinations")));
        assertTrue(created);
        targets = Destinations(address(bytes20(output)));
        assertEq(address(targets), 0x9883E3200DC78d5fe8697545d12d096805D8e9b7);
        bytes memory init = bytes.concat(vm.getCode("BootloaderFactory.sol:BootloaderFactory"), abi.encode(targets));
        assertEq(keccak256(init), 0xf014375a9bcde057dcf91f954c7386717848a3d771ac1929996c521548201626);
        (bool ok, bytes memory out) = CREATE2_FACTORY.call(bytes.concat(bytes32(0), init));
        assertTrue(ok);
        f = BootloaderFactory(address(bytes20(out)));
        assertEq(address(f), 0xe8dAd1666271B6AB05b92Ee058546a99BF79ff80);
        assertEq(address(f.implementation()), 0x4E40940BB2f4c42BBA195fc984C30A259AE41BB9);
        LeanAccount.Signer[] memory pq = new LeanAccount.Signer[](1);
        pq[0] = _signer(
            f.implementation().leanSphincsVerifier(),
            hex"111111111111111111111111111111111111111111111111111111111111111111111111"
        );
        assertEq(f.getAddress(pq), 0x9b074b2a7DEB46bF7d35FD97B99e8Fc98aC4f319);
    }

    function testSameIdentityIndependentAuthorities() public {
        uint256 beforeDeploy = vm.snapshotState();
        vm.chainId(1);
        deployer = _canonical();
        implementation = targets.lean();
        ecdsaVerifier = deployer.implementation().ecdsaVerifier();
        LeanAccount.Signer[] memory initial = _list(alice);
        address predicted = deployer.getAddress(initial);
        account = Bootloader(payable(_deployBoot(initial)));
        assertEq(address(account), predicted);
        vm.deal(predicted, 1 ether);
        _handle(_operation(BootloaderCalls.pair(0, _proven(bob, bobKey), address(implementation), ""), false, aliceKey));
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
