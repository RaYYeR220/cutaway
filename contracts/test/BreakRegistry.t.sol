// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {CutawayBase} from "./utils/CutawayBase.sol";
import {ToySig} from "./utils/Mocks.sol";
import {BreakRegistry} from "../src/BreakRegistry.sol";

contract Rejecter {
    receive() external payable {
        revert("no");
    }
}

contract BreakRegistryTest is CutawayBase {
    address internal cryptanalyst = makeAddr("cryptanalyst");

    function test_lists_every_canary() public view {
        bytes32[] memory algs = registry.algorithms();
        assertEq(algs.length, 4);
        assertEq(algs[0], ALG_ML);
        BreakRegistry.Canary memory c = registry.canary(ALG_ML);
        assertEq(c.label, "ML-DSA-87");
        assertEq(c.assumption, "lattice");
        assertEq(c.key.length, 2592);
        assertFalse(registry.isBroken(ALG_ML));
    }

    function test_claimMessageNamesAlgorithmRegistryAndClaimant() public view {
        string memory expected = string.concat(
            "Cutaway proof of break\nalgorithm: ML-DSA-87\nregistry: ",
            vm.toLowercase(vm.toString(address(registry))),
            "\nchain: ",
            vm.toString(block.chainid),
            "\nclaimant: ",
            vm.toLowercase(vm.toString(cryptanalyst))
        );
        assertEq(string(registry.claimMessage(ALG_ML, cryptanalyst)), expected);
    }

    function test_validForgeryBreaksAlgorithmAndPaysBounty() public {
        vm.deal(address(this), 3 ether);
        registry.fund{value: 3 ether}(ALG_ML);
        vm.roll(1234);
        _breakLattice(cryptanalyst);
        assertTrue(registry.isBroken(ALG_ML));
        (uint64 blk,) = registry.brokenAt(ALG_ML);
        assertEq(blk, 1234);
        assertEq(cryptanalyst.balance, 3 ether);
        BreakRegistry.Canary memory c = registry.canary(ALG_ML);
        assertEq(c.claimant, cryptanalyst);
        assertEq(c.bounty, 0);
        assertTrue(c.mirrored);
    }

    function test_mirrorWritesNativeReceipt() public {
        uint256 before = bridge.callCount();
        _breakLattice(cryptanalyst);
        assertEq(bridge.callCount(), before + 1);
        assertEq(bridge.targets(before), RECEIPTS);
        assertEq(
            string(bridge.payloads(before)),
            string.concat('{"record":{"note":"cutaway: ML-DSA-87 broken at block ', vm.toString(block.number), '"}}')
        );
    }

    function test_breakStandsEvenIfNativeLaneRefuses() public {
        bridge.setRefuseAll(true);
        _breakLattice(cryptanalyst);
        assertTrue(registry.isBroken(ALG_ML));
        assertFalse(registry.canary(ALG_ML).mirrored);
    }

    function test_invalidProofReverts() public {
        bytes memory m = registry.claimMessage(ALG_ML, cryptanalyst);
        bytes memory sig = ToySig.mlDsa(_bytes("other key", 2592), m);
        vm.expectRevert(BreakRegistry.InvalidProof.selector);
        registry.claim(ALG_ML, cryptanalyst, sig);
    }

    function test_proofIsBoundToClaimant() public {
        bytes memory m = registry.claimMessage(ALG_ML, cryptanalyst);
        bytes memory sig = ToySig.mlDsa(canaryMl, m);
        address frontRunner = makeAddr("front-runner");
        vm.expectRevert(BreakRegistry.InvalidProof.selector);
        registry.claim(ALG_ML, frontRunner, sig);
    }

    function test_cannotBreakTwice() public {
        _breakLattice(cryptanalyst);
        bytes memory m = registry.claimMessage(ALG_ML, cryptanalyst);
        bytes memory sig = ToySig.mlDsa(canaryMl, m);
        vm.expectRevert(abi.encodeWithSelector(BreakRegistry.AlreadyBroken.selector, ALG_ML));
        registry.claim(ALG_ML, cryptanalyst, sig);
    }

    function test_cannotFundDeadCanary() public {
        _breakLattice(cryptanalyst);
        vm.deal(address(this), 1 ether);
        vm.expectRevert(abi.encodeWithSelector(BreakRegistry.AlreadyBroken.selector, ALG_ML));
        registry.fund{value: 1 ether}(ALG_ML);
    }

    function test_unknownAlgorithm() public {
        bytes32 alg = keccak256("FN-DSA-1024");
        vm.expectRevert(abi.encodeWithSelector(BreakRegistry.UnknownAlgorithm.selector, alg));
        registry.claim(alg, cryptanalyst, "");
        assertFalse(registry.isBroken(alg));
    }

    function test_curveCanaryUsesEcdsa() public {
        _breakCurve(cryptanalyst);
        assertTrue(registry.isBroken(ALG_SECP));
        assertFalse(registry.isBroken(ALG_ML));
    }

    function test_hashCanaryOnNativeLane() public {
        _breakSlh256(cryptanalyst);
        assertTrue(registry.isBroken(ALG_SLH256));
        assertFalse(registry.isBroken(ALG_SLH128));
    }

    function test_unpaidBountyCanBePulled() public {
        Rejecter r = new Rejecter();
        vm.deal(address(this), 1 ether);
        registry.fund{value: 1 ether}(ALG_ML);
        _breakLattice(address(r));
        assertEq(registry.unpaidBounty(address(r)), 1 ether);
    }

    function test_duplicateAlgorithmRejected() public {
        BreakRegistry.CanarySpec[] memory specs = new BreakRegistry.CanarySpec[](2);
        specs[0] = BreakRegistry.CanarySpec(mlRaw, canaryMl, "a");
        specs[1] = BreakRegistry.CanarySpec(mlAccount, abi.encodePacked(owner), "b");
        vm.expectRevert(abi.encodeWithSelector(BreakRegistry.DuplicateAlgorithm.selector, ALG_ML));
        new BreakRegistry(specs, false, "");
    }

    function testFuzz_randomProofNeverBreaks(bytes calldata proof) public {
        vm.expectRevert(BreakRegistry.InvalidProof.selector);
        registry.claim(ALG_ML, cryptanalyst, proof);
    }
}
