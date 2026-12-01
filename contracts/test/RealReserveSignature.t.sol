// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {CutawayBase} from "./utils/CutawayBase.sol";
import {SlhVectors, SlhCase} from "./slh/SlhVectors.sol";
import {SlhDsaSha2_128sFamily} from "../src/families/SlhDsaSha2_128sFamily.sol";
import {BreakRegistry} from "../src/BreakRegistry.sol";

/// @notice The EVM reserve family with real FIPS 205 signatures (noble vectors), not toy ones.
contract RealReserveSignatureTest is CutawayBase, SlhVectors {
    SlhDsaSha2_128sFamily internal real;

    function setUp() public override {
        super.setUp();
        real = new SlhDsaSha2_128sFamily();
    }

    function test_realSignaturesVerifyThroughTheFamily() public view {
        SlhCase[] memory cases = _nobleCases();
        uint256 checked;
        for (uint256 i; i < cases.length; ++i) {
            if (_isInternal(cases[i]) || cases[i].context.length != 0) continue;
            assertTrue(real.verify(cases[i].pk, cases[i].message, cases[i].sig), cases[i].label);
            ++checked;
        }
        assertGt(checked, 0);
    }

    function test_realSignatureFailsForOtherMessage() public view {
        SlhCase memory c = _nobleCases()[0];
        assertFalse(real.verify(c.pk, abi.encodePacked(c.message, "x"), c.sig));
    }

    function test_familyMetadata() public view {
        assertEq(real.algorithm(), keccak256("SLH-DSA-SHA2-128s"));
        assertEq(real.assumption(), "hash");
    }

    function test_canaryWithRealVerifierRejectsHonestSignatureOfOtherKey() public {
        BreakRegistry.CanarySpec[] memory specs = new BreakRegistry.CanarySpec[](1);
        specs[0] = BreakRegistry.CanarySpec(real, _bytes("Cutaway canary v1 | SLH-DSA-SHA2-128s", 32), "test");
        BreakRegistry r = new BreakRegistry(specs, false, "");
        SlhCase memory c = _nobleCases()[0];
        bytes32 alg = real.ALGORITHM();
        vm.expectRevert(BreakRegistry.InvalidProof.selector);
        r.claim(alg, address(1), c.sig);
    }
}
