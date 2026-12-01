// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// AUDIT F5 (Info). applyPolicy is permissionless and did not re-check the registry. If every key of the
// queued policy was cut away during the delay, anyone could apply it at eta and freeze the vault for
// good, even though the CURRENT policy still had a live group. Fix: applyPolicy refuses (Frozen) while
// no key of the new policy is live.

import {AuditBase} from "./AuditBase.sol";
import {CutawayVault} from "../../src/CutawayVault.sol";

contract AuditF5ApplyPolicyTest is AuditBase {
    CutawayVault internal vault;
    address internal griefer = makeAddr("griefer");

    function setUp() public override {
        super.setUp();
        vault = _createVault(_defaultPolicy(), "audit-f5");
        vm.deal(address(vault), 10 ether);
    }

    function test_BUG_F5_permissionlessApplyInstallsAFrozenPolicy() public {
        // Owner queues "EVM reserve only" (drop MAIN and the Native 256s key, e.g. the bridge is flaky).
        CutawayVault.Policy memory p = _defaultPolicy();
        CutawayVault.Module[] memory one = new CutawayVault.Module[](1);
        one[0] = p.modules[2]; // SLH-DSA-SHA2-128s
        p.modules = one;
        _ownerProposes(vault, p);

        // During the delay SLH-DSA-SHA2-128s is publicly broken. The current policy is still fine.
        _breakSlh128(address(1));
        assertEq(vault.mode(), 0, "current policy: MAIN + SHA2-256s still live");

        vm.warp(block.timestamp + 1 days);
        vm.prank(griefer);
        vm.expectRevert(CutawayVault.Frozen.selector);
        vault.applyPolicy(p); // anyone, first block after eta

        assertTrue(vault.mode() != 3, "F5: applyPolicy installed a policy with no live key; vault frozen forever");
    }
}
