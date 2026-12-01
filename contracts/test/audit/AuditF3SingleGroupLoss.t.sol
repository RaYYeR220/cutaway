// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// AUDIT F3 (Low). Losing ONE group (QoreX key or the reserve sheet) used to be unrecoverable for
// everything above the limit: every unlisted asset needs every group, and the policy could only change
// with every group. Fix: a recovery path. One live key queues a new policy that waits the longer
// recovery delay; a live key of the other group can cancel it in that time.

import {AuditBase} from "./AuditBase.sol";
import {TestToken} from "../utils/CutawayBase.sol";
import {CutawayVault} from "../../src/CutawayVault.sol";

contract AuditF3SingleGroupLossTest is AuditBase {
    CutawayVault internal vault;
    TestToken internal unlisted;

    function setUp() public override {
        super.setUp();
        vault = _createVault(_defaultPolicy(), "audit-f3");
        vm.deal(address(vault), 10 ether);
        unlisted = new TestToken();
        unlisted.mint(address(vault), 1_000e6); // not in the limit list
    }

    /// Queues `p` as a recovery signed by MAIN alone or by the reserve alone.
    function _recover(CutawayVault.Policy memory p, bool byMain) internal {
        uint64 d = _dl();
        bytes32 id = _id();
        bytes memory m = vault.recoveryMessage(vault.policyHash(p), id, d);
        bytes[] memory newSigs = _newSigs(p, m);
        bytes[] memory sigs = byMain ? _sigs(_signMain(m), "", "") : _sigs("", _signReserve256(m), _signReserve128(m));
        vault.proposeRecovery(p, d, id, sigs, newSigs);
    }

    /// QoreX key lost (device gone): the owner can only sign with the reserve sheet.
    function test_BUG_F3_lostQorexKeyLocksUnlistedTokenAndPolicyForever() public {
        // Repair: drop the lost MAIN key and list the token, through recovery.
        CutawayVault.Policy memory p = _reserveOnlyPolicy();
        p.assets[1] = address(unlisted);
        _recover(p, false);
        vm.warp(block.timestamp + vault.recoveryDelay());
        try vault.applyPolicy(p) {} catch {}

        // The reserve is now the only group: it moves everything.
        uint64 d = _dl();
        bytes32 id = _id();
        bytes memory m = vault.withdrawMessage(address(unlisted), ownerNewHome, 1_000e6, id, d);
        bytes[] memory s = new bytes[](vault.modules().length);
        s[s.length - 1] = _signReserve128(m);
        try vault.withdraw(address(unlisted), ownerNewHome, 1_000e6, d, id, s) {} catch {}

        assertGt(unlisted.balanceOf(ownerNewHome), 0, "F3: unlisted token locked forever, policy cannot be repaired");
    }

    /// Mirror case: the reserve sheet is lost. MAIN queues a recovery with a fresh reserve sheet.
    function test_BUG_F3b_lostReserveSheetLocksUnlistedTokenForever() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        CutawayVault.Module[] memory mods = new CutawayVault.Module[](2);
        mods[0] = p.modules[0];
        mods[1] = CutawayVault.Module(slh128, CutawayVault.Group.RESERVE, _bytes("new reserve sheet", 32));
        p.modules = mods;
        p.assets[1] = address(unlisted);
        _recover(p, true);
        vm.warp(block.timestamp + vault.recoveryDelay());
        try vault.applyPolicy(p) {} catch {}

        uint64 d = _dl();
        bytes32 id = _id();
        bytes memory m = vault.withdrawMessage(address(unlisted), ownerNewHome, 1_000e6, id, d);
        bytes[] memory s = new bytes[](vault.modules().length);
        s[0] = _signMain(m);
        if (s.length == 2) s[1] = _signFor(mods[1], m);
        try vault.withdraw(address(unlisted), ownerNewHome, 1_000e6, d, id, s) {} catch {}
        assertGt(unlisted.balanceOf(ownerNewHome), 0, "F3b: owner with only MAIN can never move an unlisted token");
    }
}
