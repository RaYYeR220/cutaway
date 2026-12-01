// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// AUDIT F1 (High). One live key could lock the owner out of every action that needs every group:
//   (a) cancelPolicy accepted ANY single live key, an unbounded veto on every policy change;
//   (b) one nonce served every action and a zero-amount withdrawal was never "above the limit", so a
//       single key invalidated any in-flight every-group signature for free.
// Fix: a normal change is cancelled only by every live group, and each signed text carries its own
// id instead of a shared nonce, so an action uses up only its own id.

import {AuditBase} from "./AuditBase.sol";
import {CutawayVault} from "../../src/CutawayVault.sol";

contract AuditF1SingleKeyLockoutTest is AuditBase {
    CutawayVault internal vault;

    function setUp() public override {
        super.setUp();
        vault = _createVault(_defaultPolicy(), "audit-f1");
        vm.deal(address(vault), 10 ether); // daily limit for QOR is 1 ether
    }

    /// (a) The owner drops the forged lattice key; the forger's cancel no longer works.
    function test_BUG_F1a_mainKeyAloneVetoesVoluntaryCutAwayForever() public {
        CutawayVault.Policy memory p = _reserveOnlyPolicy();
        for (uint256 round; round < 5 && vault.modules().length == 3; ++round) {
            _ownerProposes(vault, p);
            assertFalse(_thiefCancels(vault), "F1a: one key cancelled a change every group signed");
            vm.warp(block.timestamp + 1 days);
            try vault.applyPolicy(p) {} catch {}
        }
        assertEq(vault.modules().length, 2, "F1a: owner could never drop the forged MAIN key");
    }

    /// (b) With today's limit spent, the thief's own withdrawals (zero-amount included) leave the
    ///     owner's fully signed rescue intact.
    function test_BUG_F1b_zeroAmountWithdrawBurnsNonceAndKillsRescue() public {
        assertTrue(_thiefTakes(vault, 1 ether));
        assertEq(vault.remainingToday(address(0)), 0, "limit exhausted");

        uint64 d = _dl();
        bytes32 rescueId = _id();
        bytes memory m = vault.withdrawMessage(address(0), ownerNewHome, 9 ether, rescueId, d);
        bytes[] memory rescue = _sigs(_signMain(m), "", _signReserve128(m)); // MAIN + RESERVE: fully authorised

        assertTrue(_thiefTakes(vault, 0), "zero-amount single-key withdrawal of a listed asset");
        assertFalse(_thiefTakes(vault, 1), "nothing left today for one key");

        try vault.withdraw(address(0), ownerNewHome, 9 ether, d, rescueId, rescue) {} catch {}
        assertEq(ownerNewHome.balance, 9 ether, "F1b: fully-signed rescue invalidated by a free single-key action");
    }

    /// (a)+(b) over ten days: the forger takes the limit every day and acts before every rescue and
    /// every key-drop. The owner still gets the rest out and the MAIN key dropped.
    function test_BUG_F1c_frontRunningForgerDrainsWholeVault() public {
        CutawayVault.Policy memory dropMain = _reserveOnlyPolicy();
        for (uint256 day; day < 10; ++day) {
            _thiefTakes(vault, 1 ether);

            // owner signs a rescue of everything left ...
            uint256 left = address(vault).balance;
            if (left > 0) {
                uint64 d = _dl();
                bytes32 id = _id();
                bytes memory m = vault.withdrawMessage(address(0), ownerNewHome, left, id, d);
                bytes[] memory rescue = _sigs(_signMain(m), "", _signReserve128(m));
                _thiefTakes(vault, 0); // ... and the forger lands first
                try vault.withdraw(address(0), ownerNewHome, left, d, id, rescue) {} catch {}
            }
            // owner also cuts the MAIN key away; the forger tries to cancel
            if (vault.modules().length == 3 && vault.pendingPolicyHash() == bytes32(0)) {
                _ownerProposes(vault, dropMain);
                _thiefCancels(vault);
            }

            vm.warp(block.timestamp + 1 days);
            try vault.applyPolicy(dropMain) {} catch {}
        }
        emit log_named_uint("thief took (wei)", thief.balance);
        emit log_named_uint("owner rescued (wei)", ownerNewHome.balance);
        assertEq(ownerNewHome.balance, 9 ether, "F1c: owner never got anything out; forger took the whole vault");
        assertEq(thief.balance, 1 ether);
        assertEq(vault.modules().length, 2);
    }
}
