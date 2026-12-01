// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// AUDIT F9 (Info). The daily limit runs by UTC calendar day, not by a rolling 24-hour window: one key
// can take the limit just before midnight and again just after. This is now the documented behaviour
// (CutawayVault.remainingToday); the test pins it, so a change to the window is a deliberate one.

import {AuditBase} from "./AuditBase.sol";
import {CutawayVault} from "../../src/CutawayVault.sol";

contract AuditF9DayBoundaryTest is AuditBase {
    function test_F9_limitRunsByUtcCalendarDay() public {
        CutawayVault vault = _createVault(_defaultPolicy(), "audit-f9");
        vm.deal(address(vault), 10 ether);
        vm.warp((block.timestamp / 1 days + 1) * 1 days - 1); // 23:59:59 UTC
        assertTrue(_thiefTakes(vault, 1 ether));
        assertFalse(_thiefTakes(vault, 1), "one key never exceeds the limit within a calendar day");
        vm.warp(block.timestamp + 2); // 00:00:01 UTC
        assertTrue(_thiefTakes(vault, 1 ether), "the limit is available again at 00:00 UTC");
        assertEq(thief.balance, 2 ether);
    }
}
