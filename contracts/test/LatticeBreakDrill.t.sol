// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {CutawayBase} from "./utils/CutawayBase.sol";
import {ToySig} from "./utils/Mocks.sol";
import {CutawayVault} from "../src/CutawayVault.sol";
import {QDayVault} from "../src/drill/QDayVault.sol";

/// @notice The comparison behind Cutaway, run locally. Three vaults hold 10 QOR each for the same
///         owner. An attacker can sign with the owner's ML-DSA-87 key (a lattice break, or a leak)
///         and with the owner's classical key.
///
///         A. QDayVault from the QoreChain workshop: one ML-DSA-87 key, no idea a break happened.
///         B. A Cutaway vault with only the ML-DSA-87 key: it learns about the break, but has no reserve.
///         C. A Cutaway vault with the ML-DSA-87 key plus two hash-based reserve keys.
contract LatticeBreakDrillTest is CutawayBase {
    address payable internal attacker = payable(makeAddr("attacker"));
    address payable internal rescue = payable(makeAddr("owner-rescue"));
    uint64 internal deadline;

    QDayVault internal a;
    CutawayVault internal b;
    CutawayVault internal c;

    function setUp() public override {
        super.setUp();
        deadline = uint64(block.timestamp + 1 hours);
        a = new QDayVault(owner);

        CutawayVault.Policy memory mainOnly = _defaultPolicy();
        CutawayVault.Module[] memory m1 = new CutawayVault.Module[](1);
        m1[0] = mainOnly.modules[0];
        mainOnly.modules = m1;
        b = _createVault(mainOnly, "B");
        c = _createVault(_defaultPolicy(), "C");

        vm.deal(address(a), 10 ether);
        vm.deal(address(b), 10 ether);
        vm.deal(address(c), 10 ether);
    }

    function _attackA(uint256 amount) internal returns (bool) {
        bytes memory m = a.withdrawalMessage(attacker, amount, a.nonce());
        bytes memory sig = ToySig.mlDsa(ownerMlPk, m);
        try a.withdraw(attacker, amount, sig) {
            return true;
        } catch {
            return false;
        }
    }

    function _attackCutaway(CutawayVault v, uint256 amount) internal returns (bool) {
        bytes32 id = _id();
        bytes memory m = v.withdrawMessage(address(0), attacker, amount, id, deadline);
        bytes[] memory sigs = new bytes[](v.modules().length);
        sigs[0] = _signMain(m);
        try v.withdraw(address(0), attacker, amount, deadline, id, sigs) {
            return true;
        } catch {
            return false;
        }
    }

    function _drainCutaway(CutawayVault v) internal {
        // Takes everything above the limit first, then the daily allowance, until nothing works.
        _attackCutaway(v, address(v).balance);
        _attackCutaway(v, v.remainingToday(address(0)));
    }

    function test_silentBreak() public {
        // The attacker uses the forged key before anyone proves the break publicly.
        assertTrue(_attackA(10 ether));
        _drainCutaway(b);
        _drainCutaway(c);

        assertEq(address(a).balance, 0, "A: drained");
        assertEq(address(b).balance, 0, "B: one key decides everything, drained");
        assertEq(attacker.balance, 10 ether + 10 ether + 1 ether);
        assertEq(address(c).balance, 9 ether, "C: loses at most the daily limit");
    }

    function test_provenBreak() public {
        // A cryptanalyst claims the public lattice canary first.
        _breakLattice(makeAddr("cryptanalyst"));

        assertTrue(_attackA(10 ether), "A does not know about the break");
        assertFalse(_attackCutaway(b, 1 wei), "B is frozen");
        assertFalse(_attackCutaway(c, 1 wei), "C cut the lattice key away");
        assertEq(b.mode(), 3);
        assertEq(c.mode(), 1);

        // The owner moves C to safety with the hash-based reserve alone.
        bytes32 id = _id();
        bytes memory m = c.withdrawMessage(address(0), rescue, 10 ether, id, deadline);
        bytes[] memory sigs = new bytes[](3);
        sigs[1] = _signReserve256(m);
        c.withdraw(address(0), rescue, 10 ether, deadline, id, sigs);

        assertEq(attacker.balance, 10 ether, "attacker kept only A");
        assertEq(rescue.balance, 10 ether, "owner recovered all of C");
        assertEq(address(b).balance, 10 ether, "B's money is locked for good");
    }

    function test_modeOfAVaultWithoutReserve() public {
        assertEq(b.mode(), 0, "nothing configured is cut away");
        assertEq(c.mode(), 0);
        _breakLattice(makeAddr("cryptanalyst"));
        assertEq(b.mode(), 3);
        assertEq(c.mode(), 1);
    }
}
