// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {CutawayBase} from "./utils/CutawayBase.sol";
import {CutawayVault} from "../src/CutawayVault.sol";
import {BreakRegistry} from "../src/BreakRegistry.sol";
import {ToySig} from "./utils/Mocks.sol";
import {Test} from "forge-std/Test.sol";

/// @dev An attacker who can sign with the owner's ML-DSA-87 key (and anything classical), but not
///      with the hash-based reserve keys, acting in any order over many days.
contract AttackerHandler is Test {
    CutawayVault public vault;
    BreakRegistry public registry;
    bytes public ownerMlPk;
    bytes public canaryMl;
    bytes32 public algMl;
    address public attacker = address(0xBAD);

    uint256 public takenAfterBreak;
    uint256 public maxTakenInOneDay;
    mapping(uint256 => uint256) public takenOnDay;

    constructor(CutawayVault v, BreakRegistry r, bytes memory pk, bytes memory canary, bytes32 alg) {
        vault = v;
        registry = r;
        ownerMlPk = pk;
        canaryMl = canary;
        algMl = alg;
    }

    function withdraw(uint256 amount) external {
        address asset = address(0);
        amount = bound(amount, 0, address(vault).balance);
        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes memory m = vault.withdrawMessage(asset, attacker, amount, vault.nonce(), dl);
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = ToySig.mlDsa(ownerMlPk, bytes.concat("qorechain-msg-v1|qorechain-diana|", m));
        uint256 before = attacker.balance;
        try vault.withdraw(asset, attacker, amount, dl, sigs) {} catch {}
        uint256 got = attacker.balance - before;
        uint256 day = block.timestamp / 1 days;
        takenOnDay[day] += got;
        if (takenOnDay[day] > maxTakenInOneDay) maxTakenInOneDay = takenOnDay[day];
        if (registry.isBroken(algMl)) takenAfterBreak += got;
    }

    function wait(uint256 secs) external {
        vm.warp(block.timestamp + bound(secs, 1, 3 days));
    }

    function proveBreak() external {
        if (registry.isBroken(algMl)) return;
        bytes memory m = registry.claimMessage(algMl, address(this));
        registry.claim(algMl, address(this), ToySig.mlDsa(canaryMl, m));
    }
}

contract AttackerInvariantTest is CutawayBase {
    CutawayVault internal vault;
    AttackerHandler internal handler;

    function setUp() public override {
        super.setUp();
        vault = _createVault(_defaultPolicy(), "inv");
        vm.deal(address(vault), 50 ether);
        handler = new AttackerHandler(vault, registry, ownerMlPk, canaryMl, ALG_ML);
        targetContract(address(handler));
    }

    /// Holding only the lattice key, an attacker never takes more than the daily limit in a day.
    function invariant_lossBoundedByDailyLimit() public view {
        assertLe(handler.maxTakenInOneDay(), 1 ether);
    }

    /// Once the break is proven, the lattice key moves nothing at all.
    function invariant_nothingMovesAfterProvenBreak() public view {
        assertEq(handler.takenAfterBreak(), 0);
    }

    /// Money is conserved: whatever left the vault went to the attacker.
    function invariant_conservation() public view {
        assertEq(address(vault).balance + handler.attacker().balance, 50 ether);
    }
}
