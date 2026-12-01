// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {CutawayBase} from "./utils/CutawayBase.sol";
import {CutawayVault} from "../src/CutawayVault.sol";
import {BreakRegistry} from "../src/BreakRegistry.sol";
import {ISignatureFamily} from "../src/interfaces/ISignatureFamily.sol";
import {ToySig} from "./utils/Mocks.sol";
import {Test} from "forge-std/Test.sol";

/// @dev An attacker who can sign with the owner's ML-DSA-87 key (and anything classical), but not
///      with the hash-based reserve keys, acting in any order over many days. Besides withdrawing,
///      the attacker queues recoveries that hand the vault to the MAIN key alone, tries to cancel
///      and tries to apply. The owner looks at the vault at least every three days and cancels a
///      recovery the reserve did not sign.
contract AttackerHandler is Test {
    CutawayVault public vault;
    BreakRegistry public registry;
    ISignatureFamily public mainFamily;
    bytes public ownerMlPk;
    bytes public ownerMainKey;
    bytes public reserve128Pk;
    bytes public canaryMl;
    bytes32 public algMl;
    address public attacker = address(0xBAD);

    uint256 public takenAfterBreak;
    uint256 public maxTakenInOneDay;
    uint256 public recoveriesQueued;
    mapping(uint256 => uint256) public takenOnDay;
    uint256 private _ids;

    constructor(
        CutawayVault v,
        BreakRegistry r,
        ISignatureFamily mainFamily_,
        bytes memory pk,
        bytes memory mainKey,
        bytes memory reservePk,
        bytes memory canary,
        bytes32 alg
    ) {
        vault = v;
        registry = r;
        mainFamily = mainFamily_;
        ownerMlPk = pk;
        ownerMainKey = mainKey;
        reserve128Pk = reservePk;
        canaryMl = canary;
        algMl = alg;
    }

    function _nextId() internal returns (bytes32) {
        return keccak256(abi.encodePacked("handler", ++_ids));
    }

    function _mainSig(bytes memory m) internal view returns (bytes memory) {
        return bytes.concat(ownerMlPk, ToySig.mlDsa(ownerMlPk, bytes.concat("qorechain-msg-v1|qorechain-diana|", m)));
    }

    /// Everything to the MAIN key, with a limit as large as the vault.
    function hostilePolicy() public view returns (CutawayVault.Policy memory p) {
        p.modules = new CutawayVault.Module[](1);
        p.modules[0] = CutawayVault.Module(mainFamily, CutawayVault.Group.MAIN, ownerMainKey);
        p.assets = new address[](1);
        p.dailyLimits = new uint256[](1);
        p.dailyLimits[0] = 1_000 ether;
        p.recoveryDelay = 1 hours; // the shortest a vault allows
    }

    function withdraw(uint256 amount) external {
        address asset = address(0);
        amount = bound(amount, 0, address(vault).balance);
        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes32 id = _nextId();
        bytes memory m = vault.withdrawMessage(asset, attacker, amount, id, dl);
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = _mainSig(m);
        uint256 before = attacker.balance;
        try vault.withdraw(asset, attacker, amount, dl, id, sigs) {} catch {}
        uint256 got = attacker.balance - before;
        uint256 day = block.timestamp / 1 days;
        takenOnDay[day] += got;
        if (takenOnDay[day] > maxTakenInOneDay) maxTakenInOneDay = takenOnDay[day];
        if (registry.isBroken(algMl)) takenAfterBreak += got;
    }

    function queueRecovery() external {
        CutawayVault.Policy memory p = hostilePolicy();
        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes32 id = _nextId();
        bytes memory m = vault.recoveryMessage(vault.policyHash(p), id, dl);
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = _mainSig(m);
        bytes[] memory newSigs = new bytes[](1);
        newSigs[0] = _mainSig(m);
        try vault.proposeRecovery(p, dl, id, sigs, newSigs) {
            ++recoveriesQueued;
        } catch {}
    }

    function cancel() external {
        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes32 id = _nextId();
        bytes memory m = vault.cancelMessage(vault.pendingPolicyHash(), id, dl);
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = _mainSig(m);
        try vault.cancelPolicy(dl, id, sigs) {} catch {}
    }

    function applyHostile() external {
        try vault.applyPolicy(hostilePolicy()) {} catch {}
    }

    function wait(uint256 secs) external {
        _ownerChecksVault();
        vm.warp(block.timestamp + bound(secs, 1, 3 days));
    }

    function proveBreak() external {
        if (registry.isBroken(algMl)) return;
        bytes memory m = registry.claimMessage(algMl, address(this));
        registry.claim(algMl, address(this), ToySig.mlDsa(canaryMl, m));
    }

    /// The owner cancels, with the reserve, any recovery the reserve did not sign.
    function _ownerChecksVault() internal {
        if (!vault.pendingIsRecovery() || (vault.recoverySigners() & 2) != 0) return;
        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes32 id = _nextId();
        bytes memory m = vault.cancelMessage(vault.pendingPolicyHash(), id, dl);
        bytes[] memory sigs = new bytes[](3);
        sigs[2] = ToySig.slh(reserve128Pk, m, 7856);
        vault.cancelPolicy(dl, id, sigs);
    }
}

contract AttackerInvariantTest is CutawayBase {
    CutawayVault internal vault;
    AttackerHandler internal handler;

    function setUp() public override {
        super.setUp();
        vault = _createVault(_defaultPolicy(), "inv");
        vm.deal(address(vault), 50 ether);
        handler =
            new AttackerHandler(vault, registry, mlAccount, ownerMlPk, ownerMainKey, reserve128Pk, canaryMl, ALG_ML);
        targetContract(address(handler));
    }

    /// The handler's recovery really queues, and the owner's check really cancels it.
    function test_handlerRecoveryIsQueuedAndCancelled() public {
        handler.queueRecovery();
        assertEq(handler.recoveriesQueued(), 1);
        assertTrue(vault.pendingIsRecovery());
        handler.cancel();
        assertTrue(vault.pendingIsRecovery(), "the signing group cannot cancel its own recovery");
        handler.wait(1);
        assertEq(vault.pendingPolicyHash(), bytes32(0));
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

    /// A recovery queued with the stolen key never takes effect while the owner keeps watching.
    function invariant_keysNeverHandedToTheAttacker() public view {
        assertEq(vault.modules().length, 3);
        assertEq(vault.dailyLimit(address(0)), 1 ether);
    }
}
