// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// AUDIT F2 (High). MlDsa87AccountFamily used to verify against whatever key pqcKeyStatus returned for
// the account at that moment. On QoreChain, MsgRotatePQCKey is authorised by the OLD key plus the NEW
// key, so whoever holds the owner's MAIN key (a stolen QoreX wallet, or a forger who also gets the
// envelope through) can rotate the account to a key only they hold, and the vault followed.
// Fix: the MAIN module pins keccak256 of the public key, and verify checks against the pinned key
// only. A rotation on chain changes nothing in the vault.

import {AuditBase} from "./AuditBase.sol";
import {CutawayVault} from "../../src/CutawayVault.sol";

contract AuditF2RotationEvictionTest is AuditBase {
    CutawayVault internal vault;
    bytes internal attackerPk;

    function setUp() public override {
        super.setUp();
        vault = _createVault(_defaultPolicy(), "audit-f2");
        vm.deal(address(vault), 10 ether);
        attackerPk = _bytes("attacker's own ML-DSA-87 key", 2592);
    }

    function test_BUG_F2_mainKeyHolderRotatesAccountAndEvictsOwnerForever() public {
        // One native tx: MsgRotatePQCKey(old = owner's key, new = attacker's key). Registered, algorithm 1,
        // possession proven: exactly what a successful rotation leaves behind.
        keyStatus.set(owner, true, 1, attackerPk, true);
        assertEq(vault.mode(), 0, "vault sees nothing wrong");

        // The attacker's new key moves nothing.
        uint64 d = _dl();
        bytes32 id = _id();
        bytes memory m = vault.withdrawMessage(address(0), thief, 1 ether, id, d);
        try vault.withdraw(address(0), thief, 1 ether, d, id, _sigs(_signMainWith(attackerPk, m), "", "")) {} catch {}
        assertEq(thief.balance, 0, "F2: the rotated-in key signs for the vault");

        // The owner still holds the ORIGINAL account key and the whole reserve group, and evacuates.
        uint256 all = address(vault).balance;
        d = _dl();
        id = _id();
        m = vault.withdrawMessage(address(0), ownerNewHome, all, id, d);
        try vault.withdraw(
            address(0),
            ownerNewHome,
            all,
            d,
            id,
            _sigs(_signMainWith(ownerMlPk, m), _signReserve256(m), _signReserve128(m))
        ) {}
            catch {}

        // Dropping MAIN works too.
        CutawayVault.Policy memory p = _reserveOnlyPolicy();
        d = _dl();
        id = _id();
        m = vault.policyMessage(vault.policyHash(p), id, d);
        bytes[] memory newSigs = _newSigs(p, m);
        try vault.proposePolicy(p, d, id, _sigs(_signMainWith(ownerMlPk, m), "", _signReserve128(m)), newSigs) {}
            catch {}

        assertEq(ownerNewHome.balance, all, "F2: owner evicted from MAIN by a rotation; can never evacuate");
        assertEq(vault.pendingPolicyHash(), vault.policyHash(p), "F2: owner cannot drop the MAIN key after a rotation");
    }
}
