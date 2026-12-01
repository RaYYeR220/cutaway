// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// AUDIT F4 (Low). CutawayFactory.createVault used to accept any family contract and index every module
// key by its bytes alone, so anyone could list a victim's key under a vault the stranger controlled.
// Fix: only the families fixed at deployment are accepted, each key must pass the family's checkKey
// and sign the creation text, and the index is keyed by (family, key).
// AUDIT F10 (Info). Copying a pending createVault from the mempool created the identical vault first
// and made the creator's own transaction revert. Fix: createVault returns the existing vault.

import {AuditBase, AlwaysTrueFamily} from "./AuditBase.sol";
import {CutawayVault} from "../../src/CutawayVault.sol";
import {CutawayFactory} from "../../src/CutawayFactory.sol";

contract AuditF4FactoryIndexTest is AuditBase {
    function test_BUG_F4_strangerBindsOwnerKeyAndKeepsTheDeposit() public {
        // Same display name as the real account family; any algorithm id works.
        AlwaysTrueFamily fake = new AlwaysTrueFamily(keccak256("ML-DSA-87"), "ML-DSA-87 account key (QoreX)");
        bytes[] memory noSigs = new bytes[](1);

        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(CutawayFactory.FamilyNotAllowed.selector, 0));
        factory.createVault(registry, _fakePolicy(fake, ownerMainKey), "planted", noSigs);

        // With the real family the owner's key cannot be bound without the owner's signature.
        noSigs[0] = _signMainWith(_bytes("stranger's key", 2592), "anything");
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(CutawayFactory.KeyDidNotSign.selector, 0));
        factory.createVault(registry, _fakePolicy(mlAccount, ownerMainKey), "planted", noSigs);

        // Secure property: a key is only indexed for vaults its holder signed for.
        assertEq(factory.vaultsByKey(address(mlAccount), ownerMainKey).length, 0);
        assertEq(factory.vaultsByKey(address(fake), ownerMainKey).length, 0);
        assertEq(factory.vaultCount(), 0, "F4: owner's key bound to a stranger's vault without the owner");
    }

    function test_BUG_F10_copiedCreateVaultMakesCreatorsTxRevert() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        bytes memory m = factory.createMessage(registry, p, "mine");
        bytes[] memory sigs = _newSigs(p, m);
        vm.prank(stranger); // copies the calldata from the mempool
        address copied = factory.createVault(registry, p, "mine", sigs);

        // The creator's original transaction: same vault, returned instead of reverting.
        (bool ok, bytes memory ret) =
            address(factory).call(abi.encodeCall(factory.createVault, (registry, p, bytes32("mine"), sigs)));
        assertTrue(ok, "F10 (info): creator's createVault reverts after a copy; vault itself is identical");
        assertEq(abi.decode(ret, (address)), copied);
    }
}
