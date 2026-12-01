// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {CutawayBase} from "./utils/CutawayBase.sol";
import {ToySig} from "./utils/Mocks.sol";
import {CutawayVault} from "../src/CutawayVault.sol";
import {CutawayFactory} from "../src/CutawayFactory.sol";

contract CutawayFactoryTest is CutawayBase {
    function test_createsVaultAtPredictedAddress() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        address predicted = factory.predictVault(registry, p, "salt");
        CutawayVault v = _createVault(p, "salt");
        assertEq(address(v), predicted);
        assertEq(v.factory(), address(factory));
        assertEq(address(v.registry()), address(registry));
        assertEq(v.modules().length, 3);
        assertEq(factory.vaultCount(), 1);
        address[] memory mine = factory.vaultsByKey(address(mlAccount), ownerMainKey);
        assertEq(mine.length, 1);
        assertEq(mine[0], address(v));
    }

    function test_indexIsByFamilyAndKey() public {
        CutawayVault v = _createVault(_defaultPolicy(), "salt");
        assertEq(factory.vaultsByKey(address(slh128), reserve128Pk)[0], address(v));
        assertEq(factory.vaultsByKey(address(slh256), reserve128Pk).length, 0);
        assertEq(factory.vaultsByKey(address(mlAccount), abi.encodePacked(owner)).length, 0);
    }

    function test_allowedFamiliesAreFixed() public view {
        assertTrue(factory.isAllowedFamily(address(mlAccount)));
        assertTrue(factory.isAllowedFamily(address(slh256)));
        assertTrue(factory.isAllowedFamily(address(slh128)));
        assertFalse(factory.isAllowedFamily(address(mlRaw)));
        assertFalse(factory.isAllowedFamily(address(secp)));
        assertEq(factory.allowedFamilies().length, 3);
    }

    function test_familyNotAllowedIsRefused() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        p.modules[1] = CutawayVault.Module(mlRaw, CutawayVault.Group.RESERVE, _bytes("raw key", 2592));
        bytes memory m = factory.createMessage(registry, p, "salt");
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = _signMain(m);
        sigs[1] = ToySig.mlDsa(p.modules[1].key, m);
        sigs[2] = _signFor(p.modules[2], m);
        vm.expectRevert(abi.encodeWithSelector(CutawayFactory.FamilyNotAllowed.selector, 1));
        factory.createVault(registry, p, "salt", sigs);
    }

    function test_keyTheFamilyRejectsIsRefused() public {
        // The account's registered key is not the one pinned in the module.
        CutawayVault.Policy memory p = _defaultPolicy();
        bytes memory otherPk = _bytes("unregistered key", 2592);
        toyMlKeys[keccak256(otherPk)] = otherPk;
        p.modules[0].key = _mainKey(owner, otherPk);
        bytes memory m = factory.createMessage(registry, p, "salt");
        bytes[] memory sigs = _newSigs(p, m);
        vm.expectRevert(abi.encodeWithSelector(CutawayFactory.KeyNotUsable.selector, 0));
        factory.createVault(registry, p, "salt", sigs);

        // A reserve key of the wrong length.
        p = _defaultPolicy();
        p.modules[2].key = _bytes("short", 31);
        m = factory.createMessage(registry, p, "salt");
        sigs = new bytes[](3);
        sigs[0] = _signMain(m);
        sigs[1] = _signFor(p.modules[1], m);
        vm.expectRevert(abi.encodeWithSelector(CutawayFactory.KeyNotUsable.selector, 2));
        factory.createVault(registry, p, "salt", sigs);
    }

    function test_everyKeyMustSignCreation() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        bytes memory m = factory.createMessage(registry, p, "salt");
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = _signMain(m);
        sigs[1] = _signFor(p.modules[1], m);
        sigs[2] = ToySig.slh(_bytes("not the reserve", 32), m, 7856);
        vm.expectRevert(abi.encodeWithSelector(CutawayFactory.KeyDidNotSign.selector, 2));
        factory.createVault(registry, p, "salt", sigs);
    }

    function test_ownerAccountMustSign() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        bytes memory m = factory.createMessage(registry, p, "salt");
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = _signMainWith(_bytes("attacker", 2592), m);
        sigs[1] = _signFor(p.modules[1], m);
        sigs[2] = _signFor(p.modules[2], m);
        vm.expectRevert(abi.encodeWithSelector(CutawayFactory.KeyDidNotSign.selector, 0));
        factory.createVault(registry, p, "salt", sigs);
    }

    function test_brokenAlgorithmCannotBeUsedForNewVaults() public {
        _breakLattice(address(1));
        CutawayVault.Policy memory p = _defaultPolicy();
        bytes memory m = factory.createMessage(registry, p, "salt");
        bytes[] memory sigs = _newSigs(p, m);
        vm.expectRevert(abi.encodeWithSelector(CutawayFactory.BrokenAlgorithm.selector, 0));
        factory.createVault(registry, p, "salt", sigs);
    }

    function test_existingVaultIsReturned() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        bytes memory m = factory.createMessage(registry, p, "mine");
        bytes[] memory sigs = _newSigs(p, m);
        vm.prank(makeAddr("copier"));
        address first = factory.createVault(registry, p, "mine", sigs);
        address second = factory.createVault(registry, p, "mine", sigs);
        assertEq(second, first);
        assertEq(factory.vaultCount(), 1);
        assertEq(factory.vaultsByKey(address(mlAccount), ownerMainKey).length, 1);
    }

    function test_creationTextNamesVaultAndPolicy() public view {
        CutawayVault.Policy memory p = _defaultPolicy();
        string memory expected = string.concat(
            "Cutaway v1\naction: create vault\nvault: ",
            vm.toLowercase(vm.toString(factory.predictVault(registry, p, "salt"))),
            "\nregistry: ",
            vm.toLowercase(vm.toString(address(registry))),
            "\npolicy: ",
            vm.toString(keccak256(abi.encode(p))),
            "\nchain: ",
            vm.toString(block.chainid)
        );
        assertEq(string(factory.createMessage(registry, p, "salt")), expected);
    }

    function test_badPolicyRejected() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        p.policyDelay = 31 days;
        p.recoveryDelay = 31 days;
        bytes memory m = factory.createMessage(registry, p, "salt");
        bytes[] memory sigs = _newSigs(p, m);
        vm.expectRevert(CutawayVault.BadPolicy.selector);
        factory.createVault(registry, p, "salt", sigs);
    }

    function test_recoveryDelayShorterThanPolicyDelayRejected() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        p.recoveryDelay = 1 hours;
        bytes memory m = factory.createMessage(registry, p, "salt");
        bytes[] memory sigs = _newSigs(p, m);
        vm.expectRevert(CutawayVault.BadPolicy.selector);
        factory.createVault(registry, p, "salt", sigs);
    }
}
