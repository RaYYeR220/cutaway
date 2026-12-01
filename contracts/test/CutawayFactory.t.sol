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
        address[] memory mine = factory.vaultsByKey(abi.encodePacked(owner));
        assertEq(mine.length, 1);
        assertEq(mine[0], address(v));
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
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = _signMain(m);
        sigs[1] = _signFor(p.modules[1], m);
        sigs[2] = _signFor(p.modules[2], m);
        vm.expectRevert(abi.encodeWithSelector(CutawayFactory.BrokenAlgorithm.selector, 0));
        factory.createVault(registry, p, "salt", sigs);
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
        bytes memory m = factory.createMessage(registry, p, "salt");
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = _signMain(m);
        sigs[1] = _signFor(p.modules[1], m);
        sigs[2] = _signFor(p.modules[2], m);
        vm.expectRevert(CutawayVault.BadPolicy.selector);
        factory.createVault(registry, p, "salt", sigs);
    }
}
