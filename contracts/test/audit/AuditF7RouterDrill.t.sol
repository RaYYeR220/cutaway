// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// AUDIT F7 (Low). CutawayRouter.isKnown trusts "anything the factory or the drill kit created", and the
// factory used to accept any family, so value sent through the payable relay() could land in a
// contract a stranger controlled. Fix: relay() carries no value, and the factory only accepts the
// families fixed at deployment, so every factory vault runs known signature code.
// AUDIT F8 (Low). DrillKit.newVaults had no caller binding: anyone could set up the vaults of a drill
// registry someone else had just created. Fix: only the account that created the registry can.

import {AuditBase, AlwaysTrueFamily} from "./AuditBase.sol";
import {BreakRegistry} from "../../src/BreakRegistry.sol";
import {CutawayVault} from "../../src/CutawayVault.sol";
import {CutawayFactory} from "../../src/CutawayFactory.sol";
import {CutawayRouter} from "../../src/CutawayRouter.sol";
import {DrillKit} from "../../src/drill/DrillKit.sol";
import {IBreakRegistry} from "../../src/interfaces/IBreakRegistry.sol";

contract AuditF7RouterDrillTest is AuditBase {
    DrillKit internal kit;
    CutawayRouter internal router;
    address payable internal relayer = payable(makeAddr("relayer"));

    function setUp() public override {
        super.setUp();
        kit = new DrillKit(factory, RECEIPTS);
        router = new CutawayRouter(factory, kit);
    }

    function test_BUG_F7_routerDeliversRelayerValueToStrangerContract() public {
        AlwaysTrueFamily fake = new AlwaysTrueFamily(keccak256("anything"), "anything");
        bytes[] memory one = new bytes[](1);
        one[0] = hex"00";
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(CutawayFactory.FamilyNotAllowed.selector, 0));
        factory.createVault(registry, _fakePolicy(fake, hex"01"), "planted", one);

        // A stranger-made drill registry is known to the router, with stranger code as its canary family.
        BreakRegistry.CanarySpec[] memory specs = new BreakRegistry.CanarySpec[](1);
        specs[0] = BreakRegistry.CanarySpec(fake, hex"01", "x");
        vm.prank(stranger);
        (, address strangerRegistry) = kit.newRegistry(specs);
        assertTrue(router.isKnown(strangerRegistry));

        // A relayer key restricted to {router, factory, drill kit} cannot move value through the router.
        vm.deal(relayer, 3 ether);
        vm.prank(relayer);
        (bool ok,) = address(router).call{value: 3 ether}(abi.encodeCall(CutawayRouter.relay, (strangerRegistry, "")));
        assertFalse(ok);
        assertEq(relayer.balance, 3 ether);

        assertEq(stranger.balance, 0, "F7: router forwarded relayer value into a stranger-controlled contract");
    }

    function test_BUG_F8_strangerHijacksSomeoneElsesFreshDrill() public {
        BreakRegistry.CanarySpec[] memory specs = new BreakRegistry.CanarySpec[](1);
        specs[0] = BreakRegistry.CanarySpec(mlRaw, canaryMl, "published drill key");
        (uint256 id, address r) = kit.newRegistry(specs); // the demo service, step 1

        // Stranger tries step 2 first, with keys it controls and no money.
        AlwaysTrueFamily fake = new AlwaysTrueFamily(keccak256("not-in-registry"), "x");
        bytes[] memory one = new bytes[](1);
        one[0] = hex"00";
        vm.prank(stranger);
        try kit.newVaults(id, stranger, _fakePolicy(fake, hex"01"), one, _fakePolicy(fake, hex"02"), one, "x") {}
            catch {}

        // The service's step 2 still works.
        CutawayVault.Policy memory full = _defaultPolicy();
        CutawayVault.Policy memory mainOnly = _defaultPolicy();
        CutawayVault.Module[] memory m1 = new CutawayVault.Module[](1);
        m1[0] = full.modules[0];
        mainOnly.modules = m1;
        bytes[] memory s1 = _signCreate(IBreakRegistry(r), mainOnly);
        bytes[] memory s2 = _signCreate(IBreakRegistry(r), full);
        vm.deal(address(this), 3 ether);
        (bool ok,) = address(kit).call{value: 3 ether}(
            abi.encodeCall(kit.newVaults, (id, owner, mainOnly, s1, full, s2, bytes32("drill")))
        );
        assertTrue(ok, "F8: drill registry hijacked by a stranger; creator's setup reverts");
    }

    function _signCreate(IBreakRegistry r, CutawayVault.Policy memory p) internal returns (bytes[] memory sigs) {
        sigs = _newSigs(p, factory.createMessage(r, p, "drill"));
    }
}
