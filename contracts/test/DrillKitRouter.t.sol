// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {CutawayBase} from "./utils/CutawayBase.sol";
import {ToySig} from "./utils/Mocks.sol";
import {BreakRegistry} from "../src/BreakRegistry.sol";
import {CutawayVault} from "../src/CutawayVault.sol";
import {CutawayRouter} from "../src/CutawayRouter.sol";
import {DrillKit} from "../src/drill/DrillKit.sol";
import {QDayVault} from "../src/drill/QDayVault.sol";
import {IBreakRegistry} from "../src/interfaces/IBreakRegistry.sol";

/// @notice The on-chain drill as the relayer runs it: everything goes through the router.
contract DrillKitRouterTest is CutawayBase {
    DrillKit internal kit;
    CutawayRouter internal router;
    address payable internal attacker = payable(makeAddr("attacker"));
    address payable internal rescue = payable(makeAddr("rescue"));
    uint64 internal deadline;

    function setUp() public override {
        super.setUp();
        kit = new DrillKit(factory, RECEIPTS);
        router = new CutawayRouter(factory, kit);
        deadline = uint64(block.timestamp + 1 hours);
        vm.deal(address(this), 100 ether);
    }

    function _specs() internal view returns (BreakRegistry.CanarySpec[] memory specs) {
        specs = new BreakRegistry.CanarySpec[](2);
        specs[0] = BreakRegistry.CanarySpec(mlRaw, canaryMl, "published drill key");
        specs[1] = BreakRegistry.CanarySpec(slh128, canarySlh128, "published drill key");
    }

    function _sign(IBreakRegistry r, CutawayVault.Policy memory p) internal returns (bytes[] memory sigs) {
        sigs = _newSigs(p, factory.createMessage(r, p, "drill"));
    }

    function _policies() internal view returns (CutawayVault.Policy memory mainOnly, CutawayVault.Policy memory full) {
        full = _defaultPolicy();
        mainOnly = _defaultPolicy();
        CutawayVault.Module[] memory one = new CutawayVault.Module[](1);
        one[0] = full.modules[0];
        mainOnly.modules = one;
    }

    function _setUpDrill() internal returns (DrillKit.Drill memory d) {
        (uint256 id, address r) = kit.newRegistry(_specs());
        (CutawayVault.Policy memory mainOnly, CutawayVault.Policy memory full) = _policies();
        kit.newVaults{value: 30 ether}(
            id, owner, mainOnly, _sign(IBreakRegistry(r), mainOnly), full, _sign(IBreakRegistry(r), full), "drill"
        );
        d = kit.drill(id);
    }

    function test_drillRunsThroughTheRouter() public {
        DrillKit.Drill memory d = _setUpDrill();
        assertTrue(d.registry.isDrill());
        assertEq(address(d.control).balance, 10 ether);
        assertEq(d.mainOnly.balance, 10 ether);
        assertEq(d.cutaway.balance, 10 ether);

        // Silent break: the attacker signs with the owner's lattice key everywhere.
        QDayVault a = d.control;
        bytes memory ma = a.withdrawalMessage(attacker, 10 ether, a.nonce());
        router.relay(address(a), abi.encodeCall(QDayVault.withdraw, (attacker, 10 ether, ToySig.mlDsa(ownerMlPk, ma))));
        assertEq(attacker.balance, 10 ether);

        CutawayVault c = CutawayVault(payable(d.cutaway));
        bytes32 id = _id();
        bytes memory mc = c.withdrawMessage(address(0), attacker, 10 ether, id, deadline);
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = _signMain(mc);
        bytes memory call_ = abi.encodeCall(CutawayVault.withdraw, (address(0), attacker, 10 ether, deadline, id, sigs));
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        router.relay(address(c), call_);

        // Proof of break on the drill registry, through the router.
        bytes32 alg = mlRaw.algorithm();
        bytes memory claimMsg = d.registry.claimMessage(alg, address(this));
        router.relay(
            address(d.registry),
            abi.encodeCall(BreakRegistry.claim, (alg, address(this), ToySig.mlDsa(canaryMl, claimMsg)))
        );
        assertTrue(d.registry.isBroken(alg));
        assertEq(c.mode(), 1);

        // Rescue with the reserve alone.
        bytes32 rid = _id();
        bytes memory mr = c.withdrawMessage(address(0), rescue, 10 ether, rid, deadline);
        bytes[] memory rs = new bytes[](3);
        rs[2] = _signReserve128(mr);
        router.relay(
            address(c), abi.encodeCall(CutawayVault.withdraw, (address(0), rescue, 10 ether, deadline, rid, rs))
        );
        assertEq(rescue.balance, 10 ether);
    }

    function test_routerRefusesUnknownTargets() public {
        vm.expectRevert(abi.encodeWithSelector(CutawayRouter.UnknownTarget.selector, address(0xBEEF)));
        router.relay(address(0xBEEF), "");
        assertTrue(router.isKnown(address(registry)));
    }

    function test_routerCarriesNoValue() public {
        DrillKit.Drill memory d = _setUpDrill();
        (bool ok,) = address(router).call{value: 1 ether}(abi.encodeCall(CutawayRouter.relay, (d.cutaway, "")));
        assertFalse(ok);
        assertEq(address(router).balance, 0);
        assertEq(d.cutaway.balance, 10 ether);
    }

    function test_drillCannotBeSetUpTwice() public {
        DrillKit.Drill memory d = _setUpDrill();
        CutawayVault.Policy memory p = _defaultPolicy();
        bytes[] memory none = new bytes[](3);
        vm.expectRevert(abi.encodeWithSelector(DrillKit.AlreadySetUp.selector, 0));
        kit.newVaults(0, owner, p, none, p, none, "again");
        assertTrue(kit.isDrillContract(d.cutaway));
    }

    function test_onlyTheCreatorSetsUpADrill() public {
        (uint256 id, address r) = kit.newRegistry(_specs());
        assertEq(kit.drillCreator(id), address(this));
        (CutawayVault.Policy memory mainOnly, CutawayVault.Policy memory full) = _policies();
        bytes[] memory s1 = _sign(IBreakRegistry(r), mainOnly);
        bytes[] memory s2 = _sign(IBreakRegistry(r), full);

        address stranger = makeAddr("stranger");
        vm.prank(stranger);
        vm.expectRevert(DrillKit.NotCreator.selector);
        kit.newVaults(id, stranger, mainOnly, s1, full, s2, "drill");

        kit.newVaults{value: 3 ether}(id, owner, mainOnly, s1, full, s2, "drill");
        assertEq(kit.drill(id).cutaway.balance, 1 ether);
    }
}
