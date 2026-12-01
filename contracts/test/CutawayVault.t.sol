// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {CutawayBase} from "./utils/CutawayBase.sol";
import {ToySig} from "./utils/Mocks.sol";
import {CutawayVault} from "../src/CutawayVault.sol";

contract CutawayVaultTest is CutawayBase {
    CutawayVault internal vault;
    address internal alice = makeAddr("alice");
    uint64 internal deadline;

    function setUp() public override {
        super.setUp();
        vault = _createVault(_defaultPolicy(), bytes32("v1"));
        vm.deal(address(vault), 10 ether);
        fusd.mint(address(vault), 1_000e6);
        deadline = uint64(block.timestamp + 1 hours);
    }

    function _withdrawMsg(address asset, uint256 amount) internal view returns (bytes memory) {
        return vault.withdrawMessage(asset, alice, amount, vault.nonce(), deadline);
    }

    // ------------------------------------------------------------ messages

    function test_withdrawMessageIsReadable() public view {
        bytes memory m = vault.withdrawMessage(address(0), alice, 5 ether, 7, 1_800_000_000);
        string memory expected = string.concat(
            "Cutaway v1\naction: withdraw\nvault: ",
            vm.toLowercase(vm.toString(address(vault))),
            "\nasset: QOR\nto: ",
            vm.toLowercase(vm.toString(alice)),
            "\namount: 5000000000000000000\nnonce: 7\nvalid until: 1800000000\nchain: ",
            vm.toString(block.chainid)
        );
        assertEq(string(m), expected);
    }

    function test_modeStartsNormal() public view {
        assertEq(vault.mode(), 0);
        bool[] memory live = vault.liveness();
        assertTrue(live[0] && live[1] && live[2]);
    }

    // ---------------------------------------------------------- below limit

    function test_smallWithdrawWithMainOnly() public {
        bytes memory m = _withdrawMsg(address(0), 0.4 ether);
        vault.withdraw(address(0), alice, 0.4 ether, deadline, _sigs(_signMain(m), "", ""));
        assertEq(alice.balance, 0.4 ether);
        assertEq(vault.nonce(), 1);
        assertEq(vault.remainingToday(address(0)), 0.6 ether);
    }

    function test_smallWithdrawWithReserveOnly() public {
        bytes memory m = _withdrawMsg(address(0), 0.4 ether);
        vault.withdraw(address(0), alice, 0.4 ether, deadline, _sigs("", "", _signReserve128(m)));
        assertEq(alice.balance, 0.4 ether);
    }

    function test_smallWithdrawRejectsWrongSignature() public {
        bytes memory m = _withdrawMsg(address(0), 0.4 ether);
        bytes memory bad = _signMain(abi.encodePacked(m, "x"));
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.4 ether, deadline, _sigs(bad, "", ""));
    }

    function test_signatureForOtherRecipientFails() public {
        bytes memory m = vault.withdrawMessage(address(0), makeAddr("mallory"), 0.4 ether, 0, deadline);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.4 ether, deadline, _sigs(_signMain(m), "", ""));
    }

    function test_replayFails() public {
        bytes memory m = _withdrawMsg(address(0), 0.1 ether);
        bytes[] memory s = _sigs(_signMain(m), "", "");
        vault.withdraw(address(0), alice, 0.1 ether, deadline, s);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, s);
    }

    function test_expiredFails() public {
        bytes memory m = _withdrawMsg(address(0), 0.1 ether);
        vm.warp(deadline + 1);
        vm.expectRevert(CutawayVault.Expired.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, _sigs(_signMain(m), "", ""));
    }

    function test_signatureCountMustMatchKeys() public {
        bytes[] memory s = new bytes[](2);
        vm.expectRevert(CutawayVault.SignatureCount.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, s);
    }

    function test_unregisteredOwnerKeyDoesNotCount() public {
        keyStatus.set(owner, true, 1, ownerMlPk, false); // registered without proof of possession
        bytes memory m = _withdrawMsg(address(0), 0.1 ether);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, _sigs(_signMain(m), "", ""));
    }

    function test_mainKeyFollowsOnChainRotation() public {
        bytes memory rotated = _bytes("rotated", 2592);
        keyStatus.set(owner, true, 1, rotated, true);
        bytes memory m = _withdrawMsg(address(0), 0.1 ether);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, _sigs(_signMain(m), "", ""));
        vault.withdraw(address(0), alice, 0.1 ether, deadline, _sigs(_signMainWith(rotated, m), "", ""));
        assertEq(alice.balance, 0.1 ether);
    }

    function test_dailyLimitResetsNextDay() public {
        bytes memory m = _withdrawMsg(address(0), 1 ether);
        vault.withdraw(address(0), alice, 1 ether, deadline, _sigs(_signMain(m), "", ""));
        assertEq(vault.remainingToday(address(0)), 0);
        vm.warp(block.timestamp + 1 days);
        uint64 dl = uint64(block.timestamp + 1 hours);
        m = vault.withdrawMessage(address(0), alice, 1 ether, vault.nonce(), dl);
        vault.withdraw(address(0), alice, 1 ether, dl, _sigs(_signMain(m), "", ""));
        assertEq(alice.balance, 2 ether);
    }

    // ---------------------------------------------------------- above limit

    function test_largeWithdrawNeedsBothGroups() public {
        bytes memory m = _withdrawMsg(address(0), 5 ether);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 5 ether, deadline, _sigs(_signMain(m), "", ""));
        bytes memory r256 = _signReserve256(m);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 5 ether, deadline, _sigs("", r256, _signReserve128(m)));
        vault.withdraw(address(0), alice, 5 ether, deadline, _sigs(_signMain(m), r256, ""));
        assertEq(alice.balance, 5 ether);
    }

    function test_largeWithdrawAcceptsEitherReserve() public {
        bytes memory m = _withdrawMsg(address(0), 5 ether);
        vault.withdraw(address(0), alice, 5 ether, deadline, _sigs(_signMain(m), "", _signReserve128(m)));
        assertEq(alice.balance, 5 ether);
    }

    function test_nativeReserveRejectedWhenVerifierSaysNo() public {
        bytes memory m = _withdrawMsg(address(0), 5 ether);
        bytes memory sig = ToySig.slh(reserve256Pk, m, 29792);
        _armNative(reserve256Pk, m, sig, false);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 5 ether, deadline, _sigs(_signMain(m), sig, ""));
    }

    function test_nativeReserveFailsClosedWhenBridgeRefuses() public {
        bytes memory m = _withdrawMsg(address(0), 5 ether);
        bytes memory sig = _signReserve256(m);
        bridge.setRefuseAll(true);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 5 ether, deadline, _sigs(_signMain(m), sig, ""));
        // The EVM reserve still works when the Native lane is unavailable.
        vault.withdraw(address(0), alice, 5 ether, deadline, _sigs(_signMain(m), "", _signReserve128(m)));
        assertEq(alice.balance, 5 ether);
    }

    function test_erc20WithdrawRespectsItsOwnLimit() public {
        bytes memory m = _withdrawMsg(address(fusd), 50e6);
        vault.withdraw(address(fusd), alice, 50e6, deadline, _sigs(_signMain(m), "", ""));
        assertEq(fusd.balanceOf(alice), 50e6);
        m = _withdrawMsg(address(fusd), 60e6);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(fusd), alice, 60e6, deadline, _sigs(_signMain(m), "", ""));
    }

    function test_unlistedTokenAlwaysNeedsEveryGroup() public {
        // fUSD removed from limits by a policy without it: every withdrawal is "above limit".
        bytes memory m = vault.withdrawMessage(address(0xBEEF), alice, 1, vault.nonce(), deadline);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0xBEEF), alice, 1, deadline, _sigs(_signMain(m), "", ""));
    }

    // ------------------------------------------------------------- cut-away

    function test_latticeBreakCutsAwayMainKey() public {
        _breakLattice(makeAddr("cryptanalyst"));
        assertEq(vault.mode(), 1);
        bytes memory m = _withdrawMsg(address(0), 0.1 ether);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, _sigs(_signMain(m), "", ""));
    }

    function test_afterLatticeBreakReserveAloneMovesEverything() public {
        _breakLattice(makeAddr("cryptanalyst"));
        bytes memory m = _withdrawMsg(address(0), 10 ether);
        vault.withdraw(address(0), alice, 10 ether, deadline, _sigs("", _signReserve256(m), ""));
        assertEq(alice.balance, 10 ether);
        assertEq(address(vault).balance, 0);
    }

    function test_hashBreakCutsAwayOnlyThatParameterSet() public {
        _breakSlh256(makeAddr("cryptanalyst"));
        assertEq(vault.mode(), 0); // the EVM 128s reserve keeps the reserve group alive
        bytes memory m = _withdrawMsg(address(0), 5 ether);
        bytes memory r256 = _signReserve256(m);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 5 ether, deadline, _sigs(_signMain(m), r256, ""));
        vault.withdraw(address(0), alice, 5 ether, deadline, _sigs(_signMain(m), "", _signReserve128(m)));
    }

    function test_bothHashSetsBrokenLeavesMainAlone() public {
        _breakSlh256(address(1));
        _breakSlh128(address(1));
        assertEq(vault.mode(), 2);
        bytes memory m = _withdrawMsg(address(0), 5 ether);
        vault.withdraw(address(0), alice, 5 ether, deadline, _sigs(_signMain(m), "", ""));
    }

    function test_everythingBrokenFreezes() public {
        _breakLattice(address(1));
        _breakSlh256(address(1));
        _breakSlh128(address(1));
        assertEq(vault.mode(), 3);
        bytes memory m = _withdrawMsg(address(0), 0.1 ether);
        bytes memory r256 = _signReserve256(m);
        vm.expectRevert(CutawayVault.Frozen.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, _sigs(_signMain(m), r256, _signReserve128(m)));
    }

    function test_curveBreakDoesNotTouchVault() public {
        _breakCurve(address(1));
        assertEq(vault.mode(), 0);
    }

    // --------------------------------------------------------------- policy

    function _policyWithLimit(uint256 limit) internal view returns (CutawayVault.Policy memory p) {
        p = _defaultPolicy();
        p.dailyLimits[0] = limit;
    }

    function _propose(CutawayVault.Policy memory p) internal {
        bytes32 h = vault.policyHash(p);
        bytes memory m = vault.policyMessage(h, vault.nonce(), deadline);
        bytes[] memory newSigs = new bytes[](p.modules.length);
        for (uint256 i; i < p.modules.length; ++i) {
            newSigs[i] = _signFor(p.modules[i], m);
        }
        vault.proposePolicy(p, deadline, _sigs(_signMain(m), "", _signReserve128(m)), newSigs);
    }

    function test_policyChangeWaitsForDelay() public {
        CutawayVault.Policy memory p = _policyWithLimit(3 ether);
        _propose(p);
        vm.expectRevert(CutawayVault.TooEarly.selector);
        vault.applyPolicy(p);
        vm.warp(block.timestamp + 1 days);
        vault.applyPolicy(p);
        assertEq(vault.dailyLimit(address(0)), 3 ether);
    }

    function test_policyChangeNeedsEveryGroup() public {
        CutawayVault.Policy memory p = _policyWithLimit(3 ether);
        bytes32 h = vault.policyHash(p);
        bytes memory m = vault.policyMessage(h, vault.nonce(), deadline);
        bytes[] memory newSigs = new bytes[](3);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.proposePolicy(p, deadline, _sigs(_signMain(m), "", ""), newSigs);
    }

    function test_newKeyMustProvePossession() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        p.modules[2].key = _bytes("someone else's key", 32);
        bytes32 h = vault.policyHash(p);
        bytes memory m = vault.policyMessage(h, vault.nonce(), deadline);
        bytes[] memory newSigs = new bytes[](3);
        newSigs[0] = _signMain(m);
        newSigs[1] = _signReserve256(m);
        newSigs[2] = ToySig.slh(_bytes("wrong", 32), m, 7856);
        vm.expectRevert(abi.encodeWithSelector(CutawayVault.UnusableModule.selector, 2));
        vault.proposePolicy(p, deadline, _sigs(_signMain(m), "", _signReserve128(m)), newSigs);
    }

    function test_cannotAddKeyOfBrokenAlgorithm() public {
        _breakSlh128(address(1));
        CutawayVault.Policy memory p = _defaultPolicy();
        bytes32 h = vault.policyHash(p);
        bytes memory m = vault.policyMessage(h, vault.nonce(), deadline);
        bytes[] memory newSigs = new bytes[](3);
        newSigs[0] = _signMain(m);
        newSigs[1] = _signReserve256(m);
        newSigs[2] = _signReserve128(m);
        bytes memory r256 = newSigs[1];
        vm.expectRevert(abi.encodeWithSelector(CutawayVault.UnusableModule.selector, 2));
        vault.proposePolicy(p, deadline, _sigs(_signMain(m), r256, ""), newSigs);
    }

    function test_anySingleLiveKeyCancelsPendingChange() public {
        CutawayVault.Policy memory p = _policyWithLimit(3 ether);
        _propose(p);
        bytes memory m = vault.cancelMessage(vault.pendingPolicyHash(), vault.nonce(), deadline);
        vault.cancelPolicy(deadline, _sigs(_signMain(m), "", ""));
        assertEq(vault.pendingPolicyHash(), bytes32(0));
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(CutawayVault.NoPendingPolicy.selector);
        vault.applyPolicy(p);
    }

    function test_applyRejectsDifferentPolicy() public {
        _propose(_policyWithLimit(3 ether));
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(CutawayVault.PolicyMismatch.selector);
        vault.applyPolicy(_policyWithLimit(4 ether));
    }

    function test_voluntaryCutAwayDropsMainKey() public {
        // After the November 2026 lattice findings an owner may choose to stop trusting lattices now.
        CutawayVault.Policy memory p = _defaultPolicy();
        CutawayVault.Module[] memory reserves = new CutawayVault.Module[](2);
        reserves[0] = p.modules[1];
        reserves[1] = p.modules[2];
        p.modules = reserves;
        bytes32 h = vault.policyHash(p);
        bytes memory m = vault.policyMessage(h, vault.nonce(), deadline);
        bytes[] memory newSigs = new bytes[](2);
        newSigs[0] = _signReserve256(m);
        newSigs[1] = _signReserve128(m);
        vault.proposePolicy(p, deadline, _sigs(_signMain(m), "", _signReserve128(m)), newSigs);
        vm.warp(block.timestamp + 1 days);
        vault.applyPolicy(p);
        assertEq(vault.modules().length, 2);
        assertEq(vault.mode(), 1);
    }

    function test_initializeOnlyOnce() public {
        vm.expectRevert(CutawayVault.AlreadyInitialized.selector);
        vault.initialize(registry, _defaultPolicy());
    }

    function test_implementationIsLocked() public {
        CutawayVault impl = CutawayVault(payable(factory.implementation()));
        vm.expectRevert(CutawayVault.AlreadyInitialized.selector);
        impl.initialize(registry, _defaultPolicy());
    }

    // ----------------------------------------------------------------- fuzz

    function testFuzz_mainKeyAloneNeverExceedsDailyLimit(uint256 amount) public {
        amount = bound(amount, 0, 10 ether);
        bytes memory m = _withdrawMsg(address(0), amount);
        if (amount > 1 ether) vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, amount, deadline, _sigs(_signMain(m), "", ""));
    }

    function testFuzz_anyCorruptedSignatureFails(uint16 pos, uint8 bitSeed) public {
        bytes memory m = _withdrawMsg(address(0), 0.5 ether);
        bytes memory sig = _signMain(m);
        uint256 p = bound(pos, 0, 31); // the toy scheme's checked bytes
        sig[p] = bytes1(uint8(sig[p]) ^ uint8(1 << (bitSeed % 8)));
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.5 ether, deadline, _sigs(sig, "", ""));
    }

    function testFuzz_signatureBoundToAmount(uint256 signed, uint256 sent) public {
        signed = bound(signed, 1, 1 ether);
        sent = bound(sent, 1, 1 ether);
        vm.assume(signed != sent);
        bytes memory m = _withdrawMsg(address(0), signed);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, sent, deadline, _sigs(_signMain(m), "", ""));
    }
}
