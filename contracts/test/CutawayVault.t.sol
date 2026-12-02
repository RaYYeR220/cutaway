// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {CutawayBase} from "./utils/CutawayBase.sol";
import {ToySig} from "./utils/Mocks.sol";
import {CutawayVault} from "../src/CutawayVault.sol";
import {CutawayFactory} from "../src/CutawayFactory.sol";
import {ISignatureFamily} from "../src/interfaces/ISignatureFamily.sol";
import {IBreakRegistry} from "../src/interfaces/IBreakRegistry.sol";

/// @dev A family whose verify can be switched to revert, to show a reverting family counts as no signature.
contract SwitchableFamily is ISignatureFamily {
    bool public reverts;

    function setReverts(bool v) external {
        reverts = v;
    }

    function algorithm() external pure returns (bytes32) {
        return keccak256("switchable");
    }

    function name() external pure returns (string memory) {
        return "switchable";
    }

    function assumption() external pure returns (string memory) {
        return "hash";
    }

    function checkKey(bytes calldata key) external pure returns (bool) {
        return key.length == 1;
    }

    function verify(bytes calldata key, bytes calldata, bytes calldata sig) external view returns (bool) {
        require(!reverts, "family is down");
        return key.length == 1 && sig.length == 1 && sig[0] == key[0];
    }
}

contract CutawayVaultTest is CutawayBase {
    CutawayVault internal vault;
    address internal alice = makeAddr("alice");
    address internal thief = makeAddr("thief");
    address internal ownerNewHome = makeAddr("ownerNewHome");
    uint64 internal deadline;

    function setUp() public override {
        super.setUp();
        vault = _createVault(_defaultPolicy(), bytes32("v1"));
        vm.deal(address(vault), 10 ether);
        fusd.mint(address(vault), 1_000e6);
        deadline = uint64(block.timestamp + 1 hours);
    }

    function _withdrawMsg(address asset, uint256 amount, bytes32 id) internal view returns (bytes memory) {
        return vault.withdrawMessage(asset, alice, amount, id, deadline);
    }

    // ------------------------------------------------------------ messages

    function test_withdrawMessageIsReadable() public view {
        bytes32 id = bytes32(uint256(0xa7));
        bytes memory m = vault.withdrawMessage(address(0), alice, 5 ether, id, 1_800_000_000);
        string memory expected = string.concat(
            "Cutaway v1\naction: withdraw\nvault: ",
            vm.toLowercase(vm.toString(address(vault))),
            "\nasset: QOR\nto: ",
            vm.toLowercase(vm.toString(alice)),
            "\namount: 5000000000000000000\nid: 0x00000000000000000000000000000000000000000000000000000000000000a7",
            "\nvalid until: 1800000000\nchain: ",
            vm.toString(block.chainid)
        );
        assertEq(string(m), expected);
    }

    function test_policyTextsNameTheirAction() public view {
        bytes32 h = keccak256("policy");
        bytes32 id = keccak256("id");
        string memory tail = string.concat(
            "\nvault: ",
            vm.toLowercase(vm.toString(address(vault))),
            "\npolicy: ",
            vm.toString(h),
            "\nid: ",
            vm.toString(id),
            "\nvalid until: 1800000000\nchain: ",
            vm.toString(block.chainid)
        );
        assertEq(
            string(vault.policyMessage(h, id, 1_800_000_000)), string.concat("Cutaway v1\naction: change policy", tail)
        );
        assertEq(
            string(vault.recoveryMessage(h, id, 1_800_000_000)), string.concat("Cutaway v1\naction: recover", tail)
        );
        assertEq(
            string(vault.cancelMessage(h, id, 1_800_000_000)), string.concat("Cutaway v1\naction: cancel policy", tail)
        );
    }

    function test_modeStartsNormal() public view {
        assertEq(vault.mode(), 0);
        bool[] memory live = vault.liveness();
        assertTrue(live[0] && live[1] && live[2]);
        assertEq(vault.policyDelay(), 1 days);
        assertEq(vault.recoveryDelay(), 7 days);
    }

    // ---------------------------------------------------------- below limit

    function test_smallWithdrawWithMainOnly() public {
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 0.4 ether, id);
        vault.withdraw(address(0), alice, 0.4 ether, deadline, id, _sigs(_signMain(m), "", ""));
        assertEq(alice.balance, 0.4 ether);
        assertTrue(vault.used(keccak256(m)));
        assertEq(vault.remainingToday(address(0)), 0.6 ether);
    }

    function test_smallWithdrawWithReserveOnly() public {
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 0.4 ether, id);
        vault.withdraw(address(0), alice, 0.4 ether, deadline, id, _sigs("", "", _signReserve128(m)));
        assertEq(alice.balance, 0.4 ether);
    }

    function test_smallWithdrawRejectsWrongSignature() public {
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 0.4 ether, id);
        bytes memory bad = _signMain(abi.encodePacked(m, "x"));
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.4 ether, deadline, id, _sigs(bad, "", ""));
    }

    function test_signatureForOtherRecipientFails() public {
        bytes32 id = _id();
        bytes memory m = vault.withdrawMessage(address(0), makeAddr("mallory"), 0.4 ether, id, deadline);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.4 ether, deadline, id, _sigs(_signMain(m), "", ""));
    }

    function test_signatureBoundToId() public {
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 0.4 ether, id);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.4 ether, deadline, _id(), _sigs(_signMain(m), "", ""));
    }

    function test_replayFails() public {
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 0.1 ether, id);
        bytes[] memory s = _sigs(_signMain(m), "", "");
        vault.withdraw(address(0), alice, 0.1 ether, deadline, id, s);
        vm.expectRevert(CutawayVault.IdUsed.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, id, s);
    }

    function test_copiedIdCannotBlockTheOwner() public {
        // A thief who sees the owner's id in the mempool and spends it first in a different text
        // does not invalidate the owner's signed action: texts, not ids, are used up.
        bytes32 id = _id();
        bytes memory ownerMsg = _withdrawMsg(address(0), 0.3 ether, id);
        bytes memory thiefMsg = vault.withdrawMessage(address(0), makeAddr("thief"), 0, id, deadline);
        vault.withdraw(address(0), makeAddr("thief"), 0, deadline, id, _sigs(_signMain(thiefMsg), "", ""));
        vault.withdraw(address(0), alice, 0.3 ether, deadline, id, _sigs(_signMain(ownerMsg), "", ""));
        assertEq(alice.balance, 0.3 ether);
        // The same text cannot run twice.
        bytes[] memory again = _sigs(_signMain(ownerMsg), "", "");
        vm.expectRevert(CutawayVault.IdUsed.selector);
        vault.withdraw(address(0), alice, 0.3 ether, deadline, id, again);
    }

    function test_idsNeedNoOrder() public {
        // Two actions signed in advance can be carried out in either order.
        bytes32 first = _id();
        bytes32 second = _id();
        bytes memory m1 = _withdrawMsg(address(0), 0.1 ether, first);
        bytes memory m2 = _withdrawMsg(address(0), 0.2 ether, second);
        vault.withdraw(address(0), alice, 0.2 ether, deadline, second, _sigs(_signMain(m2), "", ""));
        vault.withdraw(address(0), alice, 0.1 ether, deadline, first, _sigs(_signMain(m1), "", ""));
        assertEq(alice.balance, 0.3 ether);
    }

    function test_expiredFails() public {
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 0.1 ether, id);
        vm.warp(deadline + 1);
        vm.expectRevert(CutawayVault.Expired.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, id, _sigs(_signMain(m), "", ""));
    }

    function test_signatureCountMustMatchKeys() public {
        bytes[] memory s = new bytes[](2);
        vm.expectRevert(CutawayVault.SignatureCount.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, _id(), s);
    }

    function test_mainSignatureMustCarryThePinnedKey() public {
        // A valid signature by a different ML-DSA key does not count, whoever's account it is.
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 0.1 ether, id);
        bytes memory other = _signMainWith(_bytes("someone else", 2592), m);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, id, _sigs(other, "", ""));
    }

    function test_onChainRotationDoesNotMovePinnedMainKey() public {
        // The account is rotated on chain to a key someone else holds (a thief with the old key can do this).
        bytes memory rotated = _bytes("rotated", 2592);
        keyStatus.set(owner, true, 1, rotated, true);

        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 0.1 ether, id);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, id, _sigs(_signMainWith(rotated, m), "", ""));

        // The pinned key still signs, below the limit and together with the reserve above it.
        vault.withdraw(address(0), alice, 0.1 ether, deadline, id, _sigs(_signMain(m), "", ""));
        bytes32 id2 = _id();
        bytes memory big = _withdrawMsg(address(0), 9 ether, id2);
        vault.withdraw(address(0), alice, 9 ether, deadline, id2, _sigs(_signMain(big), "", _signReserve128(big)));
        assertEq(alice.balance, 9.1 ether);
    }

    function test_keyWithoutProofOfPossessionCannotBeBound() public {
        keyStatus.set(owner, true, 1, ownerMlPk, false); // registered without proof of possession
        assertFalse(mlAccount.checkKey(ownerMainKey));
        CutawayVault.Policy memory p = _defaultPolicy();
        bytes memory m = factory.createMessage(registry, p, "no-pop");
        bytes[] memory sigs = _newSigs(p, m);
        vm.expectRevert(abi.encodeWithSelector(CutawayFactory.KeyNotUsable.selector, 0));
        factory.createVault(registry, p, "no-pop", sigs);
    }

    function test_dailyLimitResetsNextDay() public {
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 1 ether, id);
        vault.withdraw(address(0), alice, 1 ether, deadline, id, _sigs(_signMain(m), "", ""));
        assertEq(vault.remainingToday(address(0)), 0);
        vm.warp(block.timestamp + 1 days);
        uint64 dl = uint64(block.timestamp + 1 hours);
        id = _id();
        m = vault.withdrawMessage(address(0), alice, 1 ether, id, dl);
        vault.withdraw(address(0), alice, 1 ether, dl, id, _sigs(_signMain(m), "", ""));
        assertEq(alice.balance, 2 ether);
    }

    // ---------------------------------------------------------- above limit

    function test_largeWithdrawNeedsBothGroups() public {
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 5 ether, id);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 5 ether, deadline, id, _sigs(_signMain(m), "", ""));
        bytes memory r256 = _signReserve256(m);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 5 ether, deadline, id, _sigs("", r256, _signReserve128(m)));
        vault.withdraw(address(0), alice, 5 ether, deadline, id, _sigs(_signMain(m), r256, ""));
        assertEq(alice.balance, 5 ether);
    }

    function test_largeWithdrawAcceptsEitherReserve() public {
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 5 ether, id);
        vault.withdraw(address(0), alice, 5 ether, deadline, id, _sigs(_signMain(m), "", _signReserve128(m)));
        assertEq(alice.balance, 5 ether);
    }

    function test_nativeReserveRejectedWhenVerifierSaysNo() public {
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 5 ether, id);
        bytes memory sig = ToySig.slh(reserve256Pk, m, 29792);
        _armNative(reserve256Pk, m, sig, false);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 5 ether, deadline, id, _sigs(_signMain(m), sig, ""));
    }

    function test_nativeReserveFailsClosedWhenBridgeRefuses() public {
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 5 ether, id);
        bytes memory sig = _signReserve256(m);
        bridge.setRefuseAll(true);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 5 ether, deadline, id, _sigs(_signMain(m), sig, ""));
        // The EVM reserve still works when the Native lane is unavailable.
        vault.withdraw(address(0), alice, 5 ether, deadline, id, _sigs(_signMain(m), "", _signReserve128(m)));
        assertEq(alice.balance, 5 ether);
    }

    function test_erc20WithdrawRespectsItsOwnLimit() public {
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(fusd), 50e6, id);
        vault.withdraw(address(fusd), alice, 50e6, deadline, id, _sigs(_signMain(m), "", ""));
        assertEq(fusd.balanceOf(alice), 50e6);
        id = _id();
        m = _withdrawMsg(address(fusd), 60e6, id);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(fusd), alice, 60e6, deadline, id, _sigs(_signMain(m), "", ""));
    }

    function test_unlistedTokenAlwaysNeedsEveryGroup() public {
        bytes32 id = _id();
        bytes memory m = vault.withdrawMessage(address(0xBEEF), alice, 1, id, deadline);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0xBEEF), alice, 1, deadline, id, _sigs(_signMain(m), "", ""));
    }

    function test_zeroAmountOfUnlistedAssetNeedsEveryGroup() public {
        // Otherwise one key could make the vault call transfer(to, 0) on any contract.
        bytes32 id = _id();
        bytes memory m = vault.withdrawMessage(address(0xBEEF), alice, 0, id, deadline);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0xBEEF), alice, 0, deadline, id, _sigs(_signMain(m), "", ""));
    }

    function test_preSignedRescueSurvivesThiefsWithdrawals() public {
        // The owner signs a rescue of everything above the limit ...
        bytes32 rescueId = _id();
        bytes memory rm = vault.withdrawMessage(address(0), ownerNewHome, 9 ether, rescueId, deadline);
        bytes[] memory rescue = _sigs(_signMain(rm), "", _signReserve128(rm));

        // ... while a thief with the MAIN key takes the limit and makes zero-amount withdrawals.
        bytes32 id = _id();
        bytes memory m = vault.withdrawMessage(address(0), thief, 1 ether, id, deadline);
        vault.withdraw(address(0), thief, 1 ether, deadline, id, _sigs(_signMain(m), "", ""));
        for (uint256 i; i < 3; ++i) {
            id = _id();
            m = vault.withdrawMessage(address(0), thief, 0, id, deadline);
            vault.withdraw(address(0), thief, 0, deadline, id, _sigs(_signMain(m), "", ""));
        }

        vault.withdraw(address(0), ownerNewHome, 9 ether, deadline, rescueId, rescue);
        assertEq(ownerNewHome.balance, 9 ether);
        assertEq(thief.balance, 1 ether);
    }

    function test_revertingFamilyCountsAsNoSignature() public {
        SwitchableFamily sw = new SwitchableFamily();
        ISignatureFamily[] memory fams = new ISignatureFamily[](2);
        fams[0] = sw;
        fams[1] = slh128;
        CutawayFactory f = new CutawayFactory(IBreakRegistry(address(registry)), fams);

        CutawayVault.Policy memory p = _defaultPolicy();
        CutawayVault.Module[] memory mods = new CutawayVault.Module[](2);
        mods[0] = CutawayVault.Module(sw, CutawayVault.Group.MAIN, hex"07");
        mods[1] = CutawayVault.Module(slh128, CutawayVault.Group.RESERVE, reserve128Pk);
        p.modules = mods;
        bytes memory cm = f.createMessage(registry, p, "sw");
        bytes[] memory cs = new bytes[](2);
        cs[0] = hex"07";
        cs[1] = _signReserve128(cm);
        CutawayVault v = CutawayVault(payable(f.createVault(registry, p, "sw", cs)));
        vm.deal(address(v), 1 ether);

        sw.setReverts(true);
        bytes32 id = _id();
        bytes memory m = v.withdrawMessage(address(0), alice, 0.5 ether, id, deadline);
        bytes[] memory s = new bytes[](2);
        s[0] = hex"07";
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        v.withdraw(address(0), alice, 0.5 ether, deadline, id, s);
        s[1] = _signReserve128(m);
        v.withdraw(address(0), alice, 0.5 ether, deadline, id, s);
        assertEq(alice.balance, 0.5 ether);
    }

    // ------------------------------------------------------------- cut-away

    function test_latticeBreakCutsAwayMainKey() public {
        _breakLattice(makeAddr("cryptanalyst"));
        assertEq(vault.mode(), 1);
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 0.1 ether, id);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, id, _sigs(_signMain(m), "", ""));
    }

    function test_afterLatticeBreakReserveAloneMovesEverything() public {
        _breakLattice(makeAddr("cryptanalyst"));
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 10 ether, id);
        vault.withdraw(address(0), alice, 10 ether, deadline, id, _sigs("", _signReserve256(m), ""));
        assertEq(alice.balance, 10 ether);
        assertEq(address(vault).balance, 0);
    }

    function test_hashBreakCutsAwayOnlyThatParameterSet() public {
        _breakSlh256(makeAddr("cryptanalyst"));
        assertEq(vault.mode(), 0); // the EVM 128s reserve keeps the reserve group alive
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 5 ether, id);
        bytes memory r256 = _signReserve256(m);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 5 ether, deadline, id, _sigs(_signMain(m), r256, ""));
        vault.withdraw(address(0), alice, 5 ether, deadline, id, _sigs(_signMain(m), "", _signReserve128(m)));
    }

    function test_bothHashSetsBrokenLeavesMainAlone() public {
        _breakSlh256(address(1));
        _breakSlh128(address(1));
        assertEq(vault.mode(), 2);
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 5 ether, id);
        vault.withdraw(address(0), alice, 5 ether, deadline, id, _sigs(_signMain(m), "", ""));
    }

    function test_everythingBrokenFreezes() public {
        _breakLattice(address(1));
        _breakSlh256(address(1));
        _breakSlh128(address(1));
        assertEq(vault.mode(), 3);
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 0.1 ether, id);
        bytes memory r256 = _signReserve256(m);
        vm.expectRevert(CutawayVault.Frozen.selector);
        vault.withdraw(address(0), alice, 0.1 ether, deadline, id, _sigs(_signMain(m), r256, _signReserve128(m)));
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

    function _reserveOnlyPolicy() internal view returns (CutawayVault.Policy memory p) {
        p = _defaultPolicy();
        CutawayVault.Module[] memory reserves = new CutawayVault.Module[](2);
        reserves[0] = p.modules[1];
        reserves[1] = p.modules[2];
        p.modules = reserves;
    }

    /// Owner queues `p` with MAIN + RESERVE(128s).
    function _propose(CutawayVault.Policy memory p) internal {
        bytes32 id = _id();
        bytes memory m = vault.policyMessage(vault.policyHash(p), id, deadline);
        bytes[] memory newSigs = _newSigs(p, m);
        vault.proposePolicy(p, deadline, id, _sigs(_signMain(m), "", _signReserve128(m)), newSigs);
    }

    /// Queues `p` as a recovery signed by the given current-key signatures (built by `signer`).
    function _recover(CutawayVault.Policy memory p, bool byMain, bool byReserve) internal {
        bytes32 id = _id();
        bytes memory m = vault.recoveryMessage(vault.policyHash(p), id, deadline);
        bytes[] memory newSigs = _newSigs(p, m);
        vault.proposeRecovery(
            p,
            deadline,
            id,
            _sigs(byMain ? _signMain(m) : bytes(""), "", byReserve ? _signReserve128(m) : bytes("")),
            newSigs
        );
    }

    function _cancel(bool byMain, bool byReserve) internal {
        bytes32 id = _id();
        bytes memory m = vault.cancelMessage(vault.pendingPolicyHash(), id, deadline);
        vault.cancelPolicy(
            deadline, id, _sigs(byMain ? _signMain(m) : bytes(""), "", byReserve ? _signReserve128(m) : bytes(""))
        );
    }

    function test_policyChangeWaitsForDelay() public {
        CutawayVault.Policy memory p = _policyWithLimit(3 ether);
        _propose(p);
        assertFalse(vault.pendingIsRecovery());
        vm.expectRevert(CutawayVault.TooEarly.selector);
        vault.applyPolicy(p);
        vm.warp(block.timestamp + 1 days);
        vault.applyPolicy(p);
        assertEq(vault.dailyLimit(address(0)), 3 ether);
        assertEq(vault.pendingPolicyHash(), bytes32(0));
    }

    function test_policyChangeNeedsEveryGroup() public {
        CutawayVault.Policy memory p = _policyWithLimit(3 ether);
        bytes32 id = _id();
        bytes memory m = vault.policyMessage(vault.policyHash(p), id, deadline);
        bytes[] memory newSigs = new bytes[](3);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.proposePolicy(p, deadline, id, _sigs(_signMain(m), "", ""), newSigs);
    }

    function test_newKeyMustProvePossession() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        p.modules[2].key = _bytes("someone else's key", 32);
        bytes32 id = _id();
        bytes memory m = vault.policyMessage(vault.policyHash(p), id, deadline);
        bytes[] memory newSigs = new bytes[](3);
        newSigs[0] = _signMain(m);
        newSigs[1] = _signReserve256(m);
        newSigs[2] = ToySig.slh(_bytes("wrong", 32), m, 7856);
        vm.expectRevert(abi.encodeWithSelector(CutawayVault.UnusableModule.selector, 2));
        vault.proposePolicy(p, deadline, id, _sigs(_signMain(m), "", _signReserve128(m)), newSigs);
    }

    function test_cannotAddKeyOfBrokenAlgorithm() public {
        _breakSlh128(address(1));
        CutawayVault.Policy memory p = _defaultPolicy();
        bytes32 id = _id();
        bytes memory m = vault.policyMessage(vault.policyHash(p), id, deadline);
        bytes[] memory newSigs = new bytes[](3);
        newSigs[0] = _signMain(m);
        newSigs[1] = _signReserve256(m);
        newSigs[2] = _signReserve128(m);
        bytes memory r256 = newSigs[1];
        vm.expectRevert(abi.encodeWithSelector(CutawayVault.UnusableModule.selector, 2));
        vault.proposePolicy(p, deadline, id, _sigs(_signMain(m), r256, ""), newSigs);
    }

    function test_cannotAddFamilyTheFactoryDoesNotAllow() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        p.modules[1] = CutawayVault.Module(mlRaw, CutawayVault.Group.RESERVE, _bytes("raw key", 2592));
        bytes32 id = _id();
        bytes memory m = vault.policyMessage(vault.policyHash(p), id, deadline);
        bytes[] memory newSigs = new bytes[](3);
        newSigs[0] = _signMain(m);
        newSigs[1] = ToySig.mlDsa(p.modules[1].key, m);
        newSigs[2] = _signReserve128(m);
        vm.expectRevert(abi.encodeWithSelector(CutawayVault.UnusableModule.selector, 1));
        vault.proposePolicy(p, deadline, id, _sigs(_signMain(m), "", _signReserve128(m)), newSigs);
    }

    function test_cannotPinAKeyTheAccountNoLongerHolds() public {
        // After an on-chain rotation the old key may stay in the vault, but cannot be bound anew.
        keyStatus.set(owner, true, 1, _bytes("rotated", 2592), true);
        CutawayVault.Policy memory p = _policyWithLimit(3 ether);
        bytes32 id = _id();
        bytes memory m = vault.policyMessage(vault.policyHash(p), id, deadline);
        bytes[] memory newSigs = _newSigs(p, m);
        vm.expectRevert(abi.encodeWithSelector(CutawayVault.UnusableModule.selector, 0));
        vault.proposePolicy(p, deadline, id, _sigs(_signMain(m), "", _signReserve128(m)), newSigs);
    }

    function test_badDelaysRejected() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        p.recoveryDelay = p.policyDelay - 1;
        bytes32 id = _id();
        bytes memory m = vault.policyMessage(vault.policyHash(p), id, deadline);
        bytes[] memory s = _sigs(_signMain(m), "", _signReserve128(m));
        bytes[] memory newSigs = _newSigs(p, m);
        vm.expectRevert(CutawayVault.BadPolicy.selector);
        vault.proposePolicy(p, deadline, id, s, newSigs);

        p.recoveryDelay = 30 days + 1;
        m = vault.policyMessage(vault.policyHash(p), id, deadline);
        s = _sigs(_signMain(m), "", _signReserve128(m));
        newSigs = _newSigs(p, m);
        vm.expectRevert(CutawayVault.BadPolicy.selector);
        vault.proposePolicy(p, deadline, id, s, newSigs);
    }

    function test_singleKeyCannotCancelNormalChange() public {
        CutawayVault.Policy memory p = _policyWithLimit(3 ether);
        _propose(p);
        bytes32 id = _id();
        bytes memory m = vault.cancelMessage(vault.pendingPolicyHash(), id, deadline);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.cancelPolicy(deadline, id, _sigs(_signMain(m), "", ""));
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.cancelPolicy(deadline, id, _sigs("", "", _signReserve128(m)));
        vm.warp(block.timestamp + 1 days);
        vault.applyPolicy(p);
        assertEq(vault.dailyLimit(address(0)), 3 ether);
    }

    function test_everyGroupCancelsNormalChange() public {
        CutawayVault.Policy memory p = _policyWithLimit(3 ether);
        _propose(p);
        _cancel(true, true);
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

    function test_applyRefusesPolicyWithNoLiveKey() public {
        // The owner queues "EVM reserve only"; that algorithm is broken during the delay.
        CutawayVault.Policy memory p = _defaultPolicy();
        CutawayVault.Module[] memory one = new CutawayVault.Module[](1);
        one[0] = p.modules[2];
        p.modules = one;
        _propose(p);
        _breakSlh128(address(1));
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(CutawayVault.Frozen.selector);
        vault.applyPolicy(p);
        assertEq(vault.modules().length, 3);
        assertEq(vault.mode(), 0);
    }

    function test_voluntaryCutAwayDropsMainKey() public {
        // After the November 2026 lattice findings an owner may choose to stop trusting lattices now.
        CutawayVault.Policy memory p = _reserveOnlyPolicy();
        _propose(p);
        vm.warp(block.timestamp + 1 days);
        vault.applyPolicy(p);
        assertEq(vault.modules().length, 2);
        assertEq(uint8(vault.modules()[0].group), uint8(CutawayVault.Group.RESERVE));
        assertEq(vault.mode(), 0, "only the reserve group is configured now");
    }

    // ------------------------------------------------------------- recovery

    /// The owner lost the QoreX device: a new account key replaces MAIN through the reserve alone.
    function test_recoveryAfterLostMainKey() public {
        bytes memory newPk = _bytes("owner's new ML-DSA key", 2592);
        CutawayVault.Policy memory p = _defaultPolicy();
        p.modules[0].key = _registerAccountKey(makeAddr("owner's new account"), newPk);

        _assertReserveAloneCannotChangePolicy(p);

        _recover(p, false, true);
        assertTrue(vault.pendingIsRecovery());
        assertEq(vault.recoverySigners(), 2);
        assertEq(vault.pendingPolicyEta(), block.timestamp + 7 days);

        vm.warp(block.timestamp + 7 days - 1);
        vm.expectRevert(CutawayVault.TooEarly.selector);
        vault.applyPolicy(p);
        vm.warp(block.timestamp + 1);
        vault.applyPolicy(p);
        assertFalse(vault.pendingIsRecovery());
        assertEq(vault.recoverySigners(), 0);
        _assertOnlyThisMainKeyWorks(newPk);
    }

    function test_recoveryVoidedWhenItsSigningAlgorithmBreaks() public {
        // A forger with the lattice key queues a recovery; the lattice break is proven during the
        // delay. The forged signature counts for nothing, so the recovery cannot apply.
        CutawayVault.Policy memory p = _policyWithLimit(3 ether);
        _recover(p, true, false);
        assertEq(vault.recoveryKeys(), 1);
        _breakLattice(address(1));
        vm.warp(block.timestamp + 7 days);
        vm.expectRevert(CutawayVault.RecoveryVoided.selector);
        vault.applyPolicy(p);
        // The reserve clears it.
        deadline = uint64(block.timestamp + 1 hours);
        _cancel(false, true);
        assertEq(vault.pendingPolicyHash(), bytes32(0));
        assertEq(vault.recoveryKeys(), 0);
    }

    function test_reserveRecoveryStillAppliesAfterLatticeBreak() public {
        CutawayVault.Policy memory p = _policyWithLimit(3 ether);
        _recover(p, false, true);
        assertEq(vault.recoveryKeys(), 4); // key 2, the SLH-DSA-SHA2-128s reserve
        _breakLattice(address(1));
        vm.warp(block.timestamp + 7 days);
        vault.applyPolicy(p);
        assertEq(vault.dailyLimit(address(0)), 3 ether);
        assertEq(vault.recoveryKeys(), 0);
    }

    function test_normalChangeIsNotSubjectToRecoveryCheck() public {
        // A normal change was signed by every live group; a later break of one group's algorithm
        // leaves it to the usual rule (some key of the new policy must be live).
        CutawayVault.Policy memory p = _policyWithLimit(3 ether);
        _propose(p);
        assertEq(vault.recoveryKeys(), 0);
        _breakLattice(address(1));
        vm.warp(block.timestamp + 1 days);
        vault.applyPolicy(p);
        assertEq(vault.dailyLimit(address(0)), 3 ether);
    }

    function _assertReserveAloneCannotChangePolicy(CutawayVault.Policy memory p) internal {
        bytes32 id = _id();
        bytes memory m = vault.policyMessage(vault.policyHash(p), id, deadline);
        bytes[] memory newSigs = _newSigs(p, m);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.proposePolicy(p, deadline, id, _sigs("", "", _signReserve128(m)), newSigs);
    }

    function _assertOnlyThisMainKeyWorks(bytes memory pk) internal {
        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes32 id = _id();
        bytes memory m = vault.withdrawMessage(address(0), alice, 0.5 ether, id, dl);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.5 ether, dl, id, _sigs(_signMain(m), "", ""));
        vault.withdraw(address(0), alice, 0.5 ether, dl, id, _sigs(_signMainWith(pk, m), "", ""));
        assertEq(alice.balance, 0.5 ether);
    }

    /// A thief with the MAIN key queues a recovery that drops the reserve; the owner's reserve cancels it.
    function test_reserveCancelsThiefsRecovery() public {
        CutawayVault.Policy memory p = _defaultPolicy();
        CutawayVault.Module[] memory one = new CutawayVault.Module[](1);
        one[0] = p.modules[0];
        p.modules = one;
        p.dailyLimits[0] = 1_000 ether;
        _recover(p, true, false);
        assertEq(vault.recoverySigners(), 1);

        // The group that signed the recovery cannot cancel it.
        bytes32 id = _id();
        bytes memory m = vault.cancelMessage(vault.pendingPolicyHash(), id, deadline);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.cancelPolicy(deadline, id, _sigs(_signMain(m), "", ""));

        _cancel(false, true);
        assertEq(vault.pendingPolicyHash(), bytes32(0));
        vm.warp(block.timestamp + 7 days);
        vm.expectRevert(CutawayVault.NoPendingPolicy.selector);
        vault.applyPolicy(p);
    }

    function test_recoveryCannotReplacePendingChange() public {
        _propose(_policyWithLimit(3 ether));
        CutawayVault.Policy memory p = _reserveOnlyPolicy();
        bytes32 id = _id();
        bytes memory m = vault.recoveryMessage(vault.policyHash(p), id, deadline);
        bytes[] memory newSigs = _newSigs(p, m);
        vm.expectRevert(CutawayVault.PendingChange.selector);
        vault.proposeRecovery(p, deadline, id, _sigs(_signMain(m), "", ""), newSigs);
    }

    function test_recoveryCannotReplacePendingRecovery() public {
        _recover(_reserveOnlyPolicy(), false, true);
        CutawayVault.Policy memory p = _policyWithLimit(1_000 ether);
        bytes32 id = _id();
        bytes memory m = vault.recoveryMessage(vault.policyHash(p), id, deadline);
        bytes[] memory newSigs = _newSigs(p, m);
        vm.expectRevert(CutawayVault.PendingChange.selector);
        vault.proposeRecovery(p, deadline, id, _sigs(_signMain(m), "", ""), newSigs);
    }

    function test_normalChangeReplacesPendingRecovery() public {
        CutawayVault.Policy memory hostile = _policyWithLimit(1_000 ether);
        _recover(hostile, true, false);
        CutawayVault.Policy memory p = _policyWithLimit(2 ether);
        _propose(p);
        assertFalse(vault.pendingIsRecovery());
        assertEq(vault.pendingPolicyHash(), vault.policyHash(p));
        vm.warp(block.timestamp + 7 days);
        vm.expectRevert(CutawayVault.PolicyMismatch.selector);
        vault.applyPolicy(hostile);
        vault.applyPolicy(p);
        assertEq(vault.dailyLimit(address(0)), 2 ether);
    }

    function test_recoveryNeedsAValidSignature() public {
        CutawayVault.Policy memory p = _reserveOnlyPolicy();
        bytes32 id = _id();
        bytes memory m = vault.recoveryMessage(vault.policyHash(p), id, deadline);
        bytes[] memory newSigs = _newSigs(p, m);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.proposeRecovery(p, deadline, id, _sigs(_signMainWith(_bytes("x", 2592), m), "", ""), newSigs);
    }

    function test_recoverySignatureIsNotAPolicySignature() public {
        // A text signed for "change policy" cannot queue a recovery, and the other way round.
        CutawayVault.Policy memory p = _policyWithLimit(3 ether);
        bytes32 id = _id();
        bytes memory pm = vault.policyMessage(vault.policyHash(p), id, deadline);
        bytes[] memory newSigs = _newSigs(p, pm);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.proposeRecovery(p, deadline, id, _sigs(_signMain(pm), "", ""), newSigs);
    }

    function test_cancelWithoutPendingFails() public {
        bytes32 id = _id();
        bytes memory m = vault.cancelMessage(bytes32(0), id, deadline);
        vm.expectRevert(CutawayVault.NoPendingPolicy.selector);
        vault.cancelPolicy(deadline, id, _sigs(_signMain(m), "", _signReserve128(m)));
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
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), amount, id);
        if (amount > 1 ether) vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, amount, deadline, id, _sigs(_signMain(m), "", ""));
    }

    function testFuzz_anyCorruptedSignatureFails(uint16 pos, uint8 bitSeed) public {
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), 0.5 ether, id);
        bytes memory sig = _signMain(m);
        // The pinned public key (2,592 bytes) and the toy scheme's checked bytes after it.
        uint256 p = bound(pos, 0, 2592 + 31);
        sig[p] = bytes1(uint8(sig[p]) ^ uint8(1 << (bitSeed % 8)));
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, 0.5 ether, deadline, id, _sigs(sig, "", ""));
    }

    function testFuzz_signatureBoundToAmount(uint256 signed, uint256 sent) public {
        signed = bound(signed, 1, 1 ether);
        sent = bound(sent, 1, 1 ether);
        vm.assume(signed != sent);
        bytes32 id = _id();
        bytes memory m = _withdrawMsg(address(0), signed, id);
        vm.expectRevert(CutawayVault.NotAuthorised.selector);
        vault.withdraw(address(0), alice, sent, deadline, id, _sigs(_signMain(m), "", ""));
    }
}
