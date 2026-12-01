// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// Shared helpers for test/audit/*: regression tests for the findings of the December 2026 self-audit.
//
// Convention in this folder:
//   test_BUG_<id>_*   the proof of concept for a finding, named after the bug. It asserts the SECURE
//                     property: it failed while the bug existed and now guards the fix.
//   test_SAFE_*       a property the audit checked and found to hold.
// Run only these: forge test --match-path "test/audit/*"

import {CutawayBase} from "../utils/CutawayBase.sol";
import {CutawayVault} from "../../src/CutawayVault.sol";
import {ISignatureFamily} from "../../src/interfaces/ISignatureFamily.sol";

/// @dev A family anyone can deploy: accepts every key and every signature and reports whatever
///      name and algorithm it was given. The factory's family allowlist keeps it out of vaults.
contract AlwaysTrueFamily is ISignatureFamily {
    bytes32 public immutable alg;
    string private _name;

    constructor(bytes32 alg_, string memory name_) {
        alg = alg_;
        _name = name_;
    }

    function algorithm() external view returns (bytes32) {
        return alg;
    }

    function name() external view returns (string memory) {
        return _name;
    }

    function assumption() external pure returns (string memory) {
        return "lattice";
    }

    function checkKey(bytes calldata) external pure returns (bool) {
        return true;
    }

    function verify(bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        return true;
    }
}

abstract contract AuditBase is CutawayBase {
    /// Holds ONE live key: the owner's MAIN (ML-DSA-87) key, i.e. the silent lattice forger of THREAT_MODEL A2.
    address payable internal thief = payable(makeAddr("thief"));
    /// The owner's escape address (a fresh vault, a new account...).
    address payable internal ownerNewHome = payable(makeAddr("ownerNewHome"));
    address payable internal stranger = payable(makeAddr("stranger"));

    function _dl() internal view returns (uint64) {
        return uint64(block.timestamp + 1 hours);
    }

    /// Thief tries to withdraw `amount` of QOR to itself with the MAIN key alone, under its own id.
    function _thiefTakes(CutawayVault v, uint256 amount) internal returns (bool) {
        uint64 d = _dl();
        bytes32 id = _id();
        bytes memory m = v.withdrawMessage(address(0), thief, amount, id, d);
        bytes[] memory sigs = new bytes[](v.modules().length);
        sigs[0] = _signMain(m);
        try v.withdraw(address(0), thief, amount, d, id, sigs) {
            return true;
        } catch {
            return false;
        }
    }

    /// Thief tries to cancel whatever is queued, with the MAIN key alone.
    function _thiefCancels(CutawayVault v) internal returns (bool) {
        uint64 d = _dl();
        bytes32 id = _id();
        bytes memory m = v.cancelMessage(v.pendingPolicyHash(), id, d);
        try v.cancelPolicy(d, id, _sigs(_signMain(m), "", "")) {
            return true;
        } catch {
            return false;
        }
    }

    /// Owner queues `p` with MAIN + RESERVE(128s); every new key proves possession.
    function _ownerProposes(CutawayVault v, CutawayVault.Policy memory p) internal {
        uint64 d = _dl();
        bytes32 id = _id();
        bytes memory m = v.policyMessage(v.policyHash(p), id, d);
        bytes[] memory newSigs = _newSigs(p, m);
        v.proposePolicy(p, d, id, _sigs(_signMain(m), "", _signReserve128(m)), newSigs);
    }

    /// The owner's voluntary cut-away (README: "an owner can drop the lattice key voluntarily at any time").
    function _reserveOnlyPolicy() internal view returns (CutawayVault.Policy memory p) {
        p = _defaultPolicy();
        CutawayVault.Module[] memory reserves = new CutawayVault.Module[](2);
        reserves[0] = p.modules[1];
        reserves[1] = p.modules[2];
        p.modules = reserves;
    }

    /// A one-key policy whose only key is a `fake` module carrying `boundKey`.
    function _fakePolicy(ISignatureFamily fake, bytes memory boundKey)
        internal
        pure
        returns (CutawayVault.Policy memory p)
    {
        p.modules = new CutawayVault.Module[](1);
        p.modules[0] = CutawayVault.Module(fake, CutawayVault.Group.MAIN, boundKey);
        p.assets = new address[](0);
        p.dailyLimits = new uint256[](0);
    }
}
