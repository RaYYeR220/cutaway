// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// AUDIT: properties checked and found to HOLD. These tests PASS.

import {AuditBase} from "./AuditBase.sol";
import {SlhVectors, SlhCase} from "../slh/SlhVectors.sol";
import {SlhDsaSha2_128s} from "../../src/slh/SlhDsaSha2_128s.sol";
import {SlhDsaSha2_128sVerifier} from "../../src/slh/SlhDsaSha2_128sVerifier.sol";
import {CutawayVault} from "../../src/CutawayVault.sol";

contract AuditSafeChecksTest is AuditBase, SlhVectors {
    SlhDsaSha2_128sVerifier internal verifier;
    SlhCase internal c;

    function setUp() public override {
        super.setUp();
        verifier = new SlhDsaSha2_128sVerifier();
        c = _nobleCase("key0 32-byte digest");
    }

    /// The verifier writes only at/above the free memory pointer and the 0x00 scratch word: objects
    /// the caller allocated earlier (here a sentinel placed right after the signature, where the last
    /// auth-path mload over-reads 16 bytes) stay intact, and adversarial bytes there do not change the result.
    function test_SAFE_slhDoesNotTouchCallerMemoryAndIgnoresOverRead() public view {
        bytes memory pk = c.pk;
        bytes memory m = c.message;
        bytes memory sig = c.sig; // fresh copy; the next allocation sits right after it
        bytes memory sentinel = new bytes(64);
        for (uint256 i; i < 64; ++i) {
            sentinel[i] = bytes1(uint8(0xA5));
        }
        bytes32 before = keccak256(abi.encodePacked(pk, m, sig, sentinel));
        assertTrue(SlhDsaSha2_128s.verify(pk, m, sig));
        assertEq(keccak256(abi.encodePacked(pk, m, sig, sentinel)), before, "caller memory changed");
        for (uint256 i; i < 64; ++i) {
            sentinel[i] = bytes1(uint8(i * 7 + 1));
        }
        assertTrue(SlhDsaSha2_128s.verify(pk, m, sig), "result depends on bytes past the signature");
    }

    /// Starving the verifier of gas can make it revert, never turn a valid signature into `false`.
    function testFuzz_SAFE_slhGasStarvationNeverReturnsFalseForValidSig(uint256 g) public view {
        g = bound(g, 30_000, 1_200_000);
        try verifier.verify{gas: g}(c.pk, c.message, c.sig) returns (bool ok) {
            assertTrue(ok, "valid signature reported false under gas pressure");
        } catch {}
    }

    /// Degenerate signatures (all zero, all 0xff, R-only garbage) never verify and never revert.
    function test_SAFE_slhDegenerateSignaturesReturnFalse() public view {
        bytes memory zero = new bytes(7856);
        bytes memory ones = new bytes(7856);
        for (uint256 i; i < 7856; ++i) {
            ones[i] = 0xff;
        }
        assertFalse(SlhDsaSha2_128s.verify(c.pk, c.message, zero));
        assertFalse(SlhDsaSha2_128s.verify(c.pk, c.message, ones));
        assertFalse(SlhDsaSha2_128s.verify(new bytes(32), c.message, zero));
        bytes memory rSwap = c.sig;
        rSwap[0] ^= 0x01;
        assertFalse(SlhDsaSha2_128s.verify(c.pk, c.message, rSwap));
    }

    /// Signed texts of different actions never coincide, so no signature crosses actions.
    function testFuzz_SAFE_actionTextsAreDisjoint(address a, address to, uint256 amt, bytes32 id, uint64 d, bytes32 h)
        public
    {
        CutawayVault vault = _createVault(_defaultPolicy(), "audit-safe");
        bytes32[5] memory t;
        t[0] = keccak256(vault.withdrawMessage(a, to, amt, id, d));
        t[1] = keccak256(vault.policyMessage(h, id, d));
        t[2] = keccak256(vault.recoveryMessage(h, id, d));
        t[3] = keccak256(vault.cancelMessage(h, id, d));
        t[4] = keccak256(factory.createMessage(registry, _defaultPolicy(), h));
        for (uint256 i; i < 5; ++i) {
            for (uint256 j = i + 1; j < 5; ++j) {
                assertTrue(t[i] != t[j]);
            }
        }
    }

    /// A clone cannot be re-initialised and the implementation cannot be initialised at all.
    function test_SAFE_initializeLocked() public {
        CutawayVault vault = _createVault(_defaultPolicy(), "audit-init");
        CutawayVault impl = CutawayVault(payable(factory.implementation()));
        CutawayVault.Policy memory p = _defaultPolicy();
        vm.expectRevert(CutawayVault.AlreadyInitialized.selector);
        vault.initialize(registry, p);
        vm.expectRevert(CutawayVault.AlreadyInitialized.selector);
        impl.initialize(registry, p);
    }
}
