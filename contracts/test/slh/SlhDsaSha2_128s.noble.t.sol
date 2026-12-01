// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SlhDsaSha2_128s} from "../../src/slh/SlhDsaSha2_128s.sol";
import {SlhDsaSha2_128sVerifier} from "../../src/slh/SlhDsaSha2_128sVerifier.sol";
import {SlhCase, SlhVectors} from "./SlhVectors.sol";

/// @notice Signatures produced by noble-post-quantum 0.7.1 (contracts/tools/gen-slh-vectors.mjs).
contract SlhDsaSha2_128sNobleTest is SlhVectors {
    SlhDsaSha2_128sVerifier internal verifier;

    function setUp() public {
        verifier = new SlhDsaSha2_128sVerifier();
    }

    function test_noble_everySignatureVerifies() public view {
        SlhCase[] memory cases = _nobleCases();
        assertEq(cases.length, 12, "vector count");
        for (uint256 i; i < cases.length; ++i) {
            SlhCase memory c = cases[i];
            if (_isInternal(c)) {
                assertTrue(SlhDsaSha2_128s.verifyInternal(c.pk, c.message, c.sig), c.label);
            } else {
                assertTrue(SlhDsaSha2_128s.verifyWithContext(c.pk, c.context, c.message, c.sig), c.label);
            }
        }
    }

    /// @dev verify(), verifyWithContext() with an empty context and verifyInternal() over the
    ///      framed message are the same check.
    function test_noble_entryPointsAgree() public view {
        SlhCase[] memory cases = _nobleCases();
        for (uint256 i; i < cases.length; ++i) {
            SlhCase memory c = cases[i];
            if (_isInternal(c)) continue;
            assertTrue(SlhDsaSha2_128s.verifyInternal(c.pk, _framed(c.context, c.message), c.sig), c.label);
            if (c.context.length == 0) {
                assertTrue(SlhDsaSha2_128s.verify(c.pk, c.message, c.sig), c.label);
                assertTrue(SlhDsaSha2_128s.verifyWithContext(c.pk, "", c.message, c.sig), c.label);
            }
        }
    }

    function test_noble_verifierContract() public view {
        assertEq(verifier.PARAM_SET(), "SLH-DSA-SHA2-128s");
        SlhCase[] memory cases = _nobleCases();
        for (uint256 i; i < cases.length; ++i) {
            SlhCase memory c = cases[i];
            if (_isInternal(c)) continue;
            assertTrue(verifier.verifyWithContext(c.pk, c.context, c.message, c.sig), c.label);
            assertEq(verifier.verify(c.pk, c.message, c.sig), c.context.length == 0, c.label);
        }
    }

    function test_noble_contextIsBound() public view {
        SlhCase memory c = _nobleCase("key2 short context");
        assertTrue(SlhDsaSha2_128s.verifyWithContext(c.pk, c.context, c.message, c.sig));
        assertFalse(SlhDsaSha2_128s.verify(c.pk, c.message, c.sig), "context dropped");
        assertFalse(SlhDsaSha2_128s.verifyWithContext(c.pk, "cutaway/v2", c.message, c.sig), "other context");
        // Moving bytes between context and message changes the length byte in M'.
        assertFalse(
            SlhDsaSha2_128s.verifyWithContext(c.pk, "cutaway/v", bytes.concat("1", c.message), c.sig), "shifted"
        );

        SlhCase memory plain = _nobleCase("key0 text");
        assertFalse(SlhDsaSha2_128s.verifyWithContext(plain.pk, "x", plain.message, plain.sig), "context added");
    }

    /// @dev A pure signature is not valid for the internal interface over the raw message, and an
    ///      internal signature is not valid as a pure one.
    function test_noble_interfacesAreSeparated() public view {
        SlhCase memory pure_ = _nobleCase("key0 text");
        assertFalse(SlhDsaSha2_128s.verifyInternal(pure_.pk, pure_.message, pure_.sig));

        SlhCase memory internal_ = _nobleCase("key1 internal interface");
        assertFalse(SlhDsaSha2_128s.verify(internal_.pk, internal_.message, internal_.sig));
    }

    function test_noble_signatureUnderAnotherKeyFails() public view {
        SlhCase memory a = _nobleCase("key0 32-byte digest");
        SlhCase memory b = _nobleCase("key1 hedged short message");
        assertTrue(keccak256(a.pk) != keccak256(b.pk));
        assertFalse(SlhDsaSha2_128s.verify(b.pk, a.message, a.sig));
        assertFalse(SlhDsaSha2_128s.verify(a.pk, b.message, b.sig));
        // Right key, someone else's message.
        assertFalse(SlhDsaSha2_128s.verify(a.pk, b.message, a.sig));
    }
}
