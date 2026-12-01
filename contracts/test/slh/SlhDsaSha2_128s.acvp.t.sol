// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {console} from "forge-std/console.sol";
import {SlhDsaSha2_128s} from "../../src/slh/SlhDsaSha2_128s.sol";
import {SlhCase, SlhVectors} from "./SlhVectors.sol";

/// @notice NIST ACVP SLH-DSA sigVer (FIPS 205) cases for SLH-DSA-SHA2-128s:
///         the internal interface and the external interface with pure (non pre-hashed) messages.
contract SlhDsaSha2_128sAcvpTest is SlhVectors {
    function test_acvp_internalInterface() public view {
        (uint256 total, uint256 matched) = _run(true);
        assertEq(total, 14, "internal cases");
        assertEq(matched, total, "internal cases matching the expected result");
    }

    function test_acvp_externalPure() public view {
        (uint256 total, uint256 matched) = _run(false);
        assertEq(total, 14, "external/pure cases");
        assertEq(matched, total, "external/pure cases matching the expected result");
    }

    /// @dev The valid external cases also pass through verifyInternal with M' framed by hand,
    ///      and through verify() when their context is empty.
    function test_acvp_validCasesThroughEveryEntryPoint() public view {
        SlhCase[] memory cases = _acvpCases();
        uint256 valid;
        for (uint256 i; i < cases.length; ++i) {
            SlhCase memory c = cases[i];
            if (!c.expected) continue;
            ++valid;
            bytes memory mPrime = _isInternal(c) ? c.message : _framed(c.context, c.message);
            assertTrue(SlhDsaSha2_128s.verifyInternal(c.pk, mPrime, c.sig), c.label);
            if (!_isInternal(c) && c.context.length == 0) {
                assertTrue(SlhDsaSha2_128s.verify(c.pk, c.message, c.sig), c.label);
            }
        }
        assertEq(valid, 4, "valid ACVP cases");
    }

    function _run(bool internalInterface) internal view returns (uint256 total, uint256 matched) {
        SlhCase[] memory cases = _acvpCases();
        uint256 accepted;
        for (uint256 i; i < cases.length; ++i) {
            SlhCase memory c = cases[i];
            if (_isInternal(c) != internalInterface) continue;
            ++total;
            bool got = internalInterface
                ? SlhDsaSha2_128s.verifyInternal(c.pk, c.message, c.sig)
                : SlhDsaSha2_128s.verifyWithContext(c.pk, c.context, c.message, c.sig);
            if (got == c.expected) {
                ++matched;
                if (got) ++accepted;
            } else {
                console.log("mismatch:", c.label);
            }
        }
        console.log(internalInterface ? "ACVP internal:" : "ACVP external/pure:", matched, "/", total);
        console.log("  valid signatures accepted:", accepted);
    }
}
