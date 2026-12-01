// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {console} from "forge-std/console.sol";
import {SlhDsaSha2_128s} from "../../src/slh/SlhDsaSha2_128s.sol";
import {SlhDsaSha2_128sVerifier} from "../../src/slh/SlhDsaSha2_128sVerifier.sol";
import {SlhCase, SlhVectors} from "./SlhVectors.sol";

/// @dev Measures the library call alone, in a fresh call frame, the way a consuming contract
///      would run it once its arguments are in memory.
contract SlhGasProbe {
    function measure(bytes memory pk, bytes memory ctx, bytes memory message, bytes memory sig, bool internal_)
        external
        view
        returns (bool ok, uint256 gasUsed)
    {
        uint256 start = gasleft();
        ok = internal_
            ? SlhDsaSha2_128s.verifyInternal(pk, message, sig)
            : SlhDsaSha2_128s.verifyWithContext(pk, ctx, message, sig);
        gasUsed = start - gasleft();
    }
}

contract SlhDsaSha2_128sGasTest is SlhVectors {
    SlhGasProbe internal probe;
    SlhDsaSha2_128sVerifier internal verifier;

    bytes internal pk;
    bytes internal message;
    bytes internal sig;

    function setUp() public {
        probe = new SlhGasProbe();
        verifier = new SlhDsaSha2_128sVerifier();
        SlhCase memory c = _nobleCase("key0 32-byte digest");
        (pk, message, sig) = (c.pk, c.message, c.sig);
    }

    /// @dev Gas of one library verification (gasleft delta) for every valid vector, plus the
    ///      spread. Message length only adds the H_msg cost; the rest depends on the digest.
    function test_gas_libraryVerifyAcrossVectors() public view {
        SlhCase[] memory noble = _nobleCases();
        SlhCase[] memory acvp = _acvpCases();
        uint256 count;
        uint256 total;
        uint256 lowest = type(uint256).max;
        uint256 highest;
        for (uint256 i; i < noble.length + acvp.length; ++i) {
            SlhCase memory c = i < noble.length ? noble[i] : acvp[i - noble.length];
            if (!c.expected) continue;
            (bool ok, uint256 used) = probe.measure(c.pk, c.context, c.message, c.sig, _isInternal(c));
            assertTrue(ok, c.label);
            console.log(used, c.message.length, c.label);
            ++count;
            total += used;
            if (used < lowest) lowest = used;
            if (used > highest) highest = used;
        }
        console.log("valid vectors measured:", count);
        console.log("library verify gas min:", lowest);
        console.log("library verify gas avg:", total / count);
        console.log("library verify gas max:", highest);
    }

    /// @dev One call to the deployed verifier, measured from the caller (ABI encoding, calldata
    ///      copy and call overhead included, transaction calldata cost not).
    function test_gas_verifierCall() public view {
        bytes memory p = pk;
        bytes memory m = message;
        bytes memory s = sig;
        uint256 start = gasleft();
        bool ok = verifier.verify(p, m, s);
        uint256 used = start - gasleft();
        assertTrue(ok);
        console.log("verifier.verify gas (32-byte message):", used);
    }

    /// @dev Snapshot-friendly: metering covers only the verifier call, so `forge snapshot`
    ///      tracks verification cost over time.
    function test_gas_snapshotVerify() public {
        vm.pauseGasMetering();
        bytes memory p = pk;
        bytes memory m = message;
        bytes memory s = sig;
        vm.resumeGasMetering();
        bool ok = verifier.verify(p, m, s);
        vm.pauseGasMetering();
        assertTrue(ok);
        vm.resumeGasMetering();
    }
}
