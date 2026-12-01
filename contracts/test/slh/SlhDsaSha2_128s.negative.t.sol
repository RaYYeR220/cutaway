// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SlhDsaSha2_128s} from "../../src/slh/SlhDsaSha2_128s.sol";
import {SlhDsaSha2_128sVerifier} from "../../src/slh/SlhDsaSha2_128sVerifier.sol";
import {SlhCase, SlhVectors} from "./SlhVectors.sol";

/// @notice Tampering and malformed input: every case must come back false, never revert.
contract SlhDsaSha2_128sNegativeTest is SlhVectors {
    uint256 internal constant SIG_BYTES = 7856;

    bytes internal pk;
    bytes internal message;
    bytes internal sig;

    bytes internal ctxPk;
    bytes internal ctx;
    bytes internal ctxMessage;
    bytes internal ctxSig;

    function setUp() public {
        SlhCase memory c = _nobleCase("key0 32-byte digest");
        (pk, message, sig) = (c.pk, c.message, c.sig);
        SlhCase memory k = _nobleCase("key2 short context");
        (ctxPk, ctx, ctxMessage, ctxSig) = (k.pk, k.context, k.message, k.sig);
    }

    function test_baselinesVerify() public view {
        assertTrue(SlhDsaSha2_128s.verify(pk, message, sig));
        assertTrue(SlhDsaSha2_128s.verifyWithContext(ctxPk, ctx, ctxMessage, ctxSig));
    }

    // ---- single-bit flips -----------------------------------------------------------------

    function testFuzz_signatureBitFlipFails(uint256 bit) public view {
        bit = bound(bit, 0, SIG_BYTES * 8 - 1);
        bytes memory s = sig;
        _flip(s, bit);
        assertFalse(SlhDsaSha2_128s.verify(pk, message, s));
    }

    function testFuzz_messageBitFlipFails(uint256 bit) public view {
        bit = bound(bit, 0, message.length * 8 - 1);
        bytes memory m = message;
        _flip(m, bit);
        assertFalse(SlhDsaSha2_128s.verify(pk, m, sig));
    }

    function testFuzz_publicKeyBitFlipFails(uint256 bit) public view {
        bit = bound(bit, 0, 255);
        bytes memory p = pk;
        _flip(p, bit);
        assertFalse(SlhDsaSha2_128s.verify(p, message, sig));
    }

    function testFuzz_contextBitFlipFails(uint256 bit) public view {
        bit = bound(bit, 0, ctx.length * 8 - 1);
        bytes memory c = ctx;
        _flip(c, bit);
        assertFalse(SlhDsaSha2_128s.verifyWithContext(ctxPk, c, ctxMessage, ctxSig));
    }

    /// @dev One flip at the edges of every part of the signature: R, each FORS secret and auth
    ///      path, and per hypertree layer the WOTS+ chains (message and checksum) and auth path.
    function test_flipInEverySignatureSegmentFails() public view {
        uint256[] memory offsets = new uint256[](4 + 14 * 2 + 7 * 5);
        uint256 n;
        offsets[n++] = 0; // R
        offsets[n++] = 15;
        for (uint256 t; t < 14; ++t) {
            uint256 tree = 16 + t * 208;
            offsets[n++] = tree; // FORS secret value
            offsets[n++] = tree + 207; // last auth node
        }
        for (uint256 layer; layer < 7; ++layer) {
            uint256 xmss = 2928 + layer * 704;
            offsets[n++] = xmss; // first chain
            offsets[n++] = xmss + 31 * 16 + 15; // last message chain
            offsets[n++] = xmss + 32 * 16; // first checksum chain
            offsets[n++] = xmss + 560; // first auth node
            offsets[n++] = xmss + 703; // last auth node
        }
        offsets[n++] = SIG_BYTES - 1;
        offsets[n++] = SIG_BYTES / 2;
        for (uint256 i; i < n; ++i) {
            for (uint256 b; b < 8; b += 7) {
                bytes memory s = sig;
                _flip(s, offsets[i] * 8 + b);
                assertFalse(SlhDsaSha2_128s.verify(pk, message, s), vm.toString(offsets[i]));
            }
        }
    }

    // ---- wrong lengths ----------------------------------------------------------------------

    function testFuzz_wrongSignatureLengthReturnsFalse(uint256 len) public view {
        len = bound(len, 0, SIG_BYTES * 2);
        if (len == SIG_BYTES) len = SIG_BYTES + 1;
        bytes memory s = new bytes(len);
        bytes memory valid = sig;
        for (uint256 i; i < len && i < SIG_BYTES; ++i) {
            s[i] = valid[i];
        }
        assertFalse(SlhDsaSha2_128s.verify(pk, message, s));
    }

    function testFuzz_wrongPublicKeyLengthReturnsFalse(uint256 len) public view {
        len = bound(len, 0, 96);
        if (len == 32) len = 33;
        bytes memory p = new bytes(len);
        bytes memory valid = pk;
        for (uint256 i; i < len && i < 32; ++i) {
            p[i] = valid[i];
        }
        assertFalse(SlhDsaSha2_128s.verify(p, message, sig));
    }

    function test_truncatedAndExtendedSignatureReturnFalse() public view {
        bytes memory valid = sig;
        bytes memory shorter = new bytes(SIG_BYTES - 1);
        for (uint256 i; i < shorter.length; ++i) {
            shorter[i] = valid[i];
        }
        assertFalse(SlhDsaSha2_128s.verify(pk, message, shorter));
        assertFalse(SlhDsaSha2_128s.verify(pk, message, bytes.concat(valid, bytes1(0))));
    }

    function test_contextLongerThan255ReturnsFalse() public {
        bytes memory longCtx = new bytes(256);
        assertFalse(SlhDsaSha2_128s.verifyWithContext(ctxPk, longCtx, ctxMessage, ctxSig));
        SlhDsaSha2_128sVerifier verifier = new SlhDsaSha2_128sVerifier();
        assertFalse(verifier.verifyWithContext(ctxPk, longCtx, ctxMessage, ctxSig));
    }

    function test_emptyInputsReturnFalse() public {
        assertFalse(SlhDsaSha2_128s.verify("", "", ""));
        assertFalse(SlhDsaSha2_128s.verifyWithContext("", "", "", ""));
        assertFalse(SlhDsaSha2_128s.verifyInternal("", "", ""));
        SlhDsaSha2_128sVerifier verifier = new SlhDsaSha2_128sVerifier();
        assertFalse(verifier.verify("", "", ""));
    }

    // ---- garbage and substitution -----------------------------------------------------------

    function testFuzz_randomSignatureReturnsFalse(bytes32 seed) public view {
        bytes memory s = _noise(seed, SIG_BYTES);
        bytes memory p = _noise(keccak256(abi.encode(seed)), 32);
        assertFalse(SlhDsaSha2_128s.verify(p, message, s));
        assertFalse(SlhDsaSha2_128s.verify(pk, message, s));
    }

    function testFuzz_otherMessageFails(bytes memory other) public view {
        vm.assume(keccak256(other) != keccak256(message));
        assertFalse(SlhDsaSha2_128s.verify(pk, other, sig));
    }

    function test_signatureUnderAnotherKeyFails() public view {
        assertFalse(SlhDsaSha2_128s.verify(ctxPk, message, sig));
        // Same seed, other root and the other way round.
        bytes memory mixed = bytes.concat(_slice(pk, 0, 16), _slice(ctxPk, 16, 16));
        assertFalse(SlhDsaSha2_128s.verify(mixed, message, sig));
        mixed = bytes.concat(_slice(ctxPk, 0, 16), _slice(pk, 16, 16));
        assertFalse(SlhDsaSha2_128s.verify(mixed, message, sig));
    }

    function test_freeMemoryPointerIsRestored() public view {
        uint256 before;
        uint256 afterwards;
        bytes memory p = pk;
        bytes memory m = message;
        bytes memory s = sig;
        assembly {
            before := mload(0x40)
        }
        bool ok = SlhDsaSha2_128s.verify(p, m, s);
        assembly {
            afterwards := mload(0x40)
        }
        assertTrue(ok);
        assertEq(afterwards, before);
    }

    // ---- helpers ----------------------------------------------------------------------------

    function _flip(bytes memory data, uint256 bit) internal pure {
        data[bit / 8] ^= bytes1(uint8(1) << uint8(bit % 8));
    }

    function _noise(bytes32 seed, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; i += 32) {
            bytes32 word = keccak256(abi.encode(seed, i));
            for (uint256 j; j < 32 && i + j < len; ++j) {
                out[i + j] = word[j];
            }
        }
    }

    function _slice(bytes memory data, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = data[start + i];
        }
    }
}
