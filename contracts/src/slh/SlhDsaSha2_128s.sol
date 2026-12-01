// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title SLH-DSA-SHA2-128s signature verification
/// @notice Verifies FIPS 205 (SLH-DSA, the standardised SPHINCS+) signatures for the
///         SLH-DSA-SHA2-128s parameter set: n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14,
///         lg_w = 4, m = 30. Public keys are 32 bytes (PK.seed || PK.root) and signatures are
///         7,856 bytes (R || SIG_FORS || SIG_HT).
///
///         Three entry points:
///         - `verify`             pure SLH-DSA.Verify with an empty context (FIPS 205 Alg. 24),
///                                M' = 0x00 || 0x00 || M.
///         - `verifyWithContext`  the same with an application context of up to 255 bytes,
///                                M' = 0x00 || len(ctx) || ctx || M.
///         - `verifyInternal`     slh_verify_internal (Alg. 20) over a caller-built M'.
///         HashSLH-DSA (the pre-hash variant, domain byte 0x01) is not implemented.
///
///         Every hash goes through the SHA-256 precompile at address 0x02, as FIPS 205 §11.2.1
///         prescribes for security category 1:
///           H_msg(R, PK.seed, PK.root, M) = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), 30)
///           F, H, T_l(PK.seed, ADRS, X)   = Trunc_16(SHA-256(PK.seed || toByte(0, 48) || ADRSc || X))
///         with ADRSc the 22-byte compressed address.
///
///         Malformed input (wrong public key, signature or context length) and invalid
///         signatures return false; no input makes verification revert. The only revert is
///         `Sha256PrecompileFailed`, raised when the precompile is missing or a hash call runs out
///         of gas, so a caller starved of gas can never turn a valid signature into `false`.
///
///         The hashing works in one fixed scratch area (832 bytes past the free memory pointer,
///         plus room for the message while it is hashed), so memory does not grow with the
///         number of hashes, and the free memory pointer is left where it was found.
///
///         Checked against all 28 NIST ACVP SLH-DSA-SHA2-128s sigVer cases for the internal and
///         external/pure interfaces, and against signatures made with noble-post-quantum.
///         One verification makes about 2,200 SHA-256 calls (the WOTS+ chain lengths depend on
///         the digest) and costs 665k-730k gas, 686k on average over the test vectors; see
///         test/slh/README.md.
library SlhDsaSha2_128s {
    /// @notice The SHA-256 precompile did not return a digest (missing on this chain, or out of gas).
    error Sha256PrecompileFailed();

    uint256 internal constant PK_BYTES = 32;
    uint256 internal constant SIG_BYTES = 7856;
    uint256 internal constant MAX_CONTEXT_BYTES = 255;

    // FIPS 205 Table 2, SLH-DSA-SHA2-128s.
    uint256 private constant N = 16;
    uint256 private constant LAYERS = 7; // d
    uint256 private constant TREE_HEIGHT = 9; // h' = h / d
    uint256 private constant FORS_HEIGHT = 12; // a
    uint256 private constant FORS_TREES = 14; // k
    uint256 private constant WOTS_LEN = 35; // len1 = 32 message digits, len2 = 3 checksum digits

    // Signature layout: R (16) | SIG_FORS (k * (a + 1) * n = 2912) | SIG_HT (d * (len + h') * n = 4928).
    uint256 private constant FORS_SIG_OFFSET = 16;
    uint256 private constant FORS_TREE_SIG_BYTES = 208; // (a + 1) * n: secret value then a auth nodes
    uint256 private constant HT_SIG_OFFSET = 2928;
    uint256 private constant XMSS_SIG_BYTES = 704; // (len + h') * n
    uint256 private constant WOTS_SIG_BYTES = 560; // len * n

    // H_msg digest split (Alg. 20): md = 21 bytes, idx_tree = 7 bytes mod 2^54, idx_leaf = 2 bytes mod 2^9.
    uint256 private constant IDX_TREE_MASK = 0x3fffffffffffff;
    uint256 private constant IDX_LEAF_MASK = 0x1ff;

    // Address types (FIPS 205 §4.2).
    uint256 private constant WOTS_PK = 1;
    uint256 private constant TREE = 2;
    uint256 private constant FORS_TREE = 3;
    uint256 private constant FORS_ROOTS = 4;

    // The 22-byte compressed address as a 176-bit integer:
    //   layer (8) | tree (64) | type (8) | key pair (32) | chain or height (32) | hash or index (32)
    // Stored with one mstore 32 bytes before the message slot, so its ten zero high bytes land in
    // the toByte(0, 48) padding and the address fills bytes 64..86 of the hash input.
    uint256 private constant LAYER_SHIFT = 168;
    uint256 private constant TREE_SHIFT = 104;
    uint256 private constant TYPE_SHIFT = 96;
    uint256 private constant KEYPAIR_SHIFT = 64;
    uint256 private constant HEIGHT_SHIFT = 32; // chain address (WOTS) or tree height (trees)

    /// @dev Keeps the first n = 16 bytes of a word (Trunc_n).
    uint256 private constant N_MASK = 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000;

    // Scratch layout, relative to the free memory pointer at entry:
    //   [0x000, 0x0a0)  F/H input:   PK.seed | 48 zero bytes | ADRSc | one or two nodes
    //   [0x0a0, 0x340)  T_l input:   PK.seed | 48 zero bytes | ADRSc | up to 35 nodes (T_14 or T_35)
    uint256 private constant SCRATCH_BYTES = 0x340;
    uint256 private constant ADRS_SLOT = 54;
    uint256 private constant INPUT = 86;
    uint256 private constant INPUT_RIGHT = 102;
    uint256 private constant WIDE = 0xa0;
    uint256 private constant WIDE_INPUT = 0xf6; // WIDE + INPUT
    uint256 private constant F_BYTES = 102; // 64 + 22 + 16
    uint256 private constant H_BYTES = 118; // 64 + 22 + 32
    uint256 private constant T_FORS_BYTES = 310; // 64 + 22 + 14 * 16
    uint256 private constant T_WOTS_BYTES = 646; // 64 + 22 + 35 * 16

    // ------------------------------------------------------------------------------------------
    // Entry points
    // ------------------------------------------------------------------------------------------

    /// @notice Pure SLH-DSA.Verify with an empty context string.
    /// @param pk 32-byte public key, PK.seed || PK.root.
    /// @param message The signed message M.
    /// @param sig 7,856-byte signature.
    /// @return True only if `sig` is a valid signature of `message` under `pk`.
    function verify(bytes memory pk, bytes memory message, bytes memory sig) internal view returns (bool) {
        bytes memory noContext;
        return _verify(pk, noContext, message, sig, true);
    }

    /// @notice Pure SLH-DSA.Verify with an application context string.
    /// @param ctx Context string, at most 255 bytes; longer contexts are rejected.
    function verifyWithContext(bytes memory pk, bytes memory ctx, bytes memory message, bytes memory sig)
        internal
        view
        returns (bool)
    {
        if (ctx.length > MAX_CONTEXT_BYTES) return false;
        return _verify(pk, ctx, message, sig, true);
    }

    /// @notice slh_verify_internal: verifies `sig` over an already formatted message M'.
    /// @dev Use this only when M' is built elsewhere (for example HashSLH-DSA framing or test
    ///      vectors for the internal interface). Plain messages belong in `verify`.
    function verifyInternal(bytes memory pk, bytes memory mPrime, bytes memory sig) internal view returns (bool) {
        bytes memory noContext;
        return _verify(pk, noContext, mPrime, sig, false);
    }

    // ------------------------------------------------------------------------------------------
    // slh_verify_internal (FIPS 205 Alg. 20) and the hypertree walk (Alg. 13)
    // ------------------------------------------------------------------------------------------

    function _verify(bytes memory pk, bytes memory ctx, bytes memory message, bytes memory sig, bool framed)
        private
        view
        returns (bool)
    {
        if (pk.length != PK_BYTES || sig.length != SIG_BYTES) return false;

        uint256 buf;
        uint256 seed;
        uint256 root;
        uint256 sigPtr;
        assembly ("memory-safe") {
            buf := mload(0x40)
            seed := and(mload(add(pk, 0x20)), N_MASK)
            root := and(mload(add(pk, 0x30)), N_MASK)
            sigPtr := add(sig, 0x20)
        }

        uint256 digest = _messageDigest(buf, sigPtr, seed, root, ctx, message, framed);
        return _hypertreeRoot(buf, seed, sigPtr, digest) == root;
    }

    /// @dev Everything after H_msg: FORS, then the d = 7 XMSS layers (ht_verify, Alg. 13).
    ///      Returns the reconstructed root to compare with PK.root.
    function _hypertreeRoot(uint256 buf, uint256 seed, uint256 sigPtr, uint256 digest)
        private
        view
        returns (uint256 node)
    {
        assembly ("memory-safe") {
            mstore(0x40, add(buf, SCRATCH_BYTES))
            // Both hash inputs open with the same block: PK.seed || toByte(0, 48).
            mstore(buf, seed)
            mstore(add(buf, 0x20), 0)
            mstore(add(buf, WIDE), seed)
            mstore(add(buf, add(WIDE, 0x20)), 0)
        }

        // digest = md (21 bytes) | tmp_idx_tree (7 bytes) | tmp_idx_leaf (2 bytes) | 2 unused bytes
        uint256 idxTree = (digest >> 32) & IDX_TREE_MASK;
        uint256 idxLeaf = (digest >> 16) & IDX_LEAF_MASK;

        node = _forsPublicKey(buf, sigPtr + FORS_SIG_OFFSET, digest, idxTree, idxLeaf);

        uint256 xmssSig = sigPtr + HT_SIG_OFFSET;
        for (uint256 layer; layer < LAYERS; ++layer) {
            uint256 layerAdrs = (layer << LAYER_SHIFT) | (idxTree << TREE_SHIFT);
            // xmss_pkFromSig (Alg. 11): WOTS+ public key of the signing leaf, then up to the root.
            node = _wotsPublicKey(buf, xmssSig, node, layerAdrs | (idxLeaf << KEYPAIR_SHIFT));
            node = _climb(buf, node, xmssSig + WOTS_SIG_BYTES, layerAdrs | (TREE << TYPE_SHIFT), idxLeaf, TREE_HEIGHT);
            idxLeaf = idxTree & IDX_LEAF_MASK;
            idxTree >>= TREE_HEIGHT;
            xmssSig += XMSS_SIG_BYTES;
        }

        assembly ("memory-safe") {
            mstore(0x40, buf)
        }
    }

    /// @dev H_msg(R, PK.seed, PK.root, M'). The message is framed in place (domain byte 0x00,
    ///      context length, context) when `framed` is set, so callers never build M' themselves.
    ///      Returns the 32-byte MGF1 block; its first 30 bytes are the digest.
    function _messageDigest(
        uint256 buf,
        uint256 sigPtr,
        uint256 seed,
        uint256 root,
        bytes memory ctx,
        bytes memory message,
        bool framed
    ) private view returns (uint256 digest) {
        assembly ("memory-safe") {
            mstore(buf, and(mload(sigPtr), N_MASK)) // R
            mstore(add(buf, 0x10), seed)
            mstore(add(buf, 0x20), root)
            let end := add(buf, 0x30)
            if framed {
                let ctxLen := mload(ctx)
                mstore8(end, 0)
                mstore8(add(end, 1), ctxLen)
                mcopy(add(end, 2), add(ctx, 0x20), ctxLen)
                end := add(end, add(ctxLen, 2))
            }
            let msgLen := mload(message)
            mcopy(end, add(message, 0x20), msgLen)
            end := add(end, msgLen)

            let ok := staticcall(gas(), 0x02, buf, sub(end, buf), 0x00, 0x20)
            // An address without code also "succeeds", so insist on a real 32-byte answer once.
            ok := and(ok, eq(returndatasize(), 0x20))

            // MGF1-SHA-256(R || PK.seed || inner, 30): 30 <= 32, so a single block with counter 0.
            mstore(add(buf, 0x20), mload(0x00))
            mstore(add(buf, 0x40), 0)
            ok := and(ok, staticcall(gas(), 0x02, buf, 0x44, 0x00, 0x20))
            if iszero(ok) {
                mstore(0x00, 0xdd5cab3e) // Sha256PrecompileFailed()
                revert(0x1c, 0x04)
            }
            digest := mload(0x00)
        }
    }

    // ------------------------------------------------------------------------------------------
    // FORS (FIPS 205 Alg. 17)
    // ------------------------------------------------------------------------------------------

    /// @dev fors_pkFromSig: rebuilds the k = 14 FORS roots selected by md and compresses them.
    function _forsPublicKey(uint256 buf, uint256 forsSig, uint256 digest, uint256 idxTree, uint256 idxLeaf)
        private
        view
        returns (uint256)
    {
        // Layer 0, tree idx_tree, key pair idx_leaf.
        uint256 adrs = (idxTree << TREE_SHIFT) | (idxLeaf << KEYPAIR_SHIFT);
        uint256 treeAdrs = adrs | (FORS_TREE << TYPE_SHIFT);
        for (uint256 i; i < FORS_TREES; ++i) {
            // base_2b(md, 12, 14): index i is bits [12i, 12i + 12) of md, most significant first.
            uint256 index = (i << FORS_HEIGHT) | ((digest >> (244 - 12 * i)) & 0xfff);
            uint256 node = _f(buf, forsSig, treeAdrs | index); // leaf = F(sk), height 0
            node = _climb(buf, node, forsSig + N, treeAdrs, index, FORS_HEIGHT);
            assembly ("memory-safe") {
                mstore(add(add(buf, WIDE_INPUT), shl(4, i)), node)
            }
            forsSig += FORS_TREE_SIG_BYTES;
        }
        return _tweakedHash(buf, adrs | (FORS_ROOTS << TYPE_SHIFT), T_FORS_BYTES);
    }

    // ------------------------------------------------------------------------------------------
    // WOTS+ (FIPS 205 Alg. 8, with chain from Alg. 5 and base_2b from Alg. 4)
    // ------------------------------------------------------------------------------------------

    /// @dev wots_pkFromSig: finishes each of the 35 hash chains from the signed position to the
    ///      top (w - 1 = 15) and compresses the chain ends with T_35.
    /// @param message The signed n-byte node, in the high 16 bytes of the word.
    /// @param adrs Compressed WOTS_HASH address with layer, tree and key pair set.
    function _wotsPublicKey(uint256 buf, uint256 wotsSig, uint256 message, uint256 adrs)
        private
        view
        returns (uint256)
    {
        assembly ("memory-safe") {
            let ok := 1
            let csum := 0
            let adrsSlot := add(buf, ADRS_SLOT)
            let input := add(buf, INPUT)
            for { let i := 0 } lt(i, WOTS_LEN) { i := add(i, 1) } {
                // 32 base-16 digits of the message, then the checksum sum(15 - digit) as three
                // digits (toByte(csum << 4, 2) read as nibbles keeps the top three).
                let digit
                switch lt(i, 32)
                case 1 {
                    digit := and(shr(sub(252, shl(2, i)), message), 0xf)
                    csum := add(csum, sub(15, digit))
                }
                default { digit := and(shr(shl(2, sub(34, i)), csum), 0xf) }

                // chain (Alg. 5): F with hash addresses digit, digit + 1, ..., 14. The 15 - digit
                // steps run as blocks of 1, 2, 4 and 8 picked by the bits of the count, which
                // keeps loop bookkeeping off the ~1,900 F calls of a verification.
                mstore(input, mload(add(wotsSig, shl(4, i))))
                let steps := sub(15, digit)
                let a := or(or(adrs, shl(HEIGHT_SHIFT, i)), digit)
                if and(steps, 1) {
                    mstore(adrsSlot, a)
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    a := add(a, 1)
                }
                if and(steps, 2) {
                    mstore(adrsSlot, a)
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    mstore(adrsSlot, add(a, 1))
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    a := add(a, 2)
                }
                if and(steps, 4) {
                    mstore(adrsSlot, a)
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    mstore(adrsSlot, add(a, 1))
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    mstore(adrsSlot, add(a, 2))
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    mstore(adrsSlot, add(a, 3))
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    a := add(a, 4)
                }
                if and(steps, 8) {
                    mstore(adrsSlot, a)
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    mstore(adrsSlot, add(a, 1))
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    mstore(adrsSlot, add(a, 2))
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    mstore(adrsSlot, add(a, 3))
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    mstore(adrsSlot, add(a, 4))
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    mstore(adrsSlot, add(a, 5))
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    mstore(adrsSlot, add(a, 6))
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                    mstore(adrsSlot, add(a, 7))
                    ok := and(ok, staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20))
                }
                mstore(add(add(buf, WIDE_INPUT), shl(4, i)), mload(input))
            }
            if iszero(ok) {
                mstore(0x00, 0xdd5cab3e) // Sha256PrecompileFailed()
                revert(0x1c, 0x04)
            }
        }
        // WOTS_PK address keeps layer, tree and key pair; chain and hash address are zero.
        return _tweakedHash(buf, adrs | (WOTS_PK << TYPE_SHIFT), T_WOTS_BYTES);
    }

    // ------------------------------------------------------------------------------------------
    // Shared tree and hash helpers
    // ------------------------------------------------------------------------------------------

    /// @dev Climbs a Merkle tree from a leaf to its root with an authentication path, as in the
    ///      loops of xmss_pkFromSig (Alg. 11) and fors_pkFromSig (Alg. 17). `index` is the leaf's
    ///      tree index; its low bits pick the side at each level and its shifted value is the
    ///      parent's tree index.
    function _climb(uint256 buf, uint256 node, uint256 auth, uint256 adrs, uint256 index, uint256 levels)
        private
        view
        returns (uint256 root)
    {
        assembly ("memory-safe") {
            let ok := 1
            let left := add(buf, INPUT)
            let right := add(buf, INPUT_RIGHT)
            for { let j := 0 } lt(j, levels) { j := add(j, 1) } {
                let sibling := mload(add(auth, shl(4, j)))
                // Each store writes 32 bytes; the order keeps the 16 trailing bytes out of the input.
                switch and(shr(j, index), 1)
                case 0 {
                    mstore(left, node)
                    mstore(right, sibling)
                }
                default {
                    mstore(left, sibling)
                    mstore(right, node)
                }
                let height := add(j, 1)
                mstore(add(buf, ADRS_SLOT), or(adrs, or(shl(HEIGHT_SHIFT, height), shr(height, index))))
                ok := and(ok, staticcall(gas(), 0x02, buf, H_BYTES, left, 0x20))
                node := and(mload(left), N_MASK)
            }
            if iszero(ok) {
                mstore(0x00, 0xdd5cab3e) // Sha256PrecompileFailed()
                revert(0x1c, 0x04)
            }
            root := node
        }
    }

    /// @dev F on the n bytes at `valuePtr`.
    function _f(uint256 buf, uint256 valuePtr, uint256 adrs) private view returns (uint256 out) {
        assembly ("memory-safe") {
            let input := add(buf, INPUT)
            mstore(add(buf, ADRS_SLOT), adrs)
            mstore(input, mload(valuePtr))
            if iszero(staticcall(gas(), 0x02, buf, F_BYTES, input, 0x20)) {
                mstore(0x00, 0xdd5cab3e) // Sha256PrecompileFailed()
                revert(0x1c, 0x04)
            }
            out := and(mload(input), N_MASK)
        }
    }

    /// @dev T_l over the nodes already gathered in the wide input area.
    function _tweakedHash(uint256 buf, uint256 adrs, uint256 len) private view returns (uint256 out) {
        assembly ("memory-safe") {
            let wide := add(buf, WIDE)
            mstore(add(wide, ADRS_SLOT), adrs)
            if iszero(staticcall(gas(), 0x02, wide, len, 0x00, 0x20)) {
                mstore(0x00, 0xdd5cab3e) // Sha256PrecompileFailed()
                revert(0x1c, 0x04)
            }
            out := and(mload(0x00), N_MASK)
        }
    }
}
