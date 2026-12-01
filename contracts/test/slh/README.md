# SLH-DSA-SHA2-128s verifier

`src/slh/SlhDsaSha2_128s.sol` verifies FIPS 205 SLH-DSA signatures for the SLH-DSA-SHA2-128s
parameter set (n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg_w = 4, m = 30; 32-byte public
keys, 7,856-byte signatures). `src/slh/SlhDsaSha2_128sVerifier.sol` wraps it in a stateless
contract that can be deployed once and shared.

| Function | What it checks |
| --- | --- |
| `verify(pk, message, sig)` | SLH-DSA.Verify, empty context: M' = 0x00 &#124;&#124; 0x00 &#124;&#124; M |
| `verifyWithContext(pk, ctx, message, sig)` | SLH-DSA.Verify with ctx of up to 255 bytes |
| `verifyInternal(pk, mPrime, sig)` | slh_verify_internal (Alg. 20) over a ready M' (library only) |

Implemented: H_msg with MGF1-SHA-256, F/H/T_l with the 22-byte compressed address, digest split
into md / idx_tree / idx_leaf, fors_pkFromSig, wots_pkFromSig with checksum and base_2b,
xmss_pkFromSig and the 7-layer hypertree walk. All hashing goes through the SHA-256 precompile
(0x02) in a fixed scratch buffer. Not implemented: HashSLH-DSA (pre-hashed messages), signing.

Wrong lengths, a context over 255 bytes and invalid signatures return `false`. The only revert
is `Sha256PrecompileFailed()`, for a missing precompile or a hash call that runs out of gas.

## Running

```
cd contracts
forge test --match-path "test/slh/*" -vv
forge snapshot --match-path "test/slh/*" --match-test test_gas_snapshotVerify
```

| File | Covers |
| --- | --- |
| `SlhDsaSha2_128s.acvp.t.sol` | NIST ACVP sigVer cases, internal and external/pure |
| `SlhDsaSha2_128s.noble.t.sol` | @noble/post-quantum 0.7.1 signatures, entry points agree, context binding, wrong key, deployed verifier |
| `SlhDsaSha2_128s.negative.t.sol` | fuzzed single-bit flips in signature, message, public key and context; a flip in every signature segment; wrong lengths; random signatures; free memory pointer restored |
| `SlhDsaSha2_128s.gas.t.sol` | gas per verification across all valid vectors, deployed verifier call, snapshot test |

Vectors live in `test/vectors` (sources and regeneration in its README).

## Results

- NIST ACVP: 28 of 28 cases give the expected result: 14 internal (2 valid, 12 invalid) and
  14 external/pure (2 valid, 12 invalid; contexts from 0 to 255 bytes, messages up to 8,192 bytes).
  The rejected cases cover modified R, SIG_FORS, SIG_HT and message, and signatures one byte too
  short or too long.
- @noble/post-quantum 0.7.1: 12 of 12 signatures verify.
- 27 tests pass, including 8 fuzz tests at 256 runs each.

## Gas

Measured in Foundry's EVM (cancun) on 2026-12-01, solc 0.8.28, optimizer 200 runs.

| Measurement | Gas |
| --- | --- |
| Library call, 16 valid vectors (gasleft delta in a fresh frame) | min 664,958 / avg 685,758 / max 729,011 |
| `SlhDsaSha2_128sVerifier.verify`, 32-byte message, measured by the caller | 705,632 |
| `test_gas_snapshotVerify` (metering limited to the verifier call) | 711,762 |

A verification makes about 2,200 SHA-256 precompile calls (2,190 for the 32-byte vector), and
the precompile plus the warm call cost alone come to about 460k of that. The spread comes from
the WOTS+ chain lengths, which depend on the message digest; message length only adds the H_msg
cost (a few hundred gas per kilobyte). Rejecting a well-formed but invalid signature costs the
same as accepting a valid one; rejecting a wrong length costs almost nothing. A transaction
also pays calldata for the 7,856-byte signature (about 125k gas at 16 gas per non-zero byte).
