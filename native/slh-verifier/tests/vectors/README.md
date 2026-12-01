# Test vectors

Two independent sources, both read by `cargo test`. Byte strings are base64.

## `noble-slh-dsa.json`

Made with [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum)
0.7.1 by [`native/tools/gen-vectors.mjs`](../../../tools/gen-vectors.mjs):

```sh
cd native/tools
npm ci
node gen-vectors.mjs
```

The script is deterministic (fixed key seeds and messages, deterministic
signing), so running it again rewrites the same file. For each of the 12
parameter sets:

- 4 valid signatures from 3 key pairs: empty message, 1-byte message,
  4099-byte message, and a 32-byte message signed with the context
  `cutaway/reserve-key`.
- 13 derived cases, each a `mutation` applied to one of those: a flipped bit
  at the start, middle and end of the signature, a flipped bit in the message
  (short and long), one extra message byte, a flipped bit in PK.seed and in
  PK.root, the context left out, changed, or added where none was signed, the
  same signature checked under the other hash family (SHA2 vs SHAKE), and an
  explicit empty context (which must still verify).

Every expected result in the file is what noble's `verify` returned for that
exact input; the generator stops if noble disagrees with the intent of a case.
`context: null` means no context, which FIPS 205 treats as the empty string.
This is what `slh_dsa_*.verify(sig, msg, pk)` checks in noble.

## `acvp-slh-dsa-sigver.json`

A subset of NIST's official ACVP SLH-DSA sigVer vectors for FIPS 205:

- Source: `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json`
  in [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server),
  fetched on 2026-12-01 from `master` at commit
  `975de31eb83d87039ec88934fdc47d8c312b892d` (vsId 53).
- Kept: all 14 cases of the `external`/`pure` group and of the `internal`
  group for SHA2-128s, SHA2-192s and SHA2-256s (84 cases, 12 of them valid),
  plus the first passing `external`/`pure` case for each of the other nine
  parameter sets (9 cases). PreHash groups are not used.
- Cut down by [`native/tools/filter-acvp.mjs`](../../../tools/filter-acvp.mjs),
  which only drops cases and unused fields and re-encodes hex as base64:

```sh
curl -o /tmp/internalProjection.json \
  https://raw.githubusercontent.com/usnistgov/ACVP-Server/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json
cd native/tools && node filter-acvp.mjs /tmp/internalProjection.json 975de31eb83d87039ec88934fdc47d8c312b892d 2026-12-01
```

How the tests use them (`tests/acvp.rs`):

- `external`/`pure` cases go through the contract's own verification function
  and its `verify` query, with the ACVP context. Cases whose signature is one
  byte too short or too long are malformed input, so the contract answers
  with a length error instead of `valid: false`; every other case must match
  `testPassed`.
- `internal` cases go through `slh_verify_internal` of the `slh-dsa` crate
  (the message is M' itself).
- The valid `external` cases are also re-checked as `internal` on
  M' = 0x00 || len(ctx) || ctx || M, which pins down the context encoding.
