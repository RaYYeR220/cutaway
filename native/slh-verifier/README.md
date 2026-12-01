# cutaway-slh-verifier

A CosmWasm contract that checks SLH-DSA signatures (FIPS 205, the stateless
hash-based signature standard) on QoreChain's Native lane. Cutaway's Solidity
contracts call it through the cross-VM bridge to check a reserve key's
signature without trusting anything but the hash function.

- Pure `SLH-DSA.Verify` with an optional context string, for all twelve FIPS
  205 parameter sets (SHA2 and SHAKE, 128/192/256, small and fast).
- A signature that does not verify is an answer (`valid = false`), not an
  error. Only malformed input fails the call.
- Every executed check replies with exactly 64 bytes, `abi.encode(bytes32
  MAGIC, bool valid)`, which Solidity decodes directly.
- No owner, no admin, no configuration, no migration. The only state is a pair
  of counters per parameter set.
- Verification is done by RustCrypto's `slh-dsa` crate and is tested against
  NIST's ACVP vectors and against `@noble/post-quantum`.

## Messages

All binary fields are base64 (standard alphabet, padded). Field names are
snake_case and unknown fields are rejected.

### Instantiate

```json
{}
```

### Execute: `verify`

```json
{
  "verify": {
    "param_set": "sha2-256s",
    "pk": "<base64 public key>",
    "msg": "<base64 message>",
    "sig": "<base64 signature>",
    "context": "<base64, optional>"
  }
}
```

- `param_set`: one of the names below, exact spelling.
- `pk`: PK.seed || PK.root.
- `msg`: the message exactly as signed. May be empty.
- `context`: the FIPS 205 context string, at most 255 bytes. Leaving it out
  (or `null`) means the empty context, which is what most libraries use by
  default (for example noble's `slh_dsa_sha2_256s.verify(sig, msg, pk)`).

The contract computes M' = 0x00 || len(ctx) || ctx || msg and runs
`slh_verify_internal` on it (FIPS 205, Algorithm 24). Pre-hash
(HashSLH-DSA) signatures are not supported.

Result:

- `data`: 64 bytes, see [The reply](#the-reply).
- Attributes: `action = verify`, `param_set`, `valid` (`true`/`false`),
  `msg_sha256` (lowercase hex sha256 of `msg`).
- Counters for `param_set` go up by one, and `valid` by one more if it
  verified.

Funds sent with the message are refused (there is no one who could ever take
them out).

### Query: `verify`

Same fields as the execute message. Free, read-only, counters untouched.

```json
{"verify":{"param_set":"sha2-128s","pk":"...","msg":"...","sig":"..."}}
```
```json
{"valid": true}
```

### Query: `stats`

```json
{"stats":{}}
```
```json
{
  "total": {"verifications": 5, "valid": 3},
  "param_sets": [
    {"param_set": "sha2-128s", "verifications": 3, "valid": 2},
    {"param_set": "sha2-128f", "verifications": 0, "valid": 0},
    ...
  ]
}
```

One entry per supported set, in the order of `info.supported_param_sets`.
Only executions count; queries and failed calls do not.

### Query: `info`

```json
{"info":{}}
```
```json
{
  "magic": "2faf0e456cfea1d313d53383291f0794c98cd45e34783e436e551dcbdb1fea98",
  "supported_param_sets": ["sha2-128s", "sha2-128f", "sha2-192s", "sha2-192f", "sha2-256s", "sha2-256f",
                           "shake-128s", "shake-128f", "shake-192s", "shake-192f", "shake-256s", "shake-256f"],
  "version": "0.1.0"
}
```

## Parameter sets

| `param_set` | FIPS 205 name | public key | signature | NIST category |
|---|---|---|---|---|
| `sha2-128s` | SLH-DSA-SHA2-128s | 32 | 7,856 | 1 |
| `sha2-128f` | SLH-DSA-SHA2-128f | 32 | 17,088 | 1 |
| `sha2-192s` | SLH-DSA-SHA2-192s | 48 | 16,224 | 3 |
| `sha2-192f` | SLH-DSA-SHA2-192f | 48 | 35,664 | 3 |
| `sha2-256s` | SLH-DSA-SHA2-256s | 64 | 29,792 | 5 |
| `sha2-256f` | SLH-DSA-SHA2-256f | 64 | 49,856 | 5 |
| `shake-128s` | SLH-DSA-SHAKE-128s | 32 | 7,856 | 1 |
| `shake-128f` | SLH-DSA-SHAKE-128f | 32 | 17,088 | 1 |
| `shake-192s` | SLH-DSA-SHAKE-192s | 48 | 16,224 | 3 |
| `shake-192f` | SLH-DSA-SHAKE-192f | 48 | 35,664 | 3 |
| `shake-256s` | SLH-DSA-SHAKE-256s | 64 | 29,792 | 5 |
| `shake-256f` | SLH-DSA-SHAKE-256f | 64 | 49,856 | 5 |

Lengths are in bytes. The "s" sets have smaller signatures and are cheaper to
verify; the "f" sets only make signing faster.

## Errors

The call fails (and on the EVM side, the bridge call returns `ok = false`) only for:

| Error | When |
|---|---|
| `unknown parameter set "<name>"; supported: ...` | `param_set` is not one of the names above |
| `public key for <set> must be <n> bytes, got <m>` | wrong `pk` length |
| `signature for <set> must be <n> bytes, got <m>` | wrong `sig` length |
| `context must be at most 255 bytes, got <m>` | `context` too long |
| `this contract does not accept funds` | funds attached |
| JSON / base64 errors | the message cannot be parsed |

Any well-formed input gets an answer. A forged, corrupted or mismatched
signature, the wrong message, the wrong key, the wrong context or the wrong
hash family all give `valid = false`.

## The reply

`Response.data` of `verify` is always 64 bytes, the Solidity encoding of
`abi.encode(bytes32 MAGIC, bool valid)`:

| Bytes | Content |
|---|---|
| 0..32 | `MAGIC` = sha256("cutaway.slh-verifier.v1") = `0x2faf0e456cfea1d313d53383291f0794c98cd45e34783e436e551dcbdb1fea98` |
| 32..63 | zero |
| 63 | `0x01` if valid, `0x00` if not |

The magic word lets the caller tell this verifier's answer from any other
bytes: anything that is not exactly MAGIC followed by a 0/1 word should be
treated as "not verified". The bridge hands the EVM side the reply wrapped as
ABI `bytes`, so the caller decodes twice: `abi.decode(ret, (bytes))`, then
`abi.decode(reply, (bytes32, bool))`.

## Calling it from Solidity

The bridge precompile lives at `0x0000000000000000000000000000000000000901`:

```solidity
executeCrossVMCall(uint8 targetVM, string targetContract, bytes payload) returns (bytes)
```

with `targetVM = 1` (Native), `targetContract` the verifier's `qor1...`
address and `payload` the JSON message. A minimal caller:

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";

contract SlhCheck {
    address constant BRIDGE = 0x0000000000000000000000000000000000000901;
    uint8 constant NATIVE = 1;
    bytes32 constant MAGIC = 0x2faf0e456cfea1d313d53383291f0794c98cd45e34783e436e551dcbdb1fea98;

    string public verifier; // qor1... address of cutaway-slh-verifier

    constructor(string memory verifier_) {
        verifier = verifier_;
    }

    /// Returns true only if the Native verifier answered "valid".
    function check(bytes calldata pk, bytes calldata message, bytes calldata sig) external returns (bool) {
        bytes memory payload = abi.encodePacked(
            '{"verify":{"param_set":"sha2-256s","pk":"', Base64.encode(pk),
            '","msg":"', Base64.encode(message),
            '","sig":"', Base64.encode(sig), '"}}'
        );
        (bool ok, bytes memory ret) = BRIDGE.call(
            abi.encodeWithSignature("executeCrossVMCall(uint8,string,bytes)", NATIVE, verifier, payload)
        );
        // Malformed input, a bridge refusal or an inactive bridge: not verified.
        if (!ok || ret.length < 64 || uint256(bytes32(ret)) != 32) return false;
        bytes memory reply = abi.decode(ret, (bytes));
        if (reply.length != 64) return false;
        (bytes32 magic, bool valid) = abi.decode(reply, (bytes32, bool));
        return magic == MAGIC && valid;
    }
}
```

Things to know:

- Use a plain `call`. The bridge refuses `staticcall`, so the check cannot be
  a `view` function.
- The bridge only reaches Native contracts on its allowlist, which governance
  maintains and pins to the contract's code. This verifier has to be stored,
  instantiated and allowlisted by proposal before EVM contracts can call it.
- If the Native call fails, the bridge call fails; the caller chooses whether
  to revert or treat it as "not verified" (the example does the latter).
- The JSON is built by concatenation, so `param_set` must be a constant you
  control. Base64 output never contains `"` or `\`.
- On the Native side the message sender is the calling EVM contract's own
  account.

For checks that do not need to be on chain, use the free smart query, for
example `GET /cosmwasm/wasm/v1/contract/<addr>/smart/<base64 of {"verify":{...}}>`
on the REST API.

## Gas

Measured by running the optimized wasm in cosmwasm-vm 2.3.5 (the VM release
behind the chain's wasmvm v2.3.5) over every noble vector, valid and with one
flipped signature bit, taking the most expensive call per set
([`native/tools/vm-check`](../tools/vm-check)). CosmWasm gas converts to SDK
gas at wasmd's 140,000 to 1; wasmd adds 60,000 SDK gas per call to an unpinned
contract (2,000 when pinned) and a few hundred for attributes and data.

| `param_set` | CosmWasm gas | SDK gas in the contract | SDK gas per execute incl. 60k call cost | share of the 3M smart-query limit |
|---|---:|---:|---:|---:|
| `sha2-128s` | 4,058,609,781 | 28,991 | 88,991 | 1.0% |
| `sha2-128f` | 11,206,730,906 | 80,049 | 140,049 | 2.6% |
| `sha2-192s` | 6,109,891,576 | 43,643 | 103,643 | 1.4% |
| `sha2-192f` | 16,419,584,881 | 117,283 | 177,283 | 3.9% |
| `sha2-256s` | 9,061,594,046 | 64,726 | 124,726 | 2.1% |
| `sha2-256f` | 17,228,678,076 | 123,062 | 183,062 | 4.1% |
| `shake-128s` | 8,750,735,593 | 62,506 | 122,506 | 2.0% |
| `shake-128f` | 25,029,272,978 | 178,781 | 238,781 | 5.9% |
| `shake-192s` | 12,335,546,988 | 88,112 | 148,112 | 2.9% |
| `shake-192f` | 35,626,612,678 | 254,476 | 314,476 | 8.5% |
| `shake-256s` | 18,241,607,048 | 130,298 | 190,298 | 4.3% |
| `shake-256f` | 36,574,577,458 | 261,247 | 321,247 | 8.7% |

The hashing (SHA-2 or SHAKE) runs inside the wasm, since CosmWasm has no host
function for either; that is what these numbers pay for. On the calling side the signature bytes
usually cost more than the check itself: an EVM caller pays calldata and
base64 encoding for 8 to 50 KB, and a plain Cosmos transaction pays the
SDK's per-byte transaction gas for the JSON.

## Tests

```sh
cd native
cargo test
```

- `tests/acvp.rs`: NIST ACVP SLH-DSA sigVer vectors. All 84 external (pure,
  with contexts up to 255 bytes) and internal cases for SHA2-128s/192s/256s,
  and one NIST signature for each other set.
- `tests/noble_vectors.rs`: 48 signatures made with `@noble/post-quantum`
  0.7.1 (four per set: empty, 1-byte, 4099-byte and with-context messages,
  three key pairs per set) and 156 derived cases (flipped bits in signature,
  message and key, missing, wrong or unexpected context, the other hash
  family), each run directly and through the contract's execute and query
  entry points.
- `tests/contract.rs`: reply bytes, attributes, counters, queries, errors,
  refused funds and the exact JSON shapes.
- Unit tests in `src/`: the MAGIC constant, the reply encoding, the parameter
  table against FIPS 205 and against the crate, and all-zero / all-0xff
  inputs of the right shape (always `false`, never an error).

The optimized artifact itself is checked by
[`native/tools/vm-check`](../tools/vm-check), which loads it into cosmwasm-vm
2.3.5 with no capabilities and runs the noble vectors (execute and query) and
the external ACVP cases (query) through it. It needs Rust 1.95 and builds on
Linux, so it is easiest to run in Docker from `native/`:

```sh
docker run --rm -v "$(pwd)":/native -w /native/tools/vm-check rust:1.95-slim-bookworm \
  cargo run --release --locked -- ../../artifacts/cutaway_slh_verifier.wasm ../../slh-verifier/tests/vectors
```

Where the vectors come from, and how to regenerate them, is in
[`tests/vectors/README.md`](tests/vectors/README.md).

## Building

See [`BUILD.md`](BUILD.md) for the reproducible build with
`cosmwasm/optimizer:0.16.1`, the expected sha256, and why `slh-dsa` 0.1.0 is
vendored. Short version, from `native/`:

```sh
docker run --rm -v "$(pwd)":/code \
  --mount type=volume,source=cutaway_native_cache,target=/target \
  --mount type=volume,source=registry_cache,target=/usr/local/cargo/registry \
  cosmwasm/optimizer:0.16.1 ./slh-verifier
sha256sum artifacts/cutaway_slh_verifier.wasm
```

## Licence

MIT, like the rest of Cutaway. The vendored `slh-dsa` crate in
`native/vendor/slh-dsa` keeps its own licence (Apache-2.0 OR MIT).
