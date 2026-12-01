# Building `cutaway_slh_verifier.wasm`

The wasm stored on chain is built with the CosmWasm optimizer image, so anyone
can rebuild it and get the same bytes.

## Expected result

| | |
|---|---|
| File | `native/artifacts/cutaway_slh_verifier.wasm` |
| Size | 349,099 bytes (341 KiB) |
| sha256 | `85aaff6e39d068d2c06422d0b20e4d792c18f626c3e887f75dc4e4f2df614551` |
| Image | `cosmwasm/optimizer:0.16.1` (linux/amd64), digest `sha256:b9c92b2900b7ebaab3499203615c1b8589592bc557355ed3432e48851ffde69e` |
| Toolchain in the image | rustc 1.81.0 (eeb90cda1 2024-09-04), cargo 1.81.0 (2dbb1af80 2024-08-20), wasm-opt version 116 |
| Source | this directory at the commit being proposed, with `native/Cargo.lock` |

`native/artifacts/` is ignored by git; `artifacts/checksums.txt` is written
next to the wasm by the optimizer. The same bytes came out of a build with
empty `/target` and registry volumes.

After a store-code proposal passes, the chain reports this same sha256 as the
code's checksum (`data_hash` in `query wasm code-info <code-id>`), which is
how anyone can tie the stored code, and the bridge allowlist entry pinned to
it, back to this source.

## Command

Run from `native/` (the Cargo workspace root), with Docker:

```sh
docker run --rm -v "$(pwd)":/code \
  --mount type=volume,source=cutaway_native_cache,target=/target \
  --mount type=volume,source=registry_cache,target=/usr/local/cargo/registry \
  cosmwasm/optimizer:0.16.1 ./slh-verifier
```

Git Bash on Windows needs `MSYS_NO_PATHCONV=1` and a Windows path for the
mount:

```sh
MSYS_NO_PATHCONV=1 docker run --rm -v "C:\path\to\cutaway\native":/code \
  --mount type=volume,source=cutaway_native_cache,target=/target \
  --mount type=volume,source=registry_cache,target=/usr/local/cargo/registry \
  cosmwasm/optimizer:0.16.1 ./slh-verifier
```

On an arm64 machine add `--platform linux/amd64`; the `-arm64` optimizer
images produce different bytes.

The `./slh-verifier` argument matters: given a workspace, optimizer 0.16.1
only builds members under `contracts/`, so it is pointed at the contract
directory instead. Cargo still finds the workspace root, its `Cargo.lock`
(the build runs with `--locked`) and its `[patch]` section.

Then compare:

```sh
sha256sum artifacts/cutaway_slh_verifier.wasm
# 85aaff6e39d068d2c06422d0b20e4d792c18f626c3e887f75dc4e4f2df614551
```

## Why Rust 1.81

The 0.16.1 image ships Rust 1.81. Rust 1.82 and later turn on newer
WebAssembly features by default; 1.81 output stays within what every CosmWasm
2.x VM accepts. The workspace declares `rust-version = "1.81"`, and
`.cargo/config.toml` makes `cargo update` prefer dependency versions that
still build with it. Every package in `Cargo.lock` declares 1.81 or older (or
no minimum) and none uses edition 2024. The whole test suite also passes with
the image's own Rust 1.81 (`cargo test --locked` inside the optimizer image);
Cargo 1.81 prints a warning that `resolver.incompatible-rust-versions` is an
unused key, which is harmless, since only newer Cargo reads it.

## The vendored `slh-dsa`

`native/vendor/slh-dsa` is the published `slh-dsa` 0.1.0 crate (RustCrypto,
FIPS 205 final, Apache-2.0 OR MIT), patched in through `[patch.crates-io]`.
Two reasons it is vendored instead of pulled from crates.io as is:

- The current `slh-dsa` pre-releases (0.2.0-rc.x) and the 0.0.3 backport need
  Rust 1.85 (edition 2024), which the 0.16.1 image does not have. 0.1.0 is the
  newest release that builds with 1.81. The 0.2 line restructures the same
  algorithm (a cached SHA-256 state for PK.seed, the message passed in parts
  instead of copied, zerocopy 0.8) but computes the same values.
- 0.1.0 asks for `signature = "2.3.0-pre.4"`, while `cosmwasm-std`'s native
  crypto (k256 and p256 via `ecdsa` 0.16) needs `signature` below 2.3. Cargo
  allows only one 2.x version, so the two cannot resolve together. `slh-dsa`
  only uses traits that `signature` 2.2.0 already has (`Signer`, `Verifier`,
  `RandomizedSigner`, `KeypairRef`, `SignatureEncoding`), so the requirement
  is relaxed to `2.2`.

What differs from the crates.io package (sha256
`069c0368c5352eeea0134fa9bfd45feb28c5c5412719b2db81c12c784adb1aef`, upstream
commit `81526ad2de17bf58295d97d796ff35bc991ab1b7`):

- `Cargo.toml`: `signature` requirement `2.3.0-pre.4` changed to `2.2`; the
  `[[test]]` and `[[bench]]` targets removed.
- `tests/` and `benches/` removed (8.7 MB of upstream test data).
- `src/` and everything else: unchanged.

To check:

```sh
curl -sL https://static.crates.io/crates/slh-dsa/slh-dsa-0.1.0.crate -o slh-dsa-0.1.0.crate
sha256sum slh-dsa-0.1.0.crate   # 069c0368...1aef
tar -xzf slh-dsa-0.1.0.crate
diff -r slh-dsa-0.1.0 vendor/slh-dsa   # only Cargo.toml, tests/ and benches/ differ
```

The contract never generates keys or signs, and nothing in the wasm build pulls
in `getrandom`: `rand_core` 0.6 is compiled without its `getrandom` feature.

## Checking the wasm

QoreChain testnet `qorechain-diana` reports wasmd v0.60.9 with wasmvm v2.3.5
(`/cosmos/base/tendermint/v1beta1/node_info`). `cosmwasm-check` 2.3.5 (the
matching VM release) accepts the artifact both with the default wasmd
capabilities and with none at all; the contract requires no capabilities
(it does not use `iterator`, `staking`, `stargate` or any `cosmwasm_*` feature):

```
$ cosmwasm-check --version
Contract checking 2.3.5

$ cosmwasm-check artifacts/cutaway_slh_verifier.wasm
Available capabilities: {"cosmwasm_1_3", "cosmwasm_1_4", "cosmwasm_2_0", "iterator", "cosmwasm_2_1", "cosmwasm_1_1", "stargate", "staking", "cosmwasm_2_2", "cosmwasm_1_2"}

artifacts/cutaway_slh_verifier.wasm: pass

All contracts (1) passed checks!

$ cosmwasm-check --available-capabilities "" artifacts/cutaway_slh_verifier.wasm
Available capabilities: {}

artifacts/cutaway_slh_verifier.wasm: pass

All contracts (1) passed checks!
```

`native/tools/vm-check` goes one step further: it loads the artifact into
cosmwasm-vm 2.3.5 (no capabilities, 16 MiB memory) and runs every noble
vector and every external ACVP case through `execute` and `query`, failing on
any wrong answer, and prints the gas table that is in the README:

```sh
docker run --rm -v "$(pwd)":/native -w /native/tools/vm-check rust:1.95-slim-bookworm \
  cargo run --release --locked -- ../../artifacts/cutaway_slh_verifier.wasm ../../slh-verifier/tests/vectors
```

`cosmwasm-check` 2.3.5 needs Rust 1.95 or newer to install
(`cargo install cosmwasm-check --version 2.3.5 --locked`). Its wasmer
singlepass backend did not build on Windows here, so both tools were run in a
`rust:1.95-slim-bookworm` container
(`sha256:d7482085ff5b415f84dba5647ae71606650bdef00db7aeb69f4b3d170c3e4082`).

## Local, unoptimized builds

`cargo wasm` (an alias in `.cargo/config.toml`) builds the contract for
`wasm32-unknown-unknown` with whatever Rust is installed. That is fine for
quick size checks, but only the optimizer output above is meant for the chain.
