# Cutaway

**A reserve parachute for money on QoreChain.** Keep a second set of keys that relies only on hash functions. If the lattices under every QoreChain key ever fall, your vault cuts the lattice key away in the same block the break is proven, and a phrase on paper brings the money home.

In the drill on QoreChain testnet, three vaults hold the same money and an attacker can forge the owner's lattice signatures: **the workshop vault loses 100%, a vault with no reserve locks 100% away from its owner, a Cutaway vault loses only its daily limit (10%) and the owner recovers the other 90%.** Every step is a real transaction you can open below, or rerun yourself.

- Live app: **https://cutaway-blond.vercel.app** · run the drill: [/drill](https://cutaway-blond.vercel.app/drill) · live canaries: [/registry](https://cutaway-blond.vercel.app/registry)
- Project page: https://build.qorechain.io/p/cutaway
- Review in five minutes: [JUDGES.md](JUDGES.md) · every claim and its evidence: [docs/CLAIMS.md](docs/CLAIMS.md) · threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) · security review, 11 findings and their fixes: [docs/AUDIT.md](docs/AUDIT.md)

## Why now

- **One family of mathematics.** Every QoreChain account is protected by ML-DSA-87, a module-lattice signature, and it is the only signature algorithm in the chain's registry. The chain can switch a broken algorithm off by governance (`MsgDisableAlgorithm`), but there is nothing to switch to without a software release ([QoreChain docs](https://docs.qorechain.io/architecture/post-quantum-security)).
- **30 November 2026.** The Cryptography Incident Review Group published its assessment of new results on lattice cryptography: they "lower our long-term confidence in structured lattices", the family ML-KEM and ML-DSA belong to. Its advice: choose the highest security level, use hybrids, build agile systems ([cirg.org/statements/1](https://cirg.org/statements/1/)). Nothing is broken today. Money that must stay safe for decades should not depend on one assumption.
- **The classical keys are already on a clock.** NIST IR 8547 deprecates ECDSA after 2030 and disallows it after 2035.

## How it works

**Hold.** A vault has two groups of keys.
- MAIN: your QoreX account's ML-DSA-87 key. The vault pins the hash of the key when it is bound (it must be registered on chain with proof of possession, read with `pqcKeyStatus`) and checks every signature against that key with `pqcVerify`, so rotating the account key on chain changes nothing in the vault.
- RESERVE: two SLH-DSA keys (FIPS 205, hash-based) derived from a 24-word phrase you write down. SLH-DSA-SHA2-128s is verified inside the EVM; SLH-DSA-SHA2-256s (NIST category 5) is verified by a CosmWasm contract on QoreChain's Native lane, reached atomically through the cross-VM bridge.

**Rules.** Up to a daily limit, one valid signature from any live key moves money. Above it, and for every policy change, each live group must sign. Policy changes wait out a delay, and only every live group together can cancel one. If you lose one group, the other queues a recovery on a single key; it waits a longer delay, and a key of the group that did not sign it can cancel it.

**Prove.** The Break Registry holds one public canary key per algorithm (ML-DSA-87, SLH-DSA-SHA2-128s, SLH-DSA-SHA2-256s, ECDSA secp256k1). Each key is expanded from a published phrase, so nobody holds it; for ML-DSA-87 a random public key almost surely has no secret at all, and a valid signature for it is exactly the problem ML-DSA's security rests on, judged by the chain's own `pqcVerify`. Each canary carries a bounty. The registry has no owner.

**Cut away.** The first valid forgery kills the canary for good. From that block on, every vault reading the registry ignores every key of that algorithm: the lattice group is cut away and the reserve carries the vault. No transaction on the vaults is needed. If every group is cut away, the vault freezes and nothing moves.

## Proof on chain

<!-- gen:drill -->
Drill 0, 2026-12-01 18:38 UTC, 0.2 QOR in each vault, reserve checked with SLH-DSA-SHA2-128s in the EVM.

| Vault | Start | After the silent break | After the proof | End | Outcome |
|---|---|---|---|---|---|
| A · workshop QDayVault ([`0x4724303D26C9D4dBE499e16F4c5663D543210c52`](https://explore.qore.network/address/0x4724303D26C9D4dBE499e16F4c5663D543210c52)) | 0.2 | 0 | 0 | 0 | drained by the attacker |
| B · Cutaway, ML-DSA-87 only ([`0x94912a250dAdD9d1Bc42bC13f3C5f0A414E7889c`](https://explore.qore.network/address/0x94912a250dAdD9d1Bc42bC13f3C5f0A414E7889c)) | 0.2 | 0.2 | 0.2 | 0.2 | frozen: the owner is locked out too |
| C · Cutaway with reserve ([`0xFe2aCc55476Fd9D88178A32dD6D7386F15CB203d`](https://explore.qore.network/address/0xFe2aCc55476Fd9D88178A32dD6D7386F15CB203d)) | 0.2 | 0.18 | 0.18 | 0 | attacker got the daily limit only; owner recovered the rest |

| Step | Transaction | Result | Tx |
|---|---|---|---|
| silent | A · workshop vault, forged lattice signature | ✅ executed | [0xea32161d…](https://explore.qore.network/tx/0xea32161dacbbd0cfff60e50ed75d9db7185c3153cf4281cefa900082bb195493) |
| silent | C · Cutaway, everything with the forged key | ⛔ refused: `NotAuthorised` | [0x590de061…](https://explore.qore.network/tx/0x590de06185888bd93874ab68a990eb6847c455d81b62a3cad21700ef44148ec1) |
| silent | C · Cutaway, the daily allowance | ✅ executed | [0x90cd7df2…](https://explore.qore.network/tx/0x90cd7df266b0a5603d182fc84f1c7edfd90a9181798ce3b0ab1fab86ea54e5ff) |
| prove | Proof of break: forged signature for the ML-DSA-87 canary | ✅ executed | [0x071757c2…](https://explore.qore.network/tx/0x071757c294ace724bae4a932b1d492753eb7f4d71e80718693a4846442c090db) |
| after | B · no reserve, forged key after the proof | ⛔ refused: `Frozen` | [0x1c996763…](https://explore.qore.network/tx/0x1c99676388fe015bbe82cd70c0e64bce8a6a579cdf0e6ab0929bc6047e3a7ea8) |
| after | C · Cutaway, forged key after the proof | ⛔ refused: `NotAuthorised` | [0x0d22ad6a…](https://explore.qore.network/tx/0x0d22ad6acb3baa4c9a0ce0e6298eed5b9a64d440e3ef5bc1b0c3616dc8eea5a5) |
| rescue | C · owner moves everything with the reserve key | ✅ executed | [0x2c731d6e…](https://explore.qore.network/tx/0x2c731d6e0ec4ddf1f029e622b0f7aa711d185a22a4010b74e2c989a74e17f293) |
| rescue | B · owner tries with the only key it has | ⛔ refused: `Frozen` | [0x74811514…](https://explore.qore.network/tx/0x748115142a61d3c80592273206094617d0d1cf51487e0ede3b6a8c5c22c89b79) |

Drill registry: [`0x3845C8Ac3C9AdF88Eb2F6be64EB6ADb112DA6808`](https://explore.qore.network/address/0x3845C8Ac3C9AdF88Eb2F6be64EB6ADb112DA6808) (canary keys published in `packages/sdk/src/drill.ts`).
<!-- /gen:drill -->

## Numbers

<!-- gen:numbers -->
| What | Number | Where it comes from |
|---|---|---|
| Solidity tests | 145 + 4 invariants × 4,096 calls | `contracts/test` (`forge test`) |
| CosmWasm verifier tests | 27 | `native/slh-verifier/tests` (`cargo test`) |
| NIST ACVP SLH-DSA sigVer, Solidity 128s | 28/28 | `contracts/test/vectors` |
| NIST ACVP SLH-DSA sigVer, Native (all SHA2 sets) | 93/93 | `native/slh-verifier/tests/vectors` |
| SLH-DSA-SHA2-128s verify in the EVM (Foundry, avg) | 685,758 gas, 2,190 SHA-256 calls | `test/slh/SlhDsaSha2_128sGas.t.sol` |
| ML-DSA-87 via pqcVerify (MlDsa87Family), on diana (whole tx) | 312,260 gas · valid ✅ · tampered rejected ✅ | `results/onchain-gas.json` |
| SLH-DSA-SHA2-128s in Solidity (SlhDsaSha2_128sFamily), on diana (whole tx) | 845,849 gas · valid ✅ · tampered rejected ✅ | `results/onchain-gas.json` |
| SLH-DSA-SHA2-256s verify on the Native lane | ~125,000 gas (wasm execution) | `native/tools/vm-check` |
<!-- /gen:numbers -->

## Deployed on QoreChain testnet (diana, EVM chain id 9800)

<!-- gen:addresses -->
| Contract | Address | Deployed in |
|---|---|---|
| MlDsa87Family | [`0x9d0856ecc3fa333b55a687c7998b0794fbb04ee1`](https://explore.qore.network/address/0x9d0856ecc3fa333b55a687c7998b0794fbb04ee1) | [0xfb67d6d7…](https://explore.qore.network/tx/0xfb67d6d7142dcd835ee3ffa58ecfd4817d62920ce029c66c249131cfcfe02055) |
| MlDsa87AccountFamily | [`0x6267dd2af5b2bea8e12102891a848a1df0a7f9ca`](https://explore.qore.network/address/0x6267dd2af5b2bea8e12102891a848a1df0a7f9ca) | [0x785c8f45…](https://explore.qore.network/tx/0x785c8f45017f344e655ab706c51ca3262a1a52e68431a5119dc61aa5e4bb2799) |
| Secp256k1Family | [`0x42ec2a712b9f2f3bd982f56adaeadeea106626ed`](https://explore.qore.network/address/0x42ec2a712b9f2f3bd982f56adaeadeea106626ed) | [0x3124d924…](https://explore.qore.network/tx/0x3124d924d42071815bb669b443133ed2cd9509c2ad3b3b106ba3a5c21cbc898a) |
| SlhDsaSha2_128sFamily | [`0x83033a56acf7f93ee0425c73cb11f7d2007cc739`](https://explore.qore.network/address/0x83033a56acf7f93ee0425c73cb11f7d2007cc739) | [0xd88ca374…](https://explore.qore.network/tx/0xd88ca37458711817ce135ca591f0b96995d3389abdc8d8c2c5769ab0552a4820) |
| SlhDsaSha2_256sNativeFamily | [`0x804b3d50b5ad4535bcaffcf3d85f192ba6feedff`](https://explore.qore.network/address/0x804b3d50b5ad4535bcaffcf3d85f192ba6feedff) | [0x27039269…](https://explore.qore.network/tx/0x27039269d5d37bdde111116bf3ed1c459876def362fc81bbb7c04bdd2b5e5488) |
| BreakRegistry | [`0xaf1dfbab81088398bd4ac972022a9d7ecfaade3a`](https://explore.qore.network/address/0xaf1dfbab81088398bd4ac972022a9d7ecfaade3a) | [0x835e2560…](https://explore.qore.network/tx/0x835e25604a0b7f133124cfabfc4ff4a06fc6cfb189542c978eb51bdd7ad0f863) |
| CutawayFactory | [`0xc95ea439ebabfa63436b4bb3a2d3d57c4ec165d2`](https://explore.qore.network/address/0xc95ea439ebabfa63436b4bb3a2d3d57c4ec165d2) | [0xbfe08e3b…](https://explore.qore.network/tx/0xbfe08e3b28e1d84dad6bc0364e817a1ff7a3a7e1fd1ad05923fa150ffa319af3) |
| DrillKit | [`0xe9d96510d7f3d968ce8b3c9275aea193cac53c1b`](https://explore.qore.network/address/0xe9d96510d7f3d968ce8b3c9275aea193cac53c1b) | [0x3295a4a0…](https://explore.qore.network/tx/0x3295a4a0176b1014ad07a4303a86e1e3c9af8305de4c67c9e601e0e339b8e025) |
| CutawayRouter | [`0x36026246af6e174c20debda58b756dda8f56dc56`](https://explore.qore.network/address/0x36026246af6e174c20debda58b756dda8f56dc56) | [0xc9002ad7…](https://explore.qore.network/tx/0xc9002ad78ab90d8a33dbdc046eb89b838c8086af15501a6fd6680625ca843833) |
| Native SLH-DSA verifier (CosmWasm) | `qor1sv5yyarvh4jrc9vgfkssghrlknu0s4xuvxyn2u9jv78fpzsjtmysu0frle` | governance proposal |
<!-- /gen:addresses -->

## Architecture

```mermaid
flowchart LR
  subgraph Browser
    QX[QoreX wallet<br/>ML-DSA-87 signArbitrary]
    RP[Reserve phrase<br/>SLH-DSA signing in a Web Worker]
  end
  subgraph EVM["QoreChain EVM lane"]
    R[CutawayRouter]
    V[CutawayVault clones]
    F[CutawayFactory]
    BR[BreakRegistry<br/>canaries + bounties]
    M[MlDsa87AccountFamily] -->|pqcKeyStatus + pqcVerify| PQ[(0x0a01 / 0x0a02)]
    S1[SlhDsaSha2_128sFamily<br/>SHA-256 precompile]
    S2[SlhDsaNativeFamily] -->|0x0901 bridge| B[(cross-VM bridge)]
  end
  subgraph Native["QoreChain Native lane (CosmWasm)"]
    NV[cutaway-slh-verifier<br/>all FIPS 205 sets]
    QR[qday-receipts]
  end
  QX --> RL[Relayer: pays gas only<br/>EVM window scoped to router, factory, drill kit]
  RP --> RL
  RL --> R --> V
  RL --> F --> V
  V --> M & S1 & S2
  V -->|isBroken| BR
  B -.->|after the governance proposal passes| NV
  BR -->|break receipt| QR
```

Solid arrows run on testnet today. The dotted arrow is the Native SHA2-256s verifier, stored by a governance proposal; until it is on the bridge allowlist, the SHA2-256s key reads as "not verified" (fail closed) and the EVM SHA2-128s reserve carries the reserve group.

## Repository

| Path | What |
|---|---|
| `contracts/` | Solidity (Foundry): vault, factory, break registry, router, drill kit, signature families, the SLH-DSA-SHA2-128s verifier, tests and NIST vectors |
| `native/slh-verifier/` | CosmWasm SLH-DSA verifier (Rust), reproducible build, ACVP and noble vectors |
| `packages/sdk/` | TypeScript: canary keys, reserve phrase → SLH-DSA keys, drill keys, QoreChain helpers, ABIs |
| `services/relayer/` | HTTP relayer and the on-chain drill |
| `apps/web/` | Web app (scaffolded with create-qorechain-dapp, viem-wagmi template) |
| `scripts/` | Deploy, governance proposal, measurements, README rendering |
| `deployments/`, `results/` | Addresses and recorded runs; the tables above are rendered from them |

## Run it

```sh
npm install
cd contracts && forge test            # Solidity suite, NIST ACVP vectors, invariants
cd native && cargo test               # CosmWasm verifier
npm run test:sdk
# your own drill against the deployed contracts (needs funded testnet accounts in an env file)
cd services/relayer && npx tsx --env-file=<your.env> src/cli-drill.ts 0.2
```

Environment variables are listed in `.env.example`. The reproducible wasm build is described in `native/slh-verifier/BUILD.md`.

## Built with

QoreChain kits: `@qorechain/sdk` and `@qorechain/evm` (hybrid native transactions, key registration with proof of possession, scoped EVM windows), `@qorechain/qoresign` and `@qorechain/pqc` (message format, ML-DSA-87), `@qorechain/qorex-rainbowkit` (QoreX connect), `create-qorechain-dapp` (the web app scaffold). Network features: hybrid ML-DSA-87 transactions, PQC key registration with proof of possession, scoped EVM windows, `pqcVerify` and `pqcKeyStatus` in Solidity, cross-VM EVM → Native calls, approved Native contracts (`qday-receipts`), test tokens.

Open source used and credited: `QDayVault` from QoreChain's Build Before Q-Day Workshop 2 (Apache-2.0, the drill's baseline, unchanged), OpenZeppelin Contracts 5.4, forge-std, `@noble/post-quantum`, `@noble/curves`, `@noble/hashes`, `@scure/bip39`, RustCrypto `slh-dsa` 0.1.0 (vendored with one manifest change, see `native/slh-verifier/BUILD.md`), CosmWasm, viem, wagmi, RainbowKit, React, Vite, Hono. Test vectors: NIST ACVP-Server SLH-DSA sigVer.

## Honest limits

- Canaries catch **public** breaks. A forger who keeps quiet will not claim a bounty; that is what the daily limit and the every-group rule are for, and an owner can drop the lattice key voluntarily at any time.
- Money outside a vault is not protected: a lattice break would expose an account's native balance and its EVM window.
- The EVM reserve is SLH-DSA-SHA2-128s (category 1) because the EVM has no SHA-512 precompile; the Native-lane reserve is SHA2-256s (category 5).
- The SLH-DSA verifiers pass the NIST ACVP cases listed above but are not externally audited. Testnet only: QoreChain's PQC precompiles are not active on mainnet yet.

Full threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Our security review, with a regression test for every finding: [docs/AUDIT.md](docs/AUDIT.md).

## License

MIT. `contracts/src/drill/QDayVault.sol` keeps its Apache-2.0 licence.
