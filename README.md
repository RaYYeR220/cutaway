# Cutaway

**A reserve parachute for money on QoreChain.** Keep a second set of keys that relies only on hash functions. If the lattices under every QoreChain key ever fall, your vault cuts the lattice key away in the same block the break is proven, and a phrase on paper brings the money home.

In the drill on QoreChain testnet, three vaults hold the same money and an attacker can forge the owner's lattice signatures: **the workshop vault loses 100%, a vault with no reserve locks 100% away from its owner, a Cutaway vault loses only its daily limit (10%) and the owner recovers the other 90%.** Every step is a real transaction you can open below, or rerun yourself.

- Live app: **https://cutaway-blond.vercel.app** · run the drill: [/drill](https://cutaway-blond.vercel.app/drill) · live canaries: [/registry](https://cutaway-blond.vercel.app/registry)
- Project page: https://build.qorechain.io/p/cutaway
- Review in five minutes: [JUDGES.md](JUDGES.md) · every claim and its evidence: [docs/CLAIMS.md](docs/CLAIMS.md) · threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)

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
Drill 0, 2026-12-01 16:04 UTC, 0.3 QOR in each vault, reserve checked with SLH-DSA-SHA2-128s in the EVM.

| Vault | Start | After the silent break | After the proof | End | Outcome |
|---|---|---|---|---|---|
| A · workshop QDayVault ([`0x870d6BCa7B5095234B0F4E1a6538308DE13b36Ec`](https://explore.qore.network/address/0x870d6BCa7B5095234B0F4E1a6538308DE13b36Ec)) | 0.3 | 0 | 0 | 0 | drained by the attacker |
| B · Cutaway, ML-DSA-87 only ([`0xd0B6F375e3F9Cb87ba44dc2506d64c2b94247263`](https://explore.qore.network/address/0xd0B6F375e3F9Cb87ba44dc2506d64c2b94247263)) | 0.3 | 0.3 | 0.3 | 0.3 | frozen: the owner is locked out too |
| C · Cutaway with reserve ([`0x1A646D3967cEd70982DDf9a60ADb473182e088b3`](https://explore.qore.network/address/0x1A646D3967cEd70982DDf9a60ADb473182e088b3)) | 0.3 | 0.27 | 0.27 | 0 | attacker got the daily limit only; owner recovered the rest |

| Step | Transaction | Result | Tx |
|---|---|---|---|
| silent | A · workshop vault, forged lattice signature | ✅ executed | [0x3282dac5…](https://explore.qore.network/tx/0x3282dac5ed985ab1610a1020f1620193fcd454fe2355375e3f12fdb43ae28c37) |
| silent | C · Cutaway, everything with the forged key | ⛔ refused: `NotAuthorised` | [0x70c2a35f…](https://explore.qore.network/tx/0x70c2a35f5f647e7f90a0b2e6f10120d6b9c430a114e13d18649c32e753eac9de) |
| silent | C · Cutaway, the daily allowance | ✅ executed | [0xb08c03da…](https://explore.qore.network/tx/0xb08c03da299cf3d49fd17f5820be0028a10dc29130e4d729e60f5722772e54c3) |
| prove | Proof of break: forged signature for the ML-DSA-87 canary | ✅ executed | [0x51a9299b…](https://explore.qore.network/tx/0x51a9299ba22f457e4efb0e77fdc7646b8b39216ce6647c67276fa8ffc69e4ae0) |
| after | B · no reserve, forged key after the proof | ⛔ refused: `Frozen` | [0xe593640c…](https://explore.qore.network/tx/0xe593640c6202fa0d10b26822d7a2362746bf49c645e699ec6e6453749aa5e9f6) |
| after | C · Cutaway, forged key after the proof | ⛔ refused: `NotAuthorised` | [0xa8875ea8…](https://explore.qore.network/tx/0xa8875ea895583f79446a550067834156f54177706c49939c6b852d300c57b97f) |
| rescue | C · owner moves everything with the reserve key | ✅ executed | [0xc77e878f…](https://explore.qore.network/tx/0xc77e878fa8ce6add4198e08b6b2158fc4f69aeee5512cf432e7dd98b8009d64b) |
| rescue | B · owner tries with the only key it has | ⛔ refused: `Frozen` | [0x6775d7eb…](https://explore.qore.network/tx/0x6775d7ebd51fe684e3260ca6c32465b5c5b234a264afbedd7f03cf8c1f395e0f) |

Drill registry: [`0x7F89f3D6Cb2517D3Eab3E77b4466bd9Fb833157E`](https://explore.qore.network/address/0x7F89f3D6Cb2517D3Eab3E77b4466bd9Fb833157E) (canary keys published in `packages/sdk/src/drill.ts`).
<!-- /gen:drill -->

## Numbers

<!-- gen:numbers -->
| What | Number | Where it comes from |
|---|---|---|
| Solidity tests | 94 + 3 invariants × 4,096 calls | `contracts/test` (`forge test`) |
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
| MlDsa87Family | [`0x876f73e4c1b2a41530497531e34dcbeb5fa952ef`](https://explore.qore.network/address/0x876f73e4c1b2a41530497531e34dcbeb5fa952ef) | [0x7df52774…](https://explore.qore.network/tx/0x7df52774bb42f1c20e03863ebf788f6ef5f43a3967e2ccd0de121503f6d75d6d) |
| MlDsa87AccountFamily | [`0xd48727920d1673e10687a1ba5ecc39f97ad66071`](https://explore.qore.network/address/0xd48727920d1673e10687a1ba5ecc39f97ad66071) | [0xf36105de…](https://explore.qore.network/tx/0xf36105de2e86c737dee24c32bbb9d45f9a4daef438ea365ba09174a7ded9b297) |
| Secp256k1Family | [`0x8813113497806d5d0e81b3962349e842762feffd`](https://explore.qore.network/address/0x8813113497806d5d0e81b3962349e842762feffd) | [0x473e295c…](https://explore.qore.network/tx/0x473e295c4c30accc79e2e6b75538be740b99b875a111905a344d3b99d368e238) |
| SlhDsaSha2_128sFamily | [`0xbd15d908c21bdd9ba32b5eac1c7a7a6901cb6b06`](https://explore.qore.network/address/0xbd15d908c21bdd9ba32b5eac1c7a7a6901cb6b06) | [0x2562b042…](https://explore.qore.network/tx/0x2562b04269d7c12d3c70bfe0b230282e38344c14c9d7d99fef3f5fb023b42e2b) |
| SlhDsaSha2_256sNativeFamily | [`0x097fe6ea25fadcb44608b29b38b6ac82eb63a067`](https://explore.qore.network/address/0x097fe6ea25fadcb44608b29b38b6ac82eb63a067) | [0x6dab0fb1…](https://explore.qore.network/tx/0x6dab0fb1f2d5d442e8d836a35de28083ec37214febef6724aacb3d6401d55f0f) |
| BreakRegistry | [`0x901800fa465b946bcaedaeedd7fc73aca058fb4e`](https://explore.qore.network/address/0x901800fa465b946bcaedaeedd7fc73aca058fb4e) | [0x3e4fca8a…](https://explore.qore.network/tx/0x3e4fca8a46041ebf7e4fd7df09865e7dea26d1702a028b0f002bf0258a115ed5) |
| CutawayFactory | [`0x9ca795ac08cc55483cdec96c628932f0fa29108b`](https://explore.qore.network/address/0x9ca795ac08cc55483cdec96c628932f0fa29108b) | [0x07d6f6d2…](https://explore.qore.network/tx/0x07d6f6d236b7ad68c356ffb904339426a11f96e9e36fd97fcc95326b7ef15566) |
| DrillKit | [`0xfaa2b58dd6b7a52193eaea64fd6d4da2b1972efa`](https://explore.qore.network/address/0xfaa2b58dd6b7a52193eaea64fd6d4da2b1972efa) | [0x6dad4412…](https://explore.qore.network/tx/0x6dad44126f2386daac8c2e2dc300cbfc2447387a8d361a1a2b10cea9fbb14e71) |
| CutawayRouter | [`0x50702dafaee9b173aa6c005924c0560f4f414417`](https://explore.qore.network/address/0x50702dafaee9b173aa6c005924c0560f4f414417) | [0x3f6e0672…](https://explore.qore.network/tx/0x3f6e06722196006ffd5fddaa1ea2becb9bed52bcc97ae05ef0e5fa96d20bf82d) |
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

Full threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## License

MIT. `contracts/src/drill/QDayVault.sol` keeps its Apache-2.0 licence.
