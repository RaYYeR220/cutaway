# Cutaway

**A reserve parachute for money on QoreChain.** Keep a second set of keys that relies only on hash functions. If the lattices under every QoreChain key ever fall, your vault cuts the lattice key away in the same block the break is proven, and a phrase on paper brings the money home.

In the drill on QoreChain testnet, three vaults hold the same money and an attacker can forge the owner's lattice signatures: **the workshop vault loses 100%, a vault with no reserve locks 100% away from its owner, a Cutaway vault loses only its daily limit (10%) and the owner recovers the other 90%.** Every step is a real transaction you can open below, or rerun yourself.

- Live app: **https://cutaway-blond.vercel.app** · run the drill: [/drill](https://cutaway-blond.vercel.app/drill) · live canaries: [/registry](https://cutaway-blond.vercel.app/registry)
- Demo video (2:47): https://youtu.be/lsT2p76WUrY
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
Drill 0, 2026-12-02 15:20 UTC, 0.2 QOR in each vault, reserve checked with SLH-DSA-SHA2-128s in the EVM.

| Vault | Start | After the silent break | After the proof | End | Outcome |
|---|---|---|---|---|---|
| A · workshop QDayVault ([`0x7E8770A001d6cf415E70b2634355dBB3f3F0Fc14`](https://explore.qore.network/address/0x7E8770A001d6cf415E70b2634355dBB3f3F0Fc14)) | 0.2 | 0 | 0 | 0 | drained by the attacker |
| B · Cutaway, ML-DSA-87 only ([`0x75Bb902fd1624Bf4586D7D620adE855E81393e09`](https://explore.qore.network/address/0x75Bb902fd1624Bf4586D7D620adE855E81393e09)) | 0.2 | 0.2 | 0.2 | 0.2 | frozen: the owner is locked out too |
| C · Cutaway with reserve ([`0xd9bcdC5cfce70D6872d93b1041ed4877434368C5`](https://explore.qore.network/address/0xd9bcdC5cfce70D6872d93b1041ed4877434368C5)) | 0.2 | 0.18 | 0.18 | 0 | attacker got the daily limit only; owner recovered the rest |

| Step | Transaction | Result | Tx |
|---|---|---|---|
| silent | A · workshop vault, forged lattice signature | ✅ executed | [0x5c2e320f…](https://explore.qore.network/tx/0x5c2e320f9c01de1cabb795e5e441373d39e5a281b08fc688da9c0b0975cf76ba) |
| silent | C · Cutaway, everything with the forged key | ⛔ refused: `NotAuthorised` | [0xa580ea19…](https://explore.qore.network/tx/0xa580ea193014de0aef7361826f9e85fb1f84abe2f0c637523fde5294a5f1adf2) |
| silent | C · Cutaway, the daily allowance | ✅ executed | [0x01498411…](https://explore.qore.network/tx/0x01498411490b7df6fcb956a7f8879251577d18e4929b6bb0227a0bd6cee4cd8c) |
| prove | Proof of break: forged signature for the ML-DSA-87 canary | ✅ executed | [0xd888afd8…](https://explore.qore.network/tx/0xd888afd807c45ac7d6c4e6a256e4ae8043739875356bd35d3677938818f8d44a) |
| after | B · no reserve, forged key after the proof | ⛔ refused: `Frozen` | [0x5a464937…](https://explore.qore.network/tx/0x5a4649376a5a08db8cc23d3aeee21e72cfcd54697d753a585a94e35127c0278f) |
| after | C · Cutaway, forged key after the proof | ⛔ refused: `NotAuthorised` | [0x0b4252f1…](https://explore.qore.network/tx/0x0b4252f1446194c6b9e1c1cbb96def8eb4bde6a774a83511933b081e4d87e2cb) |
| rescue | C · owner moves everything with the reserve key | ✅ executed | [0x26ba153c…](https://explore.qore.network/tx/0x26ba153c1964bf348b9fd0f8a5d57deffe459cfae126d6091990641d70ddd8ba) |
| rescue | B · owner tries with the only key it has | ⛔ refused: `Frozen` | [0xedec9800…](https://explore.qore.network/tx/0xedec9800ff6b8e5065be17d5cbefb0d4b63d3eb876ef3f18240f01c365597479) |

Drill registry: [`0x4b4454EDF6b36d11f520833e5A1c79d03385CF05`](https://explore.qore.network/address/0x4b4454EDF6b36d11f520833e5A1c79d03385CF05) (canary keys published in `packages/sdk/src/drill.ts`).
<!-- /gen:drill -->

## Numbers

<!-- gen:numbers -->
| What | Number | Where it comes from |
|---|---|---|
| Solidity tests | 148 + 4 invariants × 4,096 calls | `contracts/test` (`forge test`) |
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
| MlDsa87Family | [`0x269603005099c9a7a6b9036a348d5d439422093c`](https://explore.qore.network/address/0x269603005099c9a7a6b9036a348d5d439422093c) | [0x1f9f1e53…](https://explore.qore.network/tx/0x1f9f1e53816c1a88dd577d24a7f0ae8629552f730ca58aa7e0f79e027ae64284) |
| MlDsa87AccountFamily | [`0x4c3143b8ae93655aa6ecdc4ade556283a1b4974b`](https://explore.qore.network/address/0x4c3143b8ae93655aa6ecdc4ade556283a1b4974b) | [0x3e3109fc…](https://explore.qore.network/tx/0x3e3109fcced425dfd7b2b848e1eff11a04bef3aad1984584285bb84646f5cf30) |
| Secp256k1Family | [`0x4d5b7e32e11eed5b7043581f8eacd3d7daeede25`](https://explore.qore.network/address/0x4d5b7e32e11eed5b7043581f8eacd3d7daeede25) | [0x7e70c0a9…](https://explore.qore.network/tx/0x7e70c0a9ed3802fd13448d802783b9b71318aff9b720b341fa8d61dd038b0246) |
| SlhDsaSha2_128sFamily | [`0xc725cee3ae3b48d49575dc9247a7bc92aa3205aa`](https://explore.qore.network/address/0xc725cee3ae3b48d49575dc9247a7bc92aa3205aa) | [0x71fa3672…](https://explore.qore.network/tx/0x71fa367215c8f425d04ad64753abd161d2d4bf9bb965a7de81494b7a69fe6983) |
| SlhDsaSha2_256sNativeFamily | [`0x14f5942b122ae57f0e86c6649b937adc9c09a974`](https://explore.qore.network/address/0x14f5942b122ae57f0e86c6649b937adc9c09a974) | [0xc8184b08…](https://explore.qore.network/tx/0xc8184b08be61430d990380248db4260d2665ab25dcd6616cf89608d8691f856a) |
| BreakRegistry | [`0x8b4e746a7eff60a11d50d04daf6c855c80b9782c`](https://explore.qore.network/address/0x8b4e746a7eff60a11d50d04daf6c855c80b9782c) | [0xbe96c92a…](https://explore.qore.network/tx/0xbe96c92a08b5e26300147e312de7c89e5303c3c4b0f238bb7e9bd5b248959396) |
| CutawayFactory | [`0x9ad3c974b47cdcaca4f675366fed1ad549bd6a64`](https://explore.qore.network/address/0x9ad3c974b47cdcaca4f675366fed1ad549bd6a64) | [0x491c6694…](https://explore.qore.network/tx/0x491c66942355df7a181876ecd8038a8eaa8ef567c07deb994c394a20d1d18669) |
| DrillKit | [`0xf155c151801eaa27402ce7cf2dc91a0240e8f8fa`](https://explore.qore.network/address/0xf155c151801eaa27402ce7cf2dc91a0240e8f8fa) | [0x8fbf7ce0…](https://explore.qore.network/tx/0x8fbf7ce0d82388ff1c32bcbab802c5701e423616181344a104f91d30fe9f738f) |
| CutawayRouter | [`0xba3032f4fdded8174076397e403987cf5d6beb88`](https://explore.qore.network/address/0xba3032f4fdded8174076397e403987cf5d6beb88) | [0x8fe77a3d…](https://explore.qore.network/tx/0x8fe77a3de861410d7465de5c9d1a4a5cfd2b9e8e05ece1affbe31b4a4f78dcf2) |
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
