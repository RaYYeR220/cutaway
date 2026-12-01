# Claims and evidence

Every statement Cutaway makes in public, with how far it is proven.

- **VERIFIED-LIVE**: happened on QoreChain testnet; open the transaction or call the contract.
- **REPRODUCIBLE**: a command in this repository reproduces it.
- **MODELED**: follows from the design and tests, not observed on chain.
- **NOT CLAIMED**: we do not say this.

| Claim | Tier | Evidence |
|---|---|---|
| In the drill, the workshop `QDayVault` is drained by a forged ML-DSA-87 signature | VERIFIED-LIVE | README "Proof on chain", `results/drill-0.json` |
| A Cutaway vault gives a forged lattice key at most the daily limit before a break is proven | VERIFIED-LIVE · REPRODUCIBLE | drill "silent" step; `invariant_lossBoundedByDailyLimit` (`contracts/test/AttackerInvariant.t.sol`) |
| After a proven break the forged key moves nothing | VERIFIED-LIVE · REPRODUCIBLE | drill "after" step; `invariant_nothingMovesAfterProvenBreak` |
| The owner recovers the rest with the reserve phrase alone | VERIFIED-LIVE | drill "rescue" step |
| A vault with only a lattice key freezes after the proof, owner included | VERIFIED-LIVE | drill "after" and "rescue" steps (`Frozen`) |
| The cut-away takes effect in the block of the proof, with no transaction on the vault | REPRODUCIBLE | vaults read `BreakRegistry.isBroken` on every authorisation (`CutawayVault._authorise`); `test_latticeBreakCutsAwayMainKey` |
| The ML-DSA-87 canary is judged by QoreChain's own `pqcVerify` | VERIFIED-LIVE | drill "prove" transaction; `MlDsa87Family.verify` |
| Canary keys are expanded from published phrases | REPRODUCIBLE | `packages/sdk/src/keys.ts` (`canaryKey`), `/registry` page re-derives and compares |
| Nobody holds the ML-DSA-87 and SLH-DSA canary keys | MODELED | random public keys; see THREAT_MODEL (A5) |
| The Solidity SLH-DSA-SHA2-128s verifier passes 28/28 NIST ACVP sigVer cases used | REPRODUCIBLE | `forge test --match-path "test/slh/*"` |
| SLH-DSA-SHA2-128s verification costs ≈846k gas per transaction on diana; ML-DSA-87 via `pqcVerify` ≈312k | VERIFIED-LIVE | `results/onchain-gas.json` (`scripts/src/measure-gas.ts`) |
| The CosmWasm verifier passes 93/93 ACVP cases across the SHA2 sets and builds reproducibly | REPRODUCIBLE | `cargo test`, `native/slh-verifier/BUILD.md` |
| The SLH-DSA-SHA2-256s reserve is checked on the Native lane through the cross-VM bridge | MODELED until the governance proposal passes | `SlhDsaNativeFamily`, tests with a bridge stand-in; README marks it dotted |
| A break of the drill canary writes a receipt to the Native lane through the cross-VM bridge | VERIFIED-LIVE | drill "prove" transaction calls `qday-receipts`; project page shows Cross-VM verified |
| Every vault key proves possession at creation | REPRODUCIBLE | `CutawayFactory.createVault`; `test_everyKeyMustSignCreation` |
| The relayer cannot move money | MODELED · REPRODUCIBLE | vault ignores `msg.sender`; router only forwards; `DrillKitRouter.t.sol` |
| Cutaway protects money outside a vault | NOT CLAIMED | — |
| Canaries detect silent breaks | NOT CLAIMED | the daily limit bounds a silent break instead |
| The SLH-DSA implementations are audited | NOT CLAIMED | ACVP vectors and cross-implementation tests only; two-stage QCAI review in `docs/AUDIT.md` |
| Mainnet readiness | NOT CLAIMED | QoreChain's PQC precompiles are testnet-only today |
