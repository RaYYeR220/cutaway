# Review Cutaway in five minutes

Prefer to watch first? The 2:47 demo video runs the same drill: https://youtu.be/lsT2p76WUrY

No wallet, no funds, nothing to install for steps 1–3.

## 1. Run the drill (2 minutes)
Open **https://cutaway-blond.vercel.app/drill** and press **Run the drill**. The relayer creates a drill registry (canary keys published on purpose) and three vaults with the same money for the same owner, then you press four buttons. Every row is a real transaction on QoreChain testnet with an explorer link.

| Step | What you should see |
|---|---|
| Silent break | The attacker can sign with the owner's ML-DSA-87 key. **A** (the workshop `QDayVault`) is drained. **C** (Cutaway) refuses "everything" with `NotAuthorised` and gives only the daily allowance. |
| Prove the break | A forged signature for the drill's ML-DSA-87 canary is accepted by `pqcVerify`. The canary dies; C's mode turns to 1 (main cut away), B's to 3 (frozen). |
| Attack after the proof | The same forged key now moves nothing: B refuses with `Frozen`, C with `NotAuthorised`. |
| Rescue with the reserve | C's owner signs with the SLH-DSA reserve alone and gets the rest. B's owner is locked out. |

A recorded run with every transaction is in the README ("Proof on chain"), rendered from `results/drill-*.json`.

## 2. Check the canaries (1 minute)
Open **https://cutaway-blond.vercel.app/registry**. Each tile is read from the public `BreakRegistry`; the page re-derives each canary key from its published phrase in your browser and shows ✓ when the bytes match the chain. `claimMessage` shows the exact text a forger must sign (it names the claimant, so a copied proof cannot redirect the bounty).

## 3. Read the rules in code (2 minutes)
- `contracts/src/CutawayVault.sol` → `_authorise`: keys of a broken algorithm are skipped; below the daily limit one live key, above it every live group; no live group → `Frozen`.
- `contracts/src/BreakRegistry.sol` → `claim`: the family's own `verify` judges the forgery; no owner, no admin, a dead canary stays dead.
- `contracts/src/families/MlDsa87AccountFamily.sol`: the owner's key is read live with `pqcKeyStatus` (registered + algorithm 1 + proof of possession) and checked with `pqcVerify` over the QoreX message format.
- `contracts/src/slh/SlhDsaSha2_128s.sol`: FIPS 205 SLH-DSA-SHA2-128s in Solidity (all 28 NIST ACVP sigVer cases used pass).
- `native/slh-verifier/`: the CosmWasm verifier for every FIPS 205 parameter set, reached from Solidity through the cross-VM bridge.

## Post-Quantum dApp requirements → where they are

| Requirement | Where |
|---|---|
| Scoped EVM window | The relayer's window lists only `CutawayRouter`, `CutawayFactory`, `DrillKit` (`services/relayer/src/core.ts` → `ensureWindow`); check it live: `GET https://api-testnet.qore.host/qorechain/pqc/v1/evm_window/qor1cqsxmshtq67cnapfr2wm7hyj3r2lewdmtvft7r` |
| `pqcVerify` | `contracts/src/lib/QorePrecompiles.sol` (`mlDsaVerify`), used by `MlDsa87AccountFamily`, `MlDsa87Family` and the ML-DSA-87 canary |
| `pqcKeyStatus` | `QorePrecompiles.provenMlDsaKey`, used by `MlDsa87AccountFamily` |
| Two-stage QCAI audit | `docs/AUDIT.md` and `docs/audit/` |
| Foundry tests | `contracts/test` — 148 tests and 4 invariants, including a regression test for every self-audit finding in `contracts/test/audit` (`forge test`) |

## Evidence index
- Every public claim and its evidence tier: [docs/CLAIMS.md](docs/CLAIMS.md)
- Threat model and what is not claimed: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- Security review: 2 High, 1 Medium and 5 Low findings in our own code, each fixed and pinned by a test: [docs/AUDIT.md](docs/AUDIT.md)
- Addresses: `deployments/diana.json` · recorded runs: `results/`
