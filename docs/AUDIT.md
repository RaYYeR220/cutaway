# Security review

Before the final deployment we reviewed our own contracts and relayer the way an outside auditor would. We swept the usual bug classes, then wrote a proof-of-concept test for every finding before fixing anything. Each PoC asserted the **secure** property, so it failed while the bug existed. After the fix, the same test passes and stays in the suite as a regression test (`contracts/test/audit/`).

- **Scope:**
  - `contracts/src`: CutawayVault, CutawayFactory, BreakRegistry, CutawayRouter, DrillKit, QorePrecompiles, the five signature families and the SLH-DSA-SHA2-128s verifier;
  - the relayer in `services/relayer`.
- **Before:** commit `890416b` gave 15 failing PoCs and 5 passing safety checks.
- **After:** commits `458b01f` (relayer), `366eab2` (contracts) and `12ce236` (app, relayer, redeploy), then `85364c4` after the QoreChain QCAI audit below. All 148 tests and 4 invariants pass, and the contracts on QoreChain testnet are the fixed ones (`deployments/diana.json`).

## QoreChain QCAI audit

We ran the bundle of core contracts (`CutawayVault`, `CutawayFactory`, `BreakRegistry`, `CutawayRouter`, `QorePrecompiles`, the five signature families and their interfaces) through QoreChain's AI auditor twice: once on the code above, and again after acting on its findings.

Both stages used the same setting, Ethereum (EVM/Solidity), so the reports compare directly.

| Stage | Date (UTC) | Score | Findings | Report |
|---|---|---|---|---|
| 1 | 2 Dec 2026, 15:08 | 82/100 | 1 High, 2 Medium, 1 Low, 1 Info | [docs/audit/qcai-stage1-2026-12-02.pdf](audit/qcai-stage1-2026-12-02.pdf) |
| 2, after the fixes below | 2 Dec 2026, 16:08 | 82/100 | the same five headings, worded more generally | [docs/audit/qcai-stage2-2026-12-02.pdf](audit/qcai-stage2-2026-12-02.pdf) |

Stage 2 ran on the code as deployed, after `85364c4`. It raised no new issue, and repeated the five headings of stage 1 as general advice ("ensure that recovery proposals are properly authorized", "add explicit checks for return values"). We checked each one again against the new code; the answers below still hold. Read the score for what it is: a heuristic pass that names the risky areas of a contract (single-key recovery, limit arithmetic, external calls, loops, permissionless calls), not a proof that each one is exploitable. That is why every finding below carries our verdict and the test that backs it.

What we did with each stage 1 finding:

| Finding | Verdict | Action |
|---|---|---|
| High: privilege escalation through the recovery mechanism (`proposeRecovery`, `cancelPolicy`) | **Partly valid.** A single key can queue a recovery by design (A4b in the threat model). It waits `recoveryDelay`, and a live key of the other group cancels it. The real gap was narrower: a recovery signed only by keys whose algorithm was proven broken during the delay still applied. | Fixed in `85364c4`. The vault records which keys signed a recovery, and `applyPolicy` reverts with `RecoveryVoided` once all of them are cut away. Tests: `test_recoveryVoidedWhenItsSigningAlgorithmBreaks`, `test_reserveRecoveryStillAppliesAfterLatticeBreak`, `test_normalChangeIsNotSubjectToRecoveryCheck`. |
| Medium: overflow in the daily-limit calculation (`remainingToday`) | **Not an issue.** `spent >= limit ? 0 : limit - spent` cannot underflow, and `spentOn` grows with checked arithmetic. | Documented in the NatSpec. |
| Medium: unchecked return values in `withdraw` | **Not an issue.** The native transfer checks `ok` and reverts with `TransferFailed`; ERC-20 transfers go through SafeERC20. State is written before the transfer, under `nonReentrant`. | Documented in the NatSpec. |
| Low: unbounded loop in `_authorise` | **Not an issue.** `_checkPolicy` caps a policy at `MAX_MODULES` = 4 keys and `MAX_ASSETS` = 8 limited assets. | The asset cap became a named constant; both caps are documented. |
| Info: front-running `applyPolicy` | **By design.** The policy was fixed by its hash when it was queued, so whoever calls `applyPolicy` chooses only the moment after the delay, never the content. | Documented in the NatSpec. |

## Findings and fixes

| ID | Severity | What was wrong | Fix | Regression test |
|---|---|---|---|---|
| F1 | High | One live key could veto any change that needs every group, without limit. All actions also shared one nonce, so a thief could burn it with a zero-amount withdrawal and void the owner's pre-signed rescue. | A normal change can be cancelled only by every live group. Each signed text carries its own id and is used up by its hash, so nothing the thief signs can void the owner's text. A zero-amount withdrawal of an asset without a limit needs every group. | `AuditF1SingleKeyLockout.t.sol` (3), `test_copiedIdCannotBlockTheOwner`, `test_preSignedRescueSurvivesThiefsWithdrawals` |
| F2 | High | The MAIN module followed the account's on-chain ML-DSA key. A holder of the MAIN key could rotate the account key and lock the owner out. | The MAIN module pins `keccak256` of the owner's ML-DSA-87 public key. A signature carries the public key and must match the pin, so rotation changes nothing. `checkKey` binds a key only while it is the account's registered key with proof of possession. | `AuditF2RotationEviction.t.sol`, `test_onChainRotationDoesNotMovePinnedMainKey` |
| F3 | Low | Losing one group (the QoreX key or the reserve sheet) left the policy and unlisted assets locked for good. | `proposeRecovery`: one live key queues a new policy, which waits `recoveryDelay` (at least the policy delay and one hour, at most 30 days). Any live key of a group that did not sign it can cancel it. | `AuditF3SingleGroupLoss.t.sol` (2), `test_recoveryAfterLostMainKey`, `test_reserveCancelsThiefsRecovery` |
| F4 | Low | The factory accepted any signature family and indexed vaults by raw key bytes, so a stranger's vault could appear under "Your vaults". | The factory accepts only the families fixed at its deployment, checks every key with the family's `checkKey`, and indexes by `(family, key)`. | `AuditF4FactoryIndex.t.sol`, `test_familyNotAllowedIsRefused`, `test_keyTheFamilyRejectsIsRefused` |
| F5 | Info | Anyone could apply a queued policy whose keys had all been cut away while it waited, which froze the vault. | `applyPolicy` reverts with `Frozen` when no key of the new policy is live. | `AuditF5ApplyPolicy.t.sol`, `test_applyRefusesPolicyWithNoLiveKey` |
| F6 | Low | The precompile and bridge wrappers decoded with `abi.decode`, so a malformed reply reverted instead of returning "not verified". Through the registry's receipt mirror, that could block a proven break. | The replies are parsed by hand with bounds checks and a 16 KiB copy cap. Anything unexpected reads as "not usable" or `false`. The vault also wraps every family call in `try`. | `AuditF6PrecompileDecode.t.sol` (4), `AuditSafeChecks.t.sol` |
| F7 | Low | The router was payable, so it could pass the relayer's QOR on to contracts strangers built. | `relay` is non-payable, and the router carries no value. | `AuditF7RouterDrill.t.sol`, `test_routerCarriesNoValue` |
| F8 | Low | Anyone could set up the vaults of someone else's fresh drill. | Only the account that created a drill's registry can set up its vaults (`NotCreator`). | `test_BUG_F8_strangerHijacksSomeoneElsesFreshDrill`, `test_onlyTheCreatorSetsUpADrill` |
| F9 | Info | The daily limit resets at UTC midnight, so one key can spend two days' limits within seconds. | Kept as designed and documented in the threat model. | `test_F9_limitRunsByUtcCalendarDay` |
| F10 | Info | Copying someone's `createVault` call made the creator's own transaction revert and burn its gas. | `createVault` returns the existing vault when it is already deployed. | `test_BUG_F10_copiedCreateVaultMakesCreatorsTxRevert`, `test_existingVaultIsReturned` |
| R1 | Medium | The relayer could be drained: failing requests went out with an 8–10M gas limit, the rate limit trusted a client-supplied header, and the window re-opened itself. | Every user call is estimated first and never broadcast if it would revert; the refusal reason is decoded and returned. The rate limit uses the address the platform appends. There is a cap of 20 drills an hour for everyone together, and a daily budget. | relayer, `services/relayer/src/server.ts` |

## Post-quantum design: where the PQC precompiles are called

The EVM audit setting does not score quantum readiness, so here is the map. Every call goes through `contracts/src/lib/QorePrecompiles.sol`. Its wrappers never revert: an inactive precompile, a short answer or a malformed answer reads as "not verified" or "not usable".

| Precompile | Called from | What it protects | Tests |
|---|---|---|---|
| `pqcVerify` (0x…0a01), ML-DSA-87 | `MlDsa87AccountFamily.verify` via `QorePrecompiles.mlDsaVerify` | Every action the MAIN group signs: withdrawals, policy changes, recoveries, cancels and vault creation. The signature covers the vault's own text, in the QoreX format `qorechain-msg-v1\|<chain>\|` + text. It must come with the exact public key the vault pinned (keccak256), so rotating the account key on chain cannot move the vault to another key. | `test_mainSignatureMustCarryThePinnedKey`, `test_onChainRotationDoesNotMovePinnedMainKey`, `test_ownerAccountMustSign`, `test_BUG_F2_mainKeyHolderRotatesAccountAndEvictsOwnerForever`, `test_BUG_F6c_accountFamilyRevertsInsteadOfFalse` |
| `pqcVerify` (0x…0a01), ML-DSA-87 | `MlDsa87Family.verify` (raw key), used by `BreakRegistry.claim` for the lattice canary | Proof of a lattice break. Nobody holds a secret for the canary key, which is expanded from a published phrase, so the chain's own verifier accepting a signature for it is the proof. From that block, every vault stops counting ML-DSA-87 keys. | `test_validForgeryBreaksAlgorithmAndPaysBounty`, `test_invalidProofReverts`, `test_proofIsBoundToClaimant`, `testFuzz_randomProofNeverBreaks`, `test_canaryWithRealVerifierRejectsHonestSignatureOfOtherKey`, `test_latticeBreakCutsAwayMainKey`; on chain, the drill's "prove" step |
| `pqcKeyStatus` (0x…0a02) | `MlDsa87AccountFamily.checkKey` via `QorePrecompiles.provenMlDsaKey` | Binding a MAIN key when a vault is created, when a policy changes and when a recovery is queued. The account's registered key must be ML-DSA-87 (algorithm 1) with proof of possession, and its hash must equal the pin. A key the account does not hold, or holds without proof of possession, is refused. | `test_keyWithoutProofOfPossessionCannotBeBound`, `test_cannotPinAKeyTheAccountNoLongerHolds`, `test_keyTheFamilyRejectsIsRefused`, `test_newKeyMustProvePossession` |
| SHA-256 (0x02) | `SlhDsaSha2_128s` (the in-EVM SLH-DSA verifier) via `SlhDsaSha2_128sFamily` | The hash-based RESERVE group, which does not rely on lattices at all. It is what still moves money after a lattice break. | NIST ACVP 28/28, `test/slh/*`, `test_afterLatticeBreakReserveAloneMovesEverything`, `test_reserveRecoveryStillAppliesAfterLatticeBreak` |
| cross-VM bridge (0x…0901) | `SlhDsaNativeFamily` (the SLH-DSA-SHA2-256s reserve, checked on the Native lane) and `BreakRegistry._mirror` (break receipts) | A category 5 hash-based reserve, and a receipt of every break on the Native lane. Both fail closed when the bridge refuses. | `test_hashCanaryOnNativeLane`, `test_mirrorWritesNativeReceipt`, `test_breakStandsEvenIfNativeLaneRefuses`, `test_BUG_F6a_malformedBridgeReplyBlocksProvenBreak`, `test_BUG_F6b_nativeFamilyRevertsInsteadOfFalse` |

Measured on diana: one ML-DSA-87 check through `pqcVerify` costs 312,260 gas, and one SLH-DSA-SHA2-128s check in Solidity 845,849 (`results/onchain-gas.json`).

## Checked and found safe

- **Signed texts are unambiguous.** No withdraw, policy, recovery, cancel, create or claim signature is valid for another action, vault or chain (`testFuzz_SAFE_actionTextsAreDisjoint`). QoreX signatures are also bound to the `qorechain-msg-v1|<chain>|` domain.
- **Clones are locked.** Each clone is initialised in the transaction that creates it, and the implementation contract is locked (`test_SAFE_initializeLocked`).
- **No reentrancy.** Every state-changing vault function and every bounty path is `nonReentrant`. State is written before any transfer.
- **The SLH-DSA-SHA2-128s verifier is correct and memory-safe.**
  - Its parameters, hash functions and address layout follow FIPS 205, and every signature byte is bound.
  - It writes only above the free memory pointer. When gas runs out it reverts; it never returns false for a valid signature.
  - Tests: `test_SAFE_slhDoesNotTouchCallerMemoryAndIgnoresOverRead`, `testFuzz_SAFE_slhGasStarvationNeverReturnsFalseForValidSig`, `test_SAFE_slhDegenerateSignaturesReturnFalse`, plus the NIST ACVP and @noble/post-quantum suites.
- **The Native SHA2-256s verifier cannot be swapped.** Governance instantiated it with no admin, and the bridge pins its code id. The EVM family accepts only a reply that is exactly 64 bytes, starts with the verifier's magic value and says `valid`.

## Limits that remain after the fixes

- **Recovery trades safety for liveness.** A thief holding one group can queue a recovery. It takes effect unless the owner's other group cancels it within the recovery delay. The app sets that delay to seven times the policy delay.
- **Some recoveries cannot be cancelled.** One signed by both groups cannot be cancelled, since only the owner holds both. The group that signed a recovery cannot cancel it either, but the owner can replace it with a normal change.
- **A recovery dies with its signer.** A recovery signed only by keys whose algorithm is later proven broken never applies. An owner who lost the reserve and whose lattice key is then broken is left with a frozen vault rather than one handed to whoever forged the lattice signature.
- **The vault index only knows the keys present at creation.** A MAIN key added later by a policy change does not list the vault under `vaultsByKey`.
- **MAIN signatures are 7,219 bytes,** because the public key travels with each one. That costs about 41k gas of calldata per signature, and in return `verify` makes no registry call.
- **Drill registries are open.** Anyone can create a drill registry, and the router forwards calls to it. The caller pays the gas, and no value moves.
- **No external audit.** This review is internal. Neither the Solidity nor the CosmWasm SLH-DSA verifier has had an external audit.
