# Threat model

Cutaway protects money held in a `CutawayVault` on QoreChain. This page lists who we defend against, what each attacker can do, what stops them, and what we do not claim.

## Assumption families

Every signature scheme rests on one hard problem. Cutaway keeps keys from different families so that no single break decides the outcome.

| Family | Algorithm in Cutaway | Rests on | Broken by |
|---|---|---|---|
| curve | ECDSA secp256k1 (the account's classical key, used only to pay gas) | elliptic-curve discrete log | Shor's algorithm on a large quantum computer |
| lattice | ML-DSA-87, FIPS 204 (the owner's QoreChain account key, MAIN group) | Module-LWE / SelfTargetMSIS on structured lattices | a structured-lattice attack; on 30 Nov 2026 the CIRG said Anthropic's results "lower our long-term confidence in structured lattices" |
| hash | SLH-DSA-SHA2-128s and SLH-DSA-SHA2-256s, FIPS 205 (RESERVE group) | SHA-2 preimage and collision resistance | a break of SHA-2 at the given security level |

On QoreChain today every account answers to the lattice family alone: ML-DSA-87 is the only signature algorithm in the chain's registry. The chain can disable an algorithm by governance (`MsgDisableAlgorithm`), but it has no second algorithm to fall back to without a software release.

## Attackers

### A1. Classical key thief
Holds the owner's secp256k1 key (leaked, phished, or recovered by a quantum computer).
- Cannot sign vault actions: none of the vault's keys is classical. A classical key only pays gas.
- Cannot open an EVM window for the owner: that needs the owner's ML-DSA-87 signature on the native lane.
- **Outcome: moves nothing.**

### A2. Lattice forger, before anyone proves the break ("silent break")
Can produce ML-DSA-87 signatures for the owner's account key (a lattice break kept secret, or a stolen ML-DSA key).
- Can sign the MAIN group's part. Below the daily limit one live key is enough, so the forger can take **at most the daily limit per day**.
- Above the limit every live group must sign. The forger has no hash-based key, so larger withdrawals revert with `NotAuthorised`.
- Cannot change the policy (needs every live group), and cannot cancel a change the owner queued (that also needs every live group). The owner can always drop the lattice key.
- Can queue a recovery with the MAIN key alone. It waits the recovery delay, any live reserve key cancels it, and once the lattice break is proven it can no longer apply at all.
- Can rotate the account's key on chain (rotation is authorised by the old key). That changes nothing in the vault: the MAIN module is pinned to the hash of the public key it was created with, and the owner's original key keeps working.
- Each signed text carries its own id and is used up by its hash, not by the id, so the forger's own actions never invalidate a signature the owner has already made, even when the forger copies the owner's id.
- **Outcome: loss bounded by the daily limit until the break is proven or the owner acts, provided the owner cancels a hostile recovery within the recovery delay.** Tested by `invariant_lossBoundedByDailyLimit`, `invariant_keysNeverHandedToTheAttacker` and the drill's "silent" step.

### A3. Lattice forger, after the break is proven ("proven break")
Same power as A2, but someone has submitted a valid forgery for the public ML-DSA-87 canary.
- From that block, every vault reading the registry ignores every ML-DSA-87 key. The forger's signatures count for nothing.
- **Outcome: moves nothing.** The owner moves everything with the reserve phrase alone. Tested by `invariant_nothingMovesAfterProvenBreak` and the drill's "after" and "rescue" steps.

### A4. Reserve phrase thief
Holds the owner's 24-word reserve phrase.
- Symmetric to A2: one live key suffices below the daily limit, so the thief can take at most the daily limit per day; above it the MAIN group must also sign.
- **Outcome: loss bounded by the daily limit.** The owner should rotate the reserve keys with a policy change (MAIN + the remaining reserve sign; the change waits out the policy delay). The thief cannot cancel it, and a recovery the thief queues with the reserve alone is cancelled by the MAIN key or replaced by the owner's change.

### A4b. Owner loses one group
The QoreX device or the reserve sheet is gone, but not both.
- The remaining group queues a recovery: a new policy, signed by one live key, that applies after the recovery delay (at least the policy delay and at least one hour, at most 30 days). Any live key of the group that did not sign it can cancel it in that time, so a thief holding one group cannot take the vault over from an owner who still holds the other.
- If one person holds exactly one group and someone else holds the other, the vault cannot tell owner from thief: each can cancel the other's recovery, and each can take at most the daily limit per day.

### A5. Canary griefer
Wants to kill a canary to disrupt vaults.
- A canary key is expanded from a published phrase. For ML-DSA-87 and SLH-DSA the key is uniformly random, so no secret key is known to anyone (for ML-DSA a random public key almost surely has no short secret at all); for secp256k1 the point comes from RFC 9380 hash-to-curve. Killing a canary therefore requires an actual forgery of the scheme, which is exactly the event the canary exists to report.
- The registry has no owner and no admin. Canaries are fixed at deployment and a dead canary cannot be revived.
- Claims name the claimant inside the signed message, so a proof copied from the mempool cannot redirect the bounty.

### A6. Malicious or broken relayer
- The relayer only pays gas. Vault actions carry their authority in signatures, and the relayer's EVM window is scoped to the router, the factory and the drill kit.
- The router forwards only to contracts the factory or drill kit created, or to the public registry, and carries no value. The factory accepts only the signature families fixed at its deployment, so every factory vault runs known signature code.
- Only the account that created a drill registry can set up that drill's vaults.
- A relayer can refuse service. Anyone else can submit the same signed call directly.

### A7. Native lane unavailable
The SLH-DSA-SHA2-256s reserve is checked by a CosmWasm contract on the Native lane through the cross-VM bridge. If the bridge refuses (allowlist change, chain incident), that key returns "not verified" (fail closed). The vault's second reserve, SLH-DSA-SHA2-128s, is checked inside the EVM and keeps working, so the reserve group stays usable. Tested by `test_nativeReserveFailsClosedWhenBridgeRefuses`.

## What stops what

| Control | Where | Fails closed when |
|---|---|---|
| Every live group must sign above the daily limit | `CutawayVault._authorise` | a group's signature is missing or invalid |
| Keys of a broken algorithm are ignored | `CutawayVault._authorise`, `BreakRegistry.isBroken` | the registry says broken |
| All groups broken → frozen | `CutawayVault._authorise` | nothing can move |
| MAIN is pinned to the hash of the owner's ML-DSA-87 key; on-chain rotation does not move it | `MlDsa87AccountFamily.verify` | signature by any other key |
| A key is bound only while it is the account's registered key with proof of possession | `MlDsa87AccountFamily.checkKey` via `pqcKeyStatus` | key missing, rotated away, wrong algorithm, no PoP |
| Only the families fixed at factory deployment | `CutawayFactory.createVault`, `proposePolicy`, `proposeRecovery` | family not on the list |
| Every key proves possession at creation and in policy changes | `CutawayFactory.createVault`, `proposePolicy`, `proposeRecovery` | any key fails to sign |
| Policy changes wait `policyDelay`; only every live group cancels | `proposePolicy`, `cancelPolicy` | — |
| Recoveries (one key) wait `recoveryDelay`; a live key of a group that did not sign cancels | `proposeRecovery`, `cancelPolicy` | — |
| A recovery whose signing keys were all cut away during the delay never applies | `applyPolicy`, `recoveryKeys` | every signer's algorithm is broken |
| A policy with no live key is never applied | `applyPolicy` | every key of the new policy is cut away |
| Replay protection: vault, id, deadline and chain id in every signed text; each text is used once, by its hash | `withdrawMessage`, `policyMessage`, `recoveryMessage`, `cancelMessage`, `used` | text already used, deadline passed |
| Inactive precompile or bridge returns empty or malformed data | `QorePrecompiles` bounds-checked parsing | treated as "not verified" / "not usable" |

## Not claimed

- **Canaries catch public breaks, not silent ones.** An attacker who can forge ML-DSA-87 and keeps quiet will not claim a bounty. That is why the daily limit and the every-group rule exist (A2), and why an owner can drop the lattice key voluntarily at any time (`test_voluntaryCutAwayDropsMainKey`).
- **Money outside the vault is not protected.** A lattice break would expose the account's native QOR balance and its EVM window, which are chain-level. Cutaway protects what sits inside a vault.
- **SLH-DSA-SHA2-128s is NIST category 1.** The EVM has no SHA-512 precompile, which the larger parameter sets need, so the EVM reserve uses the 128-bit set. The Native-lane reserve uses SHA2-256s (category 5).
- **The SLH-DSA implementations are not externally audited.** The Solidity verifier passes all 28 NIST ACVP SLH-DSA-SHA2-128s sigVer cases we used and cross-checks against @noble/post-quantum; the CosmWasm verifier wraps the RustCrypto `slh-dsa` crate and is tested against the same kinds of vectors. Neither replaces an audit.
- **Reserve phrase custody is on the owner.** If the phrase and the account key are both lost, nothing can recover the vault.
- **Recovery trades safety for liveness.** A thief with one group can queue a recovery; it takes effect unless the owner cancels it within the recovery delay. The delay is at least one hour by contract; the app proposes seven times the policy delay.
- **The daily limit runs by UTC calendar day.** One key can spend a day's limit just before midnight and the next day's just after.
- **Testnet only.** QoreChain's PQC precompiles are not active on mainnet yet.
