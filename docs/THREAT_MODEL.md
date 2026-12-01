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
- Cannot change the policy (needs every live group), and a queued change can be cancelled by any single live key.
- **Outcome: loss bounded by the daily limit until the break is proven or the owner acts.** Tested by `invariant_lossBoundedByDailyLimit` and the drill's "silent" step.

### A3. Lattice forger, after the break is proven ("proven break")
Same power as A2, but someone has submitted a valid forgery for the public ML-DSA-87 canary.
- From that block, every vault reading the registry ignores every ML-DSA-87 key. The forger's signatures count for nothing.
- **Outcome: moves nothing.** The owner moves everything with the reserve phrase alone. Tested by `invariant_nothingMovesAfterProvenBreak` and the drill's "after" and "rescue" steps.

### A4. Reserve phrase thief
Holds the owner's 24-word reserve phrase.
- Symmetric to A2: one live key suffices below the daily limit, so the thief can take at most the daily limit per day; above it the MAIN group must also sign.
- **Outcome: loss bounded by the daily limit.** The owner should rotate the reserve keys with a policy change (MAIN + the remaining reserve sign; the change waits out the policy delay; the thief can delay it by cancelling, but cannot redirect funds above the limit).

### A5. Canary griefer
Wants to kill a canary to disrupt vaults.
- A canary key is expanded from a published phrase. For ML-DSA-87 and SLH-DSA the key is uniformly random, so no secret key is known to anyone (for ML-DSA a random public key almost surely has no short secret at all); for secp256k1 the point comes from RFC 9380 hash-to-curve. Killing a canary therefore requires an actual forgery of the scheme, which is exactly the event the canary exists to report.
- The registry has no owner and no admin. Canaries are fixed at deployment and a dead canary cannot be revived.
- Claims name the claimant inside the signed message, so a proof copied from the mempool cannot redirect the bounty.

### A6. Malicious or broken relayer
- The relayer only pays gas. Vault actions carry their authority in signatures, and the relayer's EVM window is scoped to the router, the factory and the drill kit.
- The router forwards only to contracts the factory or drill kit created, or to the public registry.
- A relayer can refuse service. Anyone else can submit the same signed call directly.

### A7. Native lane unavailable
The SLH-DSA-SHA2-256s reserve is checked by a CosmWasm contract on the Native lane through the cross-VM bridge. If the bridge refuses (allowlist change, chain incident), that key returns "not verified" (fail closed). The vault's second reserve, SLH-DSA-SHA2-128s, is checked inside the EVM and keeps working, so the reserve group stays usable. Tested by `test_nativeReserveFailsClosedWhenBridgeRefuses`.

## What stops what

| Control | Where | Fails closed when |
|---|---|---|
| Every live group must sign above the daily limit | `CutawayVault._authorise` | a group's signature is missing or invalid |
| Keys of a broken algorithm are ignored | `CutawayVault._authorise`, `BreakRegistry.isBroken` | the registry says broken |
| All groups broken → frozen | `CutawayVault._authorise` | nothing can move |
| Owner's ML-DSA key must be registered with proof of possession | `MlDsa87AccountFamily` via `pqcKeyStatus` | key missing, wrong algorithm, no PoP |
| Every key proves possession at creation and in policy changes | `CutawayFactory.createVault`, `proposePolicy` | any key fails to sign |
| Policy changes wait `policyDelay`; any single live key cancels | `proposePolicy`, `cancelPolicy` | — |
| Replay protection: vault, nonce, deadline and chain id in every signed text | `withdrawMessage`, `policyMessage` | nonce used, deadline passed |
| Inactive precompile or bridge returns empty data | `QorePrecompiles` length checks | treated as "not verified" |

## Not claimed

- **Canaries catch public breaks, not silent ones.** An attacker who can forge ML-DSA-87 and keeps quiet will not claim a bounty. That is why the daily limit and the every-group rule exist (A2), and why an owner can drop the lattice key voluntarily at any time (`test_voluntaryCutAwayDropsMainKey`).
- **Money outside the vault is not protected.** A lattice break would expose the account's native QOR balance and its EVM window, which are chain-level. Cutaway protects what sits inside a vault.
- **SLH-DSA-SHA2-128s is NIST category 1.** The EVM has no SHA-512 precompile, which the larger parameter sets need, so the EVM reserve uses the 128-bit set. The Native-lane reserve uses SHA2-256s (category 5).
- **The SLH-DSA implementations are not externally audited.** The Solidity verifier passes all 28 NIST ACVP SLH-DSA-SHA2-128s sigVer cases we used and cross-checks against @noble/post-quantum; the CosmWasm verifier wraps the RustCrypto `slh-dsa` crate and is tested against the same kinds of vectors. Neither replaces an audit.
- **Reserve phrase custody is on the owner.** If the phrase and the account key are both lost, nothing can recover the vault.
- **Testnet only.** QoreChain's PQC precompiles are not active on mainnet yet.
