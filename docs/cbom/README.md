# Cryptographic inventory (CBOM)

Generated with QoreScan 0.1.0 (`@qorechain/qorescan`, a dev dependency of `scripts/`):

```sh
npx qorescan solidity ./contracts/src --out docs/cbom/contracts-cbom.json
npx qorescan scan --network testnet --address qor1c59ntpd9xqyd2lxhx3qxht9ycyq5z0uk9vugpc --out docs/cbom/deployer-account-cbom.json
```

What QoreScan found in the contracts: ECDSA secp256k1 (the curve canary), Keccak-256, ML-DSA-87 (the `pqcVerify` / `pqcKeyStatus` precompiles) and SHA-256 (the SHA-256 precompile the SLH-DSA verifier hashes with).

**What it missed:** QoreScan 0.1.0 has no entry for SLH-DSA (FIPS 205). Hash-based signatures checked in Solidity show up only as "SHA-256". We added the two SLH-DSA components by hand (`SLH-DSA-SHA2-128s`, NIST level 1, in the EVM; `SLH-DSA-SHA2-256s`, level 5, on the Native lane), each marked `cutaway:added-by = hand`. An inventory that cannot see a vault's fallback algorithm would report it as single-assumption, which is exactly the risk Cutaway exists to remove.

The point of the inventory for a Cutaway vault: three hardness assumptions (curve, lattice, hash) appear side by side, and the Break Registry has one canary for each signature algorithm listed.
