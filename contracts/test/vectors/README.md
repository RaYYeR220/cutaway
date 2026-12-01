# Test vectors

## slh-dsa-sha2-128s-acvp.json

NIST ACVP sample vectors for SLH-DSA signature verification (FIPS 205), filtered to the
SLH-DSA-SHA2-128s parameter set.

- Source: https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json
- Retrieved: 2026-12-01 (vsId 53, revision FIPS205)
- Kept: test group 31 (`signatureInterface: internal`, 14 cases) and test group 19
  (`signatureInterface: external`, `preHash: pure`, 14 cases). Both passing (4) and failing (24)
  cases are kept. The HashSLH-DSA group (`preHash: preHash`) is left out.
- Per case: `tcId`, `tgId`, `signatureInterface`, `testPassed`, `reason`, and the hex fields
  `pk`, `message`, `context` (empty for the internal interface) and `signature`. The secret key
  and signing randomness from the source file are dropped.

Rebuild with `node tools/filter-acvp-slh.mjs internalProjection.json test/vectors/slh-dsa-sha2-128s-acvp.json`
from `contracts/`.

## slh-dsa-sha2-128s-noble.json

Twelve signatures made with `@noble/post-quantum` 0.7.1 (`slh_dsa_sha2_128s`) by
`tools/gen-slh-vectors.mjs`: three key pairs, empty, short and long messages, messages sized so
H_msg lands on a SHA-256 block boundary, contexts of 1, 10 and 255 bytes, deterministic and
hedged signing, and one signature over the internal interface. Keys and randomness are derived
from fixed labels, so `cd tools && npm ci && npm run gen:slh` reproduces the file exactly.
