// Cuts the NIST ACVP SLH-DSA sigVer file down to the cases the verifier's
// tests use, and re-encodes the byte strings as base64.
//
//   curl -o internalProjection.json \
//     https://raw.githubusercontent.com/usnistgov/ACVP-Server/<commit>/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json
//   node filter-acvp.mjs internalProjection.json <commit> <yyyy-mm-dd>
//
// Output: ../slh-verifier/tests/vectors/acvp-slh-dsa-sigver.json
//
// Kept:
//   - SHA2-128s, SHA2-192s, SHA2-256s: every case of the "external"/"pure"
//     groups (FIPS 205 SLH-DSA.Verify with a context) and of the "internal"
//     groups (slh_verify_internal on the already-encoded message).
//   - Every other parameter set: the first passing case of its
//     "external"/"pure" group, so each set the contract accepts has at least
//     one NIST-provided signature.
// Dropped: preHash (HashSLH-DSA) groups, and fields the tests do not need
// (sk, additionalRandomness, hashAlg, deferred).

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const [src, commit, fetched] = process.argv.slice(2);
if (!src || !commit || !fetched) {
  console.error('usage: node filter-acvp.mjs <internalProjection.json> <commit> <yyyy-mm-dd>');
  process.exit(1);
}

const here = dirname(fileURLToPath(import.meta.url));
const OUT = join(here, '..', 'slh-verifier', 'tests', 'vectors', 'acvp-slh-dsa-sigver.json');
const PATH = 'gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json';

const FULL = new Set(['SLH-DSA-SHA2-128s', 'SLH-DSA-SHA2-192s', 'SLH-DSA-SHA2-256s']);
// "SLH-DSA-SHAKE-256f" -> "shake-256f", "SLH-DSA-SHA2-128s" -> "sha2-128s"
const contractName = (acvp) => acvp.replace(/^SLH-DSA-/, '').toLowerCase();
const b64 = (hex) => Buffer.from(hex ?? '', 'hex').toString('base64');

const doc = JSON.parse(readFileSync(src, 'utf8'));
if (doc.algorithm !== 'SLH-DSA' || doc.mode !== 'sigVer' || doc.revision !== 'FIPS205') {
  throw new Error('not an SLH-DSA FIPS205 sigVer file');
}

const tests = [];
for (const g of doc.testGroups) {
  const pure = g.signatureInterface === 'external' && g.preHash === 'pure';
  const internal = g.signatureInterface === 'internal';
  if (!pure && !internal) continue;

  let picked;
  if (FULL.has(g.parameterSet)) picked = g.tests;
  else if (pure) picked = g.tests.filter((t) => t.testPassed).slice(0, 1);
  else continue;

  for (const t of picked) {
    tests.push({
      tgId: g.tgId,
      tcId: t.tcId,
      parameterSet: g.parameterSet,
      param_set: contractName(g.parameterSet),
      signatureInterface: g.signatureInterface,
      pk: b64(t.pk),
      message: b64(t.message),
      context: pure ? b64(t.context) : null,
      signature: b64(t.signature),
      testPassed: t.testPassed,
      reason: t.reason,
    });
  }
}

const out = {
  description:
    'Subset of the NIST ACVP SLH-DSA sigVer (FIPS 205) test vectors used by the Cutaway verifier tests. ' +
    'Byte strings are re-encoded from hex to base64; nothing else is changed.',
  source: `https://github.com/usnistgov/ACVP-Server/blob/${commit}/${PATH}`,
  fetched_from: `https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/${PATH}`,
  commit,
  fetched,
  vsId: doc.vsId,
  filter: 'native/tools/filter-acvp.mjs',
  tests,
};

const text =
  '{\n' +
  Object.entries(out)
    .map(([k, v]) =>
      Array.isArray(v)
        ? `  ${JSON.stringify(k)}: [\n${v.map((x) => '    ' + JSON.stringify(x)).join(',\n')}\n  ]`
        : `  ${JSON.stringify(k)}: ${JSON.stringify(v)}`,
    )
    .join(',\n') +
  '\n}\n';
writeFileSync(OUT, text);

const count = (f) => tests.filter(f).length;
console.log(
  `wrote ${tests.length} cases (${count((t) => t.signatureInterface === 'external')} external/pure, ` +
    `${count((t) => t.signatureInterface === 'internal')} internal; ` +
    `${count((t) => t.testPassed)} expected to pass) to ${OUT}`,
);
