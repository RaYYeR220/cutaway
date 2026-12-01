// Extracts the SLH-DSA-SHA2-128s signature verification cases from NIST's ACVP sample file
// and writes them in the shape the Foundry tests read.
//
//   curl -o internalProjection.json \
//     https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json
//   node tools/filter-acvp-slh.mjs internalProjection.json test/vectors/slh-dsa-sha2-128s-acvp.json
//
// Kept: parameterSet SLH-DSA-SHA2-128s, the "internal" interface and the "external" interface
// with preHash "pure", both passing and failing cases. HashSLH-DSA groups are left out.

import { readFileSync, writeFileSync } from 'node:fs';

const SOURCE =
  'https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json';

const [input, output] = process.argv.slice(2);
if (!input || !output) {
  console.error('usage: node filter-acvp-slh.mjs <internalProjection.json> <out.json>');
  process.exit(1);
}

const hex = (s) => '0x' + (s ?? '').toLowerCase();
const file = JSON.parse(readFileSync(input, 'utf8'));
const cases = [];

for (const group of file.testGroups) {
  if (group.parameterSet !== 'SLH-DSA-SHA2-128s') continue;
  const internal = group.signatureInterface === 'internal';
  const pure = group.signatureInterface === 'external' && group.preHash === 'pure';
  if (!internal && !pure) continue;
  for (const t of group.tests) {
    cases.push({
      tcId: t.tcId,
      tgId: group.tgId,
      signatureInterface: group.signatureInterface,
      testPassed: t.testPassed,
      reason: t.reason,
      pk: hex(t.pk),
      message: hex(t.message),
      context: hex(internal ? '' : t.context),
      signature: hex(t.signature),
    });
  }
}

const out = {
  source: SOURCE,
  vsId: file.vsId,
  algorithm: file.algorithm,
  mode: file.mode,
  revision: file.revision,
  parameterSet: 'SLH-DSA-SHA2-128s',
  count: cases.length,
  cases,
};
writeFileSync(output, JSON.stringify(out, null, 1) + '\n');
const passing = cases.filter((c) => c.testPassed).length;
console.log(`wrote ${cases.length} cases (${passing} valid, ${cases.length - passing} invalid) to ${output}`);
