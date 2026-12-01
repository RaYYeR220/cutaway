// Generates SLH-DSA test vectors for the Cutaway verifier contract with
// @noble/post-quantum, an independent implementation of FIPS 205.
//
//   cd native/tools && npm ci && node gen-vectors.mjs
//
// Output: ../slh-verifier/tests/vectors/noble-slh-dsa.json
//
// Everything is deterministic: key seeds and messages are derived from fixed
// labels and signing uses the deterministic variant (opt_rand = PK.seed), so
// running this again produces a byte-identical file.
//
// Each parameter set gets four valid signatures from three key pairs (empty
// message, 1-byte message, 4099-byte message, and a 32-byte message signed
// with a non-empty context). Every derived case (a flipped bit in sig, msg or
// pk, a missing or wrong context, the sibling hash family) is checked against
// noble before it is written, and the expected result stored is noble's.

import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from '@noble/hashes/sha2.js';
import { shake256 } from '@noble/hashes/sha3.js';
import * as slh from '@noble/post-quantum/slh-dsa.js';

const here = dirname(fileURLToPath(import.meta.url));
const OUT = join(here, '..', 'slh-verifier', 'tests', 'vectors', 'noble-slh-dsa.json');

// Contract name -> noble export. Keep in sync with ParamSet::ALL in
// slh-verifier/src/params.rs.
const SETS = [
  ['sha2-128s', 'slh_dsa_sha2_128s'],
  ['sha2-128f', 'slh_dsa_sha2_128f'],
  ['sha2-192s', 'slh_dsa_sha2_192s'],
  ['sha2-192f', 'slh_dsa_sha2_192f'],
  ['sha2-256s', 'slh_dsa_sha2_256s'],
  ['sha2-256f', 'slh_dsa_sha2_256f'],
  ['shake-128s', 'slh_dsa_shake_128s'],
  ['shake-128f', 'slh_dsa_shake_128f'],
  ['shake-192s', 'slh_dsa_shake_192s'],
  ['shake-192f', 'slh_dsa_shake_192f'],
  ['shake-256s', 'slh_dsa_shake_256s'],
  ['shake-256f', 'slh_dsa_shake_256f'],
];

const enc = new TextEncoder();
const LABEL = 'cutaway/slh-verifier/vectors/';
const derive = (label, len) => shake256(enc.encode(LABEL + label), { dkLen: len });
const b64 = (u8) => Buffer.from(u8).toString('base64');

const MESSAGES = {
  empty: new Uint8Array(0),
  'one-byte': new Uint8Array([0x5a]),
  long: derive('long-message', 4099),
  digest: sha256(enc.encode('cutaway reserve key rotation')),
};
const CONTEXT = enc.encode('cutaway/reserve-key');

/** Sibling set with identical sizes but the other hash family. */
const sibling = (name) =>
  name.startsWith('sha2-') ? name.replace('sha2-', 'shake-') : name.replace('shake-', 'sha2-');

function flip(u8, index, mask) {
  const out = Uint8Array.from(u8);
  out[index] ^= mask;
  return out;
}

const verifyWith = (alg, { sig, msg, pk, context }) =>
  context === null ? alg.verify(sig, msg, pk) : alg.verify(sig, msg, pk, { context });

const valid = [];
const derived = [];
const algs = Object.fromEntries(SETS.map(([name, exp]) => [name, slh[exp]]));

for (const [name] of SETS) {
  const alg = algs[name];
  const keys = [0, 1, 2].map((i) => alg.keygen(derive(`${name}/key-${i}`, alg.lengths.seed)));
  const plan = [
    ['empty', 0, MESSAGES.empty, null],
    ['one-byte', 1, MESSAGES['one-byte'], null],
    ['long', 2, MESSAGES.long, null],
    ['context', 0, MESSAGES.digest, CONTEXT],
  ];

  const cases = {};
  for (const [label, k, msg, context] of plan) {
    const t0 = Date.now();
    const opts = context === null ? { extraEntropy: false } : { extraEntropy: false, context };
    const sig = alg.sign(msg, keys[k].secretKey, opts);
    const c = { id: `${name}/${label}`, param_set: name, pk: keys[k].publicKey, msg, context, sig };
    if (!verifyWith(alg, c)) throw new Error(`noble rejected its own signature ${c.id}`);
    cases[label] = c;
    valid.push(c);
    process.stderr.write(`${c.id}: signed in ${Date.now() - t0} ms\n`);
  }

  // Each derived case: [suffix, base label, mutation, mutated inputs, verifying set].
  const { empty, long, context } = cases;
  const one = cases['one-byte'];
  const sigLen = one.sig.length;
  const pkLen = one.pk.length;
  const steps = [
    ['sig-first-byte', one, { kind: 'flip', field: 'sig', index: 0, mask: 0x01 }],
    ['sig-middle-byte', long, { kind: 'flip', field: 'sig', index: sigLen >> 1, mask: 0x10 }],
    ['sig-last-byte', empty, { kind: 'flip', field: 'sig', index: sigLen - 1, mask: 0x80 }],
    ['msg-bit', one, { kind: 'flip', field: 'msg', index: 0, mask: 0x80 }],
    ['msg-long-bit', long, { kind: 'flip', field: 'msg', index: 2048, mask: 0x01 }],
    ['msg-extended', empty, { kind: 'append', field: 'msg', bytes: new Uint8Array([0x00]) }],
    ['pk-seed-bit', context, { kind: 'flip', field: 'pk', index: 0, mask: 0x01 }],
    ['pk-root-bit', context, { kind: 'flip', field: 'pk', index: pkLen - 1, mask: 0x01 }],
    ['context-missing', context, { kind: 'context', context: null }],
    ['context-wrong', context, { kind: 'context', context: flip(CONTEXT, CONTEXT.length - 1, 0x01) }],
    ['context-unexpected', one, { kind: 'context', context: CONTEXT }],
    // An explicit empty context is the same as no context: still valid.
    ['context-explicit-empty', empty, { kind: 'context', context: new Uint8Array(0) }],
    ['other-hash-family', empty, { kind: 'param_set', param_set: sibling(name) }],
  ];

  for (const [suffix, base, mutation] of steps) {
    const input = { sig: base.sig, msg: base.msg, pk: base.pk, context: base.context };
    let setName = name;
    if (mutation.kind === 'flip') input[mutation.field] = flip(input[mutation.field], mutation.index, mutation.mask);
    if (mutation.kind === 'append') input[mutation.field] = Uint8Array.from([...input[mutation.field], ...mutation.bytes]);
    if (mutation.kind === 'context') input.context = mutation.context;
    if (mutation.kind === 'param_set') setName = mutation.param_set;
    const expected = verifyWith(algs[setName], input);
    const shouldPass = suffix === 'context-explicit-empty';
    if (expected !== shouldPass) throw new Error(`${base.id}/${suffix}: noble returned ${expected}`);

    const out = { ...mutation };
    if (out.bytes) out.bytes = b64(out.bytes);
    if (out.context) out.context = b64(out.context);
    derived.push({ id: `${base.id}/${suffix}`, base: base.id, param_set: setName, mutation: out, valid: expected });
  }
}

const doc = {
  description:
    'FIPS 205 SLH-DSA (pure) vectors produced and checked with @noble/post-quantum. ' +
    '`valid` holds signatures noble made; each `derived` case applies `mutation` to its `base` ' +
    'and stores what noble returned for the result.',
  generator: 'native/tools/gen-vectors.mjs',
  library: '@noble/post-quantum@0.7.1',
  encoding: 'base64; "context": null means no context (the empty string)',
  valid: valid.map((c) => ({
    id: c.id,
    param_set: c.param_set,
    pk: b64(c.pk),
    msg: b64(c.msg),
    context: c.context === null ? null : b64(c.context),
    sig: b64(c.sig),
  })),
  derived,
};

// One case per line keeps diffs readable.
const lines = (arr) => arr.map((x) => '    ' + JSON.stringify(x)).join(',\n');
const text =
  '{\n' +
  Object.entries(doc)
    .map(([k, v]) => (Array.isArray(v) ? `  ${JSON.stringify(k)}: [\n${lines(v)}\n  ]` : `  ${JSON.stringify(k)}: ${JSON.stringify(v)}`))
    .join(',\n') +
  '\n}\n';
writeFileSync(OUT, text);
console.log(`wrote ${valid.length} valid and ${derived.length} derived cases to ${OUT}`);
