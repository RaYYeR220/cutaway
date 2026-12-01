// Generates SLH-DSA-SHA2-128s signatures with @noble/post-quantum as a second, independent
// source of test vectors for the Solidity verifier (the first being NIST ACVP).
//
//   cd contracts/tools && npm ci && npm run gen:slh
//
// Keys come from fixed seeds and every signature uses fixed (or deterministic) randomness, so
// re-running the script reproduces the committed file byte for byte.

import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { slh_dsa_sha2_128s as slh } from '@noble/post-quantum/slh-dsa.js';

const output = process.argv[2] ?? '../test/vectors/slh-dsa-sha2-128s-noble.json';

const sha256 = (data) => new Uint8Array(createHash('sha256').update(data).digest());
const sha512 = (data) => new Uint8Array(createHash('sha512').update(data).digest());
const utf8 = (s) => new TextEncoder().encode(s);
const hex = (b) => '0x' + Buffer.from(b).toString('hex');

// Deterministic filler bytes: SHA-256 in counter mode over a label.
function stream(label, length) {
  const out = new Uint8Array(length);
  for (let i = 0, off = 0; off < length; i++, off += 32) {
    out.set(sha256(utf8(`${label}/${i}`)).subarray(0, Math.min(32, length - off)), off);
  }
  return out;
}

const keys = [0, 1, 2].map((i) => slh.keygen(sha512(utf8(`cutaway slh-dsa-sha2-128s key ${i}`)).subarray(0, 48)));

const deterministic = false; // FIPS 205 deterministic variant: opt_rand = PK.seed
const hedge = (label) => stream(`hedge ${label}`, 16);

const specs = [
  { name: 'key0 empty message', key: 0, message: new Uint8Array(0), entropy: deterministic },
  { name: 'key0 single zero byte', key: 0, message: new Uint8Array([0]), entropy: deterministic },
  { name: 'key0 32-byte digest', key: 0, message: sha256(utf8('cutaway')), entropy: deterministic },
  {
    name: 'key0 text',
    key: 0,
    message: utf8('cut away secp256k1 for vault 7, hand control to the reserve key, nonce 42'),
    entropy: deterministic,
  },
  { name: 'key0 long message (2048 bytes)', key: 0, message: stream('long', 2048), entropy: hedge('long') },
  { name: 'key1 hedged short message', key: 1, message: utf8('hello'), entropy: hedge('hello') },
  // 48 + 2 + 14 = 64: the H_msg input fills exactly one SHA-256 block.
  { name: 'key1 14-byte message', key: 1, message: stream('fourteen', 14), entropy: deterministic },
  { name: 'key1 55-byte message', key: 1, message: stream('fifty-five', 55), entropy: hedge('fifty-five') },
  {
    name: 'key2 short context',
    key: 2,
    context: utf8('cutaway/v1'),
    message: utf8('reserve key handoff'),
    entropy: deterministic,
  },
  {
    name: 'key2 255-byte context',
    key: 2,
    context: stream('max context', 255),
    message: stream('max context message', 100),
    entropy: hedge('max context'),
  },
  { name: 'key2 empty message with context', key: 2, context: utf8('x'), message: new Uint8Array(0), entropy: deterministic },
  { name: 'key1 internal interface', key: 1, internal: true, message: stream('internal', 64), entropy: hedge('internal') },
];

const cases = specs.map((spec) => {
  const { publicKey, secretKey } = keys[spec.key];
  const context = spec.context ?? new Uint8Array(0);
  let signature;
  let ok;
  if (spec.internal) {
    signature = slh.internal.sign(spec.message, secretKey, { extraEntropy: spec.entropy });
    ok = slh.internal.verify(signature, spec.message, publicKey);
  } else {
    signature = slh.sign(spec.message, secretKey, { context, extraEntropy: spec.entropy });
    ok = slh.verify(signature, spec.message, publicKey, { context });
  }
  if (!ok || signature.length !== 7856) throw new Error(`self-check failed for ${spec.name}`);
  return {
    name: spec.name,
    signatureInterface: spec.internal ? 'internal' : 'pure',
    pk: hex(publicKey),
    context: hex(context),
    message: hex(spec.message),
    signature: hex(signature),
  };
});

const out = {
  generator: '@noble/post-quantum 0.7.1, slh_dsa_sha2_128s',
  script: 'contracts/tools/gen-slh-vectors.mjs',
  parameterSet: 'SLH-DSA-SHA2-128s',
  count: cases.length,
  cases,
};
writeFileSync(output, JSON.stringify(out, null, 1) + '\n');
console.log(`wrote ${cases.length} signatures to ${output}`);
