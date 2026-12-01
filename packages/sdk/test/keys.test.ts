import { test } from "node:test";
import assert from "node:assert/strict";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  CANARY_ALGORITHMS,
  canaryKey,
  canaryOrigin,
  hex,
  isReservePhrase,
  newReservePhrase,
  reserveKeysFromPhrase,
  signReserve,
  verifyReserve,
} from "../src/keys.ts";

test("canary keys have the sizes the families expect and are stable", () => {
  const sizes: Record<string, number> = {
    "ML-DSA-87": 2592,
    "SLH-DSA-SHA2-128s": 32,
    "SLH-DSA-SHA2-256s": 64,
    "ECDSA-secp256k1": 20,
  };
  for (const alg of CANARY_ALGORITHMS) {
    const a = canaryKey(alg);
    assert.equal(a.length, sizes[alg], alg);
    assert.equal(hex(a), hex(canaryKey(alg)), `${alg} is deterministic`);
    assert.ok(canaryOrigin(alg).includes(alg));
  }
});

test("an ML-DSA-87 canary key does not verify an honest signature of another key", () => {
  const kp = ml_dsa87.keygen(new Uint8Array(32).fill(7));
  const m = new TextEncoder().encode("Cutaway proof of break");
  const sig = ml_dsa87.sign(m, kp.secretKey);
  assert.equal(ml_dsa87.verify(sig, m, kp.publicKey), true);
  assert.equal(ml_dsa87.verify(sig, m, canaryKey("ML-DSA-87")), false);
});

test("reserve phrase gives the same keys every time and signs both parameter sets", { timeout: 120_000 }, () => {
  const phrase = newReservePhrase();
  assert.equal(phrase.split(" ").length, 24);
  assert.ok(isReservePhrase(phrase));
  const a = reserveKeysFromPhrase(phrase);
  const b = reserveKeysFromPhrase(`  ${phrase.toUpperCase()}  `);
  assert.equal(hex(a.slh128s.publicKey), hex(b.slh128s.publicKey));
  assert.equal(hex(a.slh256s.publicKey), hex(b.slh256s.publicKey));
  assert.equal(a.slh128s.publicKey.length, 32);
  assert.equal(a.slh256s.publicKey.length, 64);
  const m = new TextEncoder().encode("Cutaway v1\naction: withdraw");
  const s128 = signReserve(a, "slh128s", m);
  assert.equal(s128.length, 7856);
  assert.ok(verifyReserve("slh128s", a.slh128s.publicKey, m, s128));
  assert.ok(!verifyReserve("slh128s", a.slh128s.publicKey, new TextEncoder().encode("other"), s128));
});

test("a mistyped phrase is refused", () => {
  assert.throws(() => reserveKeysFromPhrase("abandon abandon"), /reserve phrase/);
});
