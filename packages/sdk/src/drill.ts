/**
 * Published keys for the lattice-break drill.
 *
 * The drill shows what happens when a signature algorithm is broken, without breaking anything:
 * its canary keys are ordinary key pairs derived from a phrase printed right here, so anyone can
 * reproduce every "forged" signature the drill submits. Drill registries are marked isDrill on chain
 * and are never read by real vaults.
 */
import { shake256, keccak_256 } from "@noble/hashes/sha3.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s, slh_dsa_sha2_256s } from "@noble/post-quantum/slh-dsa.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";

export const DRILL_PHRASE = "Cutaway drill v1 | these keys are public on purpose";

const seed = (label: string, len: number) => shake256(utf8ToBytes(`${DRILL_PHRASE} | ${label}`), { dkLen: len });

export interface DrillCanaryKeys {
  mlDsa87: { publicKey: Uint8Array; secretKey: Uint8Array };
  slh128s: { publicKey: Uint8Array; secretKey: Uint8Array };
  slh256s: { publicKey: Uint8Array; secretKey: Uint8Array };
  secp256k1: { secretKey: Uint8Array; address: Uint8Array };
}

let cached: DrillCanaryKeys | undefined;

export function drillCanaryKeys(): DrillCanaryKeys {
  if (cached) return cached;
  const secpSk = seed("ECDSA-secp256k1", 32);
  const pub = secp256k1.getPublicKey(secpSk, false);
  cached = {
    mlDsa87: ml_dsa87.keygen(seed("ML-DSA-87", 32)),
    slh128s: slh_dsa_sha2_128s.keygen(seed("SLH-DSA-SHA2-128s", 48)),
    slh256s: slh_dsa_sha2_256s.keygen(seed("SLH-DSA-SHA2-256s", 96)),
    secp256k1: { secretKey: secpSk, address: keccak_256(pub.subarray(1)).subarray(12) },
  };
  return cached;
}

/** A "forged" ML-DSA-87 signature for the drill canary (FIPS 204 pure, empty context). */
export function drillForgeMlDsa(message: Uint8Array): Uint8Array {
  return ml_dsa87.sign(message, drillCanaryKeys().mlDsa87.secretKey);
}
