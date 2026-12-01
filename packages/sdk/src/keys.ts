/**
 * Key material for Cutaway: the public canary keys nobody holds, and the owner's reserve keys.
 *
 * Canary keys are expanded from published phrases ("nothing up my sleeve"), so anyone can rebuild
 * them and check that the on-chain registry holds exactly these bytes. Nobody can know a secret key
 * for them:
 *  - ML-DSA-87: a uniformly random public key almost surely has no short secret behind it at all;
 *    forging a signature for it is the SelfTargetMSIS problem ML-DSA's security rests on.
 *  - SLH-DSA: the public root is random, so a signature means finding hash preimages/collisions.
 *  - secp256k1: the point comes from RFC 9380 hash-to-curve, so nobody knows its discrete log.
 *
 * Reserve keys are SLH-DSA keys derived from a 24-word phrase the owner writes down. They rely only
 * on SHA-2, so they stay sound if lattices or curves fall.
 */
import { shake256 } from "@noble/hashes/sha3.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { secp256k1, secp256k1_hasher } from "@noble/curves/secp256k1.js";
import { slh_dsa_sha2_128s, slh_dsa_sha2_256s } from "@noble/post-quantum/slh-dsa.js";
import { generateMnemonic, mnemonicToEntropy, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";

export const CANARY_VERSION = "v1";
export const CANARY_DST = "CUTAWAY-CANARY-V1_secp256k1_XMD:SHA-256_SSWU_RO_";

export type CanaryAlgorithm = "ML-DSA-87" | "SLH-DSA-SHA2-128s" | "SLH-DSA-SHA2-256s" | "ECDSA-secp256k1";

/** Phrase a canary key is expanded from. */
export function canaryPhrase(alg: CanaryAlgorithm): string {
  return `Cutaway canary ${CANARY_VERSION} | ${alg}`;
}

/** How the key is derived, as stored on chain next to it. */
export function canaryOrigin(alg: CanaryAlgorithm): string {
  if (alg === "ECDSA-secp256k1") return `hash_to_curve("${canaryPhrase(alg)}", DST "${CANARY_DST}")`;
  return `SHAKE-256("${canaryPhrase(alg)}")`;
}

/**
 * The canary key as the on-chain family expects it: raw public key for ML-DSA and SLH-DSA,
 * 20-byte address for secp256k1.
 */
export function canaryKey(alg: CanaryAlgorithm): Uint8Array {
  const phrase = utf8ToBytes(canaryPhrase(alg));
  switch (alg) {
    case "ML-DSA-87":
      return shake256(phrase, { dkLen: 2592 });
    case "SLH-DSA-SHA2-128s":
      return shake256(phrase, { dkLen: 32 });
    case "SLH-DSA-SHA2-256s":
      return shake256(phrase, { dkLen: 64 });
    case "ECDSA-secp256k1": {
      const point = secp256k1_hasher.hashToCurve(phrase, { DST: CANARY_DST });
      const uncompressed = point.toBytes(false);
      return keccak_256(uncompressed.subarray(1)).subarray(12);
    }
  }
}

export const CANARY_ALGORITHMS: CanaryAlgorithm[] = [
  "ML-DSA-87",
  "SLH-DSA-SHA2-128s",
  "SLH-DSA-SHA2-256s",
  "ECDSA-secp256k1",
];

// ------------------------------------------------------------------ reserve

export interface ReserveKeys {
  /** SLH-DSA-SHA2-128s, checked in the EVM (NIST category 1). */
  slh128s: { publicKey: Uint8Array; secretKey: Uint8Array };
  /** SLH-DSA-SHA2-256s, checked on the Native lane (NIST category 5). */
  slh256s: { publicKey: Uint8Array; secretKey: Uint8Array };
}

const RESERVE_DOMAIN = "Cutaway reserve v1 | ";

/** A fresh 24-word reserve phrase (256 bits of entropy). */
export function newReservePhrase(): string {
  return generateMnemonic(wordlist, 256);
}

export function isReservePhrase(phrase: string): boolean {
  return validateMnemonic(normalise(phrase), wordlist);
}

/** Both reserve key pairs from one phrase. Deterministic: the paper copy is the whole backup. */
export function reserveKeysFromPhrase(phrase: string): ReserveKeys {
  const words = normalise(phrase);
  if (!validateMnemonic(words, wordlist)) throw new Error("Not a valid 24-word reserve phrase");
  const entropy = mnemonicToEntropy(words, wordlist);
  const seed = (label: string, len: number) =>
    shake256(new Uint8Array([...utf8ToBytes(RESERVE_DOMAIN + label), ...entropy]), { dkLen: len });
  return {
    slh128s: slh_dsa_sha2_128s.keygen(seed("SLH-DSA-SHA2-128s", 48)),
    slh256s: slh_dsa_sha2_256s.keygen(seed("SLH-DSA-SHA2-256s", 96)),
  };
}

/** FIPS 205 pure SLH-DSA signature with an empty context, as the on-chain verifiers expect. */
export function signReserve(keys: ReserveKeys, which: "slh128s" | "slh256s", message: Uint8Array): Uint8Array {
  const scheme = which === "slh128s" ? slh_dsa_sha2_128s : slh_dsa_sha2_256s;
  return scheme.sign(message, keys[which].secretKey);
}

export function verifyReserve(which: "slh128s" | "slh256s", publicKey: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
  const scheme = which === "slh128s" ? slh_dsa_sha2_128s : slh_dsa_sha2_256s;
  return scheme.verify(sig, message, publicKey);
}

function normalise(phrase: string): string {
  return phrase.trim().toLowerCase().split(/\s+/).join(" ");
}

export const hex = (b: Uint8Array): `0x${string}` => `0x${bytesToHex(b)}`;

/** Used by tests: a secp256k1 key whose address is checked like the canary's. */
export function addressOfSecp256k1Secret(secret: Uint8Array): Uint8Array {
  const pub = secp256k1.getPublicKey(secret, false);
  return keccak_256(pub.subarray(1)).subarray(12);
}
