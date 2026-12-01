/** Display facts for each signature family Cutaway uses. Sizes come from results/summary.json. */
import { keccak256, toHex, type Hex } from "viem";
import type { CanaryAlgorithm } from "@cutaway/sdk/keys";
import type { ContractName } from "./deployment";
import { summary } from "./summary";

export const algorithmId = (name: CanaryAlgorithm): Hex => keccak256(toHex(name));

export interface AlgorithmInfo {
  alg: CanaryAlgorithm;
  family: "lattice" | "hash" | "curve";
  standard: string;
  pkBytes?: number;
  sigBytes?: number;
  where: string;
}

export const ALGORITHMS: AlgorithmInfo[] = [
  {
    alg: "ML-DSA-87",
    family: "lattice",
    standard: "FIPS 204",
    pkBytes: summary.sizes.mlDsa87PublicKey,
    sigBytes: summary.sizes.mlDsa87Signature,
    where: "QoreChain pqcVerify precompile",
  },
  {
    alg: "SLH-DSA-SHA2-128s",
    family: "hash",
    standard: "FIPS 205",
    pkBytes: summary.sizes.slh128sPublicKey,
    sigBytes: summary.sizes.slh128sSignature,
    where: "Solidity verifier in the EVM",
  },
  {
    alg: "SLH-DSA-SHA2-256s",
    family: "hash",
    standard: "FIPS 205",
    pkBytes: summary.sizes.slh256sPublicKey,
    sigBytes: summary.sizes.slh256sSignature,
    where: "CosmWasm verifier on the Native lane",
  },
  { alg: "ECDSA-secp256k1", family: "curve", standard: "SEC 2", where: "ecrecover in the EVM" },
];

export const ALG_BY_ID: Record<string, AlgorithmInfo> = Object.fromEntries(ALGORITHMS.map((a) => [algorithmId(a.alg), a]));

/** How a vault module is described, by the contract name of its family. */
export const MODULE_INFO: Partial<Record<ContractName, { title: string; detail: string; reserveKey?: "slh128s" | "slh256s" }>> = {
  MlDsa87AccountFamily: { title: "ML-DSA-87", detail: "QoreX account key, checked by pqcVerify" },
  MlDsa87Family: { title: "ML-DSA-87", detail: "raw public key, checked by pqcVerify" },
  SlhDsaSha2_128sFamily: { title: "SLH-DSA-SHA2-128s", detail: "reserve key, checked in the EVM", reserveKey: "slh128s" },
  SlhDsaSha2_256sNativeFamily: {
    title: "SLH-DSA-SHA2-256s",
    detail: "reserve key, checked on the Native lane",
    reserveKey: "slh256s",
  },
  Secp256k1Family: { title: "ECDSA secp256k1", detail: "classical key" },
};

export const MODE_TEXT: Record<number, { label: string; tone: "good" | "cut" | "bad" }> = {
  0: { label: "Every group live", tone: "good" },
  1: { label: "Main cut away", tone: "cut" },
  2: { label: "Reserve cut away", tone: "cut" },
  3: { label: "Frozen", tone: "bad" },
};
