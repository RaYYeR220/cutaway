/**
 * Measures, on the live testnet, what each signature family costs to check, and that real
 * signatures verify there: eth_call for the result, eth_estimateGas for the cost.
 * Writes results/onchain-gas.json.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { encodeFunctionData, toHex, type Hex } from "viem";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ISignatureFamilyAbi } from "@cutaway/sdk/abi";
import { publicClient, readDeployments } from "./chain.ts";

const d = readDeployments();
const c = (n: string) => d.contracts[n].address as Hex;
const vectors = JSON.parse(readFileSync(new URL("../../contracts/test/vectors/slh-dsa-sha2-128s-noble.json", import.meta.url), "utf8"));
const v = vectors.cases.find((x: any) => x.signatureInterface === "pure" && (x.context === "0x" || !x.context) && x.message !== "0x");

async function measure(family: Hex, key: Hex, msg: Hex, sig: Hex) {
  const data = encodeFunctionData({ abi: ISignatureFamilyAbi, functionName: "verify", args: [key, msg, sig] });
  const ret = await publicClient.call({ to: family, data });
  const ok = ret.data === "0x0000000000000000000000000000000000000000000000000000000000000001";
  const gas = await publicClient.estimateGas({ to: family, data });
  const tampered = sig.slice(0, -2) + (sig.endsWith("00") ? "01" : "00");
  const bad = await publicClient.call({ to: family, data: encodeFunctionData({ abi: ISignatureFamilyAbi, functionName: "verify", args: [key, msg, tampered as Hex] }) });
  return { verifies: ok, tamperedVerifies: bad.data?.endsWith("1") ?? false, estimateGas: gas.toString() };
}

const kp = ml_dsa87.keygen(new Uint8Array(32).fill(9));
const m = new TextEncoder().encode("Cutaway gas measurement");
const mlSig = ml_dsa87.sign(m, kp.secretKey);
const out = {
  at: new Date().toISOString(),
  network: "qorechain-diana (EVM 9800)",
  note: "estimateGas of ISignatureFamily.verify called directly (includes calldata and call overhead)",
  "ML-DSA-87 via pqcVerify (MlDsa87Family)": await measure(c("MlDsa87Family"), toHex(kp.publicKey), toHex(m), toHex(mlSig)),
  "SLH-DSA-SHA2-128s in Solidity (SlhDsaSha2_128sFamily)": await measure(c("SlhDsaSha2_128sFamily"), v.pk, v.message, v.signature),
};
console.log(JSON.stringify(out, null, 2));
writeFileSync(new URL("../../results/onchain-gas.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");
