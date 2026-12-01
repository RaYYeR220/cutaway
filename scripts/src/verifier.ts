import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fromBech32, toBech32, toUtf8 } from "@cosmjs/encoding";

export const VERIFIER_LABEL = "cutaway-slh-verifier-v1";
export const GOV_AUTHORITY = "qor10d07y265gmmuvt4z0w9aw880jnsr700jwfyxr3";
export const DEFAULT_WASM = new URL("../../native/artifacts/cutaway_slh_verifier.wasm", import.meta.url);

/** wasmd MsgInstantiateContract2 address (fix_msg = false): Module("wasm", lp(checksum) lp(creator) lp(salt) lp("")). */
export function instantiate2Address(checksum: Uint8Array, creator: string, salt: Uint8Array, prefix: string): string {
  const u64 = (n: number) => {
    const b = Buffer.alloc(8);
    b.writeBigUInt64BE(BigInt(n));
    return b;
  };
  const creatorData = fromBech32(creator).data;
  const key = Buffer.concat([
    Buffer.from("wasm"), Buffer.from([0]),
    u64(checksum.length), Buffer.from(checksum),
    u64(creatorData.length), Buffer.from(creatorData),
    u64(salt.length), Buffer.from(salt),
    u64(0),
  ]);
  const typeHash = createHash("sha256").update("module").digest();
  const data = createHash("sha256").update(Buffer.concat([typeHash, key])).digest();
  return toBech32(prefix, data);
}


/** Address the verifier gets when the governance proposal instantiates it (no admin, fixed salt). */
export function verifierAddress(wasmPath: string | URL = process.env.CUTAWAY_VERIFIER_WASM ?? DEFAULT_WASM): string {
  const checksum = createHash("sha256").update(readFileSync(wasmPath)).digest();
  return instantiate2Address(checksum, GOV_AUTHORITY, toUtf8(VERIFIER_LABEL), "qor");
}
