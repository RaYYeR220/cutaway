/** The chain's record of an account's ML-DSA-87 key (native-lane REST, CORS open). */
import { concat, encodePacked, keccak256 } from "viem";
import { REST } from "./chain";

export interface PqcAccountStatus {
  found: boolean;
  possessionProven: boolean;
  algorithm?: string;
}

export async function pqcStatus(qor1: string): Promise<PqcAccountStatus> {
  const res = await fetch(`${REST}/qorechain/pqc/v1/account/${qor1}`);
  const body = await res.json().catch(() => ({}));
  if (!res.ok && res.status !== 404) throw new Error(body?.message ?? `HTTP ${res.status}`);
  const acc = body?.account ?? null;
  return {
    found: Boolean(body?.found && acc),
    possessionProven: Boolean(acc?.possession_proven),
    algorithm: acc?.algorithm_id !== undefined ? String(acc.algorithm_id) : undefined,
  };
}

/** The account's registered ML-DSA-87 public key, as hex (null when none is registered). */
export async function pqcPublicKey(qor1: string): Promise<`0x${string}` | null> {
  const res = await fetch(`${REST}/qorechain/pqc/v1/account/${qor1}`);
  const body = await res.json().catch(() => ({}));
  const b64: string | undefined = body?.account?.public_key;
  if (!b64) return null;
  const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  return `0x${Array.from(raw, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** MAIN module key: the account plus keccak256 of the ML-DSA-87 public key the vault pins. */
export function mainModuleKey(account: `0x${string}`, pubkey: `0x${string}`): `0x${string}` {
  return encodePacked(["address", "bytes32"], [account, keccak256(pubkey)]);
}

/** What the account family expects as a MAIN signature: the pinned public key, then the signature. */
export function mainSignature(pubkey: `0x${string}`, sig: `0x${string}`): `0x${string}` {
  return concat([pubkey, sig]);
}
