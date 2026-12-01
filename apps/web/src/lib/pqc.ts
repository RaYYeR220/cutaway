/** The chain's record of an account's ML-DSA-87 key (native-lane REST, CORS open). */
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
