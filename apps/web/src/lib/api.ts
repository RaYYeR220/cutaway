/** Client for the Cutaway relayer (it pays gas; it never signs for vaults). */
import type { Hex } from "viem";

export const RELAYER = (import.meta.env.VITE_RELAYER_URL as string | undefined) ?? "http://localhost:8787";

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${RELAYER}${path}`, { ...init, headers: { "content-type": "application/json", ...(init?.headers ?? {}) } });
  const body = await res.json();
  if (!res.ok) throw new Error(body.error ?? `HTTP ${res.status}`);
  return body as T;
}

export interface TxOutcome {
  hash: Hex;
  status: "success" | "reverted";
  reason?: string;
  gasUsed: string;
  block: string;
  url: string;
  label?: string;
}

export interface Config {
  contracts: Record<string, { address: Hex; tx: Hex }>;
  nativeVerifier: string;
  nativeReady: boolean;
  relayer: Hex;
  demoOwner: Hex;
}

export const api = {
  config: () => call<Config>("/api/config"),
  newDrill: () => call<{ drill: any; balances: any }>("/api/drills", { method: "POST" }),
  step: (id: number, step: "silent" | "prove" | "after" | "rescue") => call<{ drill: any; balances: any }>(`/api/drills/${id}/${step}`, { method: "POST" }),
  drill: (id: number) => call<{ drill: any; balances: any }>(`/api/drills/${id}`),
  relay: (target: Hex, data: Hex) => call<TxOutcome>("/api/relay", { method: "POST", body: JSON.stringify({ target, data }) }),
  create: (body: unknown) =>
    call<TxOutcome>("/api/create", { method: "POST", body: JSON.stringify(body, (_k, v) => (typeof v === "bigint" ? v.toString() : v)) }),
};
