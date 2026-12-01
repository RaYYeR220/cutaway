/** Client for the Cutaway relayer (it pays gas; it never signs for vaults). */
import type { Hex } from "viem";

export const RELAYER = ((import.meta.env.VITE_RELAYER_URL as string | undefined) ?? "http://localhost:8787").replace(/\/+$/, "");

export class RelayerError extends Error {
  constructor(
    message: string,
    readonly kind: "offline" | "http" | "timeout",
    readonly status?: number,
  ) {
    super(message);
  }
}

async function call<T>(path: string, init?: RequestInit & { timeoutMs?: number }): Promise<T> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), init?.timeoutMs ?? 30_000);
  let res: Response;
  try {
    res = await fetch(`${RELAYER}${path}`, {
      ...init,
      signal: ctrl.signal,
      headers: { "content-type": "application/json", ...(init?.headers ?? {}) },
    });
  } catch (e) {
    clearTimeout(timer);
    if ((e as Error).name === "AbortError") throw new RelayerError("The relayer took too long to answer.", "timeout");
    throw new RelayerError("The relayer is not reachable right now.", "offline");
  }
  clearTimeout(timer);
  let body: any = undefined;
  try {
    body = await res.json();
  } catch {
    /* non-JSON answer */
  }
  if (!res.ok) throw new RelayerError(body?.error ?? `The relayer answered HTTP ${res.status}.`, "http", res.status);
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

export type DrillStep = "silent" | "prove" | "after" | "rescue";

export interface DrillState {
  id: number;
  registry: Hex;
  control: Hex;
  mainOnly: Hex;
  cutaway: Hex;
  /** QOR each vault was funded with, as a decimal string. */
  funded: string;
  reserveSet: "slh256s" | "slh128s";
  steps: Partial<Record<DrillStep, { at: string; txs: (TxOutcome & { label: string })[] }>>;
  setup: TxOutcome[];
}

export interface DrillBalances {
  A: string;
  B: string;
  C: string;
  latticeBroken: boolean;
  modeB: number;
  modeC: number;
}

export interface DrillResponse {
  drill: DrillState;
  balances: DrillBalances;
}

export const api = {
  config: () => call<Config>("/api/config", { timeoutMs: 8_000 }),
  newDrill: () => call<DrillResponse>("/api/drills", { method: "POST", timeoutMs: 240_000 }),
  step: (id: number, step: DrillStep) => call<DrillResponse>(`/api/drills/${id}/${step}`, { method: "POST", timeoutMs: 240_000 }),
  drill: (id: number) => call<DrillResponse>(`/api/drills/${id}`, { timeoutMs: 20_000 }),
  relay: (target: Hex, data: Hex) =>
    call<TxOutcome>("/api/relay", { method: "POST", body: JSON.stringify({ target, data }), timeoutMs: 180_000 }),
  create: (body: unknown) =>
    call<TxOutcome>("/api/create", {
      method: "POST",
      body: JSON.stringify(body, (_k, v) => (typeof v === "bigint" ? v.toString() : v)),
      timeoutMs: 180_000,
    }),
};
