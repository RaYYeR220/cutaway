import { formatEther, parseEther } from "viem";

/** "0.300000" → "0.3", 1234.5 → "1,234.5" (at most `max` decimals). */
export function fmtQor(value: bigint | string | number, max = 4): string {
  const s = typeof value === "bigint" ? formatEther(value) : String(value);
  const n = Number(s);
  if (!Number.isFinite(n)) return s;
  if (n !== 0 && Math.abs(n) < 10 ** -max) return `<${(10 ** -max).toFixed(max)}`;
  return n.toLocaleString("en-US", { maximumFractionDigits: max, minimumFractionDigits: 0 });
}

export function toWei(qor: string): bigint | null {
  const s = qor.trim();
  if (!/^\d+(\.\d{0,18})?$/.test(s)) return null;
  try {
    return parseEther(s);
  } catch {
    return null;
  }
}

export function short(addr: string, head = 6, tail = 4): string {
  if (!addr) return "";
  if (addr.length <= head + tail + 1) return addr;
  return `${addr.slice(0, head)}…${addr.slice(-tail)}`;
}

export function fmtInt(n: number | bigint | string): string {
  const v = typeof n === "string" ? Number(n) : n;
  return typeof v === "bigint" ? v.toLocaleString("en-US") : v.toLocaleString("en-US");
}

export function fmtDuration(seconds: number): string {
  if (seconds <= 0) return "no delay";
  if (seconds < 3600) return `${Math.round(seconds / 60)} min`;
  if (seconds < 86_400) return `${+(seconds / 3600).toFixed(1)} h`;
  const d = +(seconds / 86_400).toFixed(1);
  return `${d} day${d === 1 ? "" : "s"}`;
}

export function fmtElapsed(ms: number): string {
  const s = Math.floor(ms / 1000);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** Short, plain explanation for a decoded contract error. */
export function explainReason(reason?: string): string | undefined {
  if (!reason) return undefined;
  const name = reason.replace(/\(.*$/, "");
  const map: Record<string, string> = {
    NotAuthorised: "the signatures did not satisfy the vault's rule",
    Frozen: "every key group of this vault is cut away",
    Expired: "the signed deadline has passed",
    SignatureCount: "wrong number of signatures for this vault",
    InvalidProof: "the forgery did not verify",
    AlreadyBroken: "this canary is already dead",
    UnknownAlgorithm: "no canary for that algorithm",
    KeyDidNotSign: "one key's signature did not verify",
    BrokenAlgorithm: "a key uses an algorithm that is already broken",
    BadPolicy: "the policy is malformed",
    TransferFailed: "the recipient refused the transfer",
    UnknownTarget: "not a Cutaway contract",
    BadPqcSignature: "the ML-DSA-87 signature did not verify",
  };
  return map[name];
}
