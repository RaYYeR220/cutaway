import { bytesToHex, type Hex } from "viem";
import { newReservePhrase, isReservePhrase } from "@cutaway/sdk/keys";

export { newReservePhrase, isReservePhrase };

export interface ReservePublicKeys {
  slh128s: Hex;
  slh256s: Hex;
}

let worker: Worker | undefined;
let seq = 0;
const pending = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void }>();

function getWorker(): Worker {
  worker ??= (() => {
    const w = new Worker(new URL("./reserve.worker.ts", import.meta.url), { type: "module" });
    w.onmessage = (e) => {
      const p = pending.get(e.data.id);
      if (!p) return;
      pending.delete(e.data.id);
      if (!e.data.ok) p.reject(new Error(e.data.error));
      else p.resolve(e.data.keys ?? bytesToHex(e.data.sig));
    };
    w.onerror = (e) => {
      for (const p of pending.values()) p.reject(new Error(e.message || "The signing worker stopped."));
      pending.clear();
      worker = undefined;
    };
    return w;
  })();
  return worker;
}

function ask<T>(msg: Record<string, unknown>): Promise<T> {
  const w = getWorker();
  const id = ++seq;
  return new Promise<T>((resolve, reject) => {
    pending.set(id, { resolve, reject });
    w.postMessage({ id, ...msg });
  });
}

/** Public reserve keys for a phrase, derived in the worker (no signing). */
export function reservePublicKeys(phrase: string): Promise<ReservePublicKeys> {
  return ask<ReservePublicKeys>({ kind: "keys", phrase });
}

/** Signs `message` with one reserve key in the worker. */
export function signWithReserve(phrase: string, which: "slh128s" | "slh256s", message: string): Promise<Hex> {
  return ask<Hex>({ kind: "sign", phrase, which, message });
}
