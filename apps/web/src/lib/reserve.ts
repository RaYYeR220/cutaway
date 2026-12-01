import { bytesToHex, type Hex } from "viem";
import { reserveKeysFromPhrase, newReservePhrase, isReservePhrase } from "@cutaway/sdk/keys";

export { newReservePhrase, isReservePhrase };

/** Public reserve keys for a phrase (cheap: no signing). */
export function reservePublicKeys(phrase: string): { slh128s: Hex; slh256s: Hex } {
  const k = reserveKeysFromPhrase(phrase);
  return { slh128s: bytesToHex(k.slh128s.publicKey), slh256s: bytesToHex(k.slh256s.publicKey) };
}

let worker: Worker | undefined;
let seq = 0;
const pending = new Map<number, { resolve: (h: Hex) => void; reject: (e: Error) => void }>();

/** Signs `message` with one reserve key in a worker. */
export function signWithReserve(phrase: string, which: "slh128s" | "slh256s", message: string): Promise<Hex> {
  worker ??= (() => {
    const w = new Worker(new URL("./reserve.worker.ts", import.meta.url), { type: "module" });
    w.onmessage = (e) => {
      const p = pending.get(e.data.id);
      if (!p) return;
      pending.delete(e.data.id);
      e.data.ok ? p.resolve(bytesToHex(e.data.sig)) : p.reject(new Error(e.data.error));
    };
    return w;
  })();
  const id = ++seq;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    worker!.postMessage({ id, phrase, which, message });
  });
}
