/// <reference lib="webworker" />
/**
 * Reserve-key signing off the main thread. SLH-DSA signing is slow by design (about 2 s for
 * SHA2-128s and 9 s for SHA2-256s in JavaScript), so the page stays responsive while it runs.
 * The phrase never leaves this worker except as signatures.
 */
import { reserveKeysFromPhrase, signReserve } from "@cutaway/sdk/keys";

self.onmessage = (e: MessageEvent<{ id: number; phrase: string; which: "slh128s" | "slh256s"; message: string }>) => {
  const { id, phrase, which, message } = e.data;
  try {
    const keys = reserveKeysFromPhrase(phrase);
    const sig = signReserve(keys, which, new TextEncoder().encode(message));
    (self as unknown as Worker).postMessage({ id, ok: true, sig });
  } catch (err) {
    (self as unknown as Worker).postMessage({ id, ok: false, error: (err as Error).message });
  }
};
