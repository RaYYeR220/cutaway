/// <reference lib="webworker" />
/**
 * Reserve-key work off the main thread. SLH-DSA signing is slow by design (about 2 s for
 * SHA2-128s and 9 s for SHA2-256s in JavaScript), and even key generation takes a moment, so the
 * page stays responsive while it runs. The phrase never leaves this worker except as public keys
 * and signatures.
 */
import { bytesToHex } from "viem";
import { reserveKeysFromPhrase, signReserve } from "@cutaway/sdk/keys";

type Req =
  | { id: number; kind: "sign"; phrase: string; which: "slh128s" | "slh256s"; message: string }
  | { id: number; kind: "keys"; phrase: string };

self.onmessage = (e: MessageEvent<Req>) => {
  const req = e.data;
  try {
    const keys = reserveKeysFromPhrase(req.phrase);
    if (req.kind === "keys") {
      (self as unknown as Worker).postMessage({
        id: req.id,
        ok: true,
        keys: { slh128s: bytesToHex(keys.slh128s.publicKey), slh256s: bytesToHex(keys.slh256s.publicKey) },
      });
      return;
    }
    const sig = signReserve(keys, req.which, new TextEncoder().encode(req.message));
    (self as unknown as Worker).postMessage({ id: req.id, ok: true, sig });
  } catch (err) {
    (self as unknown as Worker).postMessage({ id: req.id, ok: false, error: (err as Error).message });
  }
};
