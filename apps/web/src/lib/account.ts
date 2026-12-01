/**
 * The QoreX native-lane account, shared by every /app page for the session. Vault keys sign
 * through it (ML-DSA-87); the EVM side keeps the template's RainbowKit connection.
 */
import { useSyncExternalStore } from "react";
import { useAccount } from "wagmi";
import type { Hex } from "viem";
import { connectQorex, qorexNative, type QorexAccount } from "./qorex";
import { toQor1 } from "./chain";

interface State {
  account: QorexAccount | null;
  connecting: boolean;
  error: string | null;
}

let state: State = { account: null, connecting: false, error: null };
const subs = new Set<() => void>();
const set = (s: Partial<State>) => {
  state = { ...state, ...s };
  subs.forEach((f) => f());
};

export async function connect() {
  set({ connecting: true, error: null });
  try {
    set({ account: await connectQorex(), connecting: false });
  } catch (e) {
    set({ connecting: false, error: (e as Error).message });
  }
}

export function disconnect() {
  set({ account: null, error: null });
}

export function useQorex(): State & { installed: boolean } {
  const s = useSyncExternalStore(
    (f) => {
      subs.add(f);
      return () => subs.delete(f);
    },
    () => state,
    () => state,
  );
  return { ...s, installed: Boolean(qorexNative()) };
}

/** The 20-byte account the app works with: QoreX first, else the RainbowKit (EVM) connection. */
export function useActiveAddress(): { evm?: Hex; qor1?: string; source?: "qorex" | "evm" } {
  const q = useQorex();
  const w = useAccount();
  if (q.account) return { evm: q.account.evm, qor1: q.account.qor1, source: "qorex" };
  if (w.address) return { evm: w.address, qor1: toQor1(w.address), source: "evm" };
  return {};
}
