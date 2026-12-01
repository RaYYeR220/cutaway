/**
 * The QoreX wallet's native lane: account, and ML-DSA-87 message signatures.
 *
 * QoreX `signArbitrary` signs "qorechain-msg-v1|<chainId>|" + data with the account's registered
 * ML-DSA-87 key (QoreSign message-signing v1). A vault checks exactly those bytes with pqcVerify,
 * against the key the chain has on record for the account.
 */
import { bech32 } from "@scure/base";
import { bytesToHex, type Hex } from "viem";

export const CHAIN_ID = "qorechain-diana";

interface MessageSignature {
  signatureType: "ml-dsa-87-hybrid" | "secp256k1";
  pq?: { algorithmId: number; signature: string };
}

interface QorexNative {
  enable(chainId: string): Promise<void>;
  getKey(chainId: string): Promise<{ bech32Address: string; name?: string }>;
  signArbitrary(chainId: string, signer: string, data: string | Uint8Array): Promise<MessageSignature>;
  capabilities?: string[];
}

export function qorexNative(): QorexNative | undefined {
  return (globalThis as any).qorex?.native as QorexNative | undefined;
}

export function qorToEvm(qor1: string): Hex {
  const { words } = bech32.decode(qor1 as `${string}1${string}`, 200);
  return `0x${bytesToHex(new Uint8Array(bech32.fromWords(words))).slice(2)}` as Hex;
}

export interface QorexAccount {
  qor1: string;
  evm: Hex;
  name?: string;
}

export async function connectQorex(): Promise<QorexAccount> {
  const q = qorexNative();
  if (!q) throw new Error("QoreX is not installed in this browser.");
  await q.enable(CHAIN_ID);
  const key = await q.getKey(CHAIN_ID);
  return { qor1: key.bech32Address, evm: qorToEvm(key.bech32Address), name: key.name };
}

/** ML-DSA-87 signature of `text` by the connected account, as hex for the contract. */
export async function signWithQorex(account: QorexAccount, text: string): Promise<Hex> {
  const q = qorexNative();
  if (!q) throw new Error("QoreX is not installed in this browser.");
  if (q.capabilities && !q.capabilities.includes("signArbitrary")) throw new Error("This QoreX version cannot sign messages.");
  const sig = await q.signArbitrary(CHAIN_ID, account.qor1, text);
  if (!sig.pq?.signature) throw new Error("QoreX returned no post-quantum signature for this account. Register its ML-DSA-87 key first.");
  const raw = Uint8Array.from(atob(sig.pq.signature), (c) => c.charCodeAt(0));
  return bytesToHex(raw);
}
