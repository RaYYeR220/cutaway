/** QoreChain testnet (diana): endpoints, a viem public client, explorer links, address formats. */
import { bech32 } from "@scure/base";
import { createPublicClient, defineChain, hexToBytes, http, type Hex } from "viem";

export const EVM_RPC = "https://evm-testnet.qore.host";
export const REST = "https://api-testnet.qore.host";
export const EXPLORER = "https://explore.qore.network";
export const EVM_CHAIN_ID = 9800;
export const NATIVE_CHAIN_ID = "qorechain-diana";

export const diana = defineChain({
  id: EVM_CHAIN_ID,
  name: "QoreChain testnet",
  nativeCurrency: { name: "QOR", symbol: "QOR", decimals: 18 },
  rpcUrls: { default: { http: [EVM_RPC] } },
  blockExplorers: { default: { name: "QoreChain Explorer", url: EXPLORER } },
});

export const pub = createPublicClient({
  chain: diana,
  transport: http(EVM_RPC, { timeout: 25_000, retryCount: 1 }),
});

export const txUrl = (hash: string) => `${EXPLORER}/tx/${hash}`;
export const addressUrl = (addr: string) => `${EXPLORER}/address/${addr}`;

export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000" as Hex;

/** The same 20 bytes as a native-lane address. */
export function toQor1(evm: Hex): string {
  return bech32.encode("qor", bech32.toWords(hexToBytes(evm)));
}

export function isEvmAddress(s: string): s is Hex {
  return /^0x[0-9a-fA-F]{40}$/.test(s.trim());
}
