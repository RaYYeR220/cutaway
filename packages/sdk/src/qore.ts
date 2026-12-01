/**
 * QoreChain plumbing for Cutaway services and scripts: unified accounts, hybrid-signed native
 * transactions, ML-DSA-87 key registration with proof of possession, and EVM windows.
 */
import {
  EthNativeSigner,
  buildRegisterPqcKeyMsg,
  deriveUnifiedAccount,
  openEvmWindowMsg,
  pqcSign,
  qorechainRegistry,
  signProofOfPossession,
  type UnifiedAccount,
} from "@qorechain/sdk";
import { StargateClient } from "@cosmjs/stargate";
import type { EncodeObject, GeneratedType } from "@cosmjs/proto-signing";

export const DIANA = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  rest: process.env.QORE_REST_URL ?? "https://api-testnet.qore.host",
  rpc: process.env.QORE_RPC_URL ?? "https://rpc-testnet.qore.host",
  evmRpc: process.env.QORE_EVM_RPC_URL ?? "https://evm-testnet.qore.host",
  explorer: "https://explore.qore.network",
} as const;

export type Account = UnifiedAccount;

export async function accountFromMnemonic(mnemonic: string): Promise<Account> {
  return deriveUnifiedAccount(mnemonic.trim());
}

export async function restGet<T = any>(path: string): Promise<T> {
  const res = await fetch(`${DIANA.rest}${path}`);
  const text = await res.text();
  let body: any;
  try {
    body = JSON.parse(text);
  } catch {
    throw new Error(`${path}: HTTP ${res.status} ${text.slice(0, 200)}`);
  }
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status} ${body?.message ?? text.slice(0, 200)}`);
  return body as T;
}

export async function balanceUqor(address: string): Promise<bigint> {
  const b = await restGet<{ balance: { amount: string } }>(`/cosmos/bank/v1beta1/balances/${address}/by_denom?denom=uqor`);
  return BigInt(b.balance?.amount ?? "0");
}

async function accountSequence(address: string): Promise<{ accountNumber: bigint; sequence: bigint }> {
  const r = await restGet<any>(`/cosmos/auth/v1beta1/accounts/${address}`);
  const a = r.account?.base_account ?? r.account;
  return { accountNumber: BigInt(a.account_number ?? 0), sequence: BigInt(a.sequence ?? 0) };
}

let transport: StargateClient | undefined;
async function getTransport(): Promise<StargateClient> {
  transport ??= await StargateClient.connect(DIANA.rpc);
  return transport;
}

export interface NativeTxResult {
  hash: string;
  code: number;
  height?: number;
  gasUsed?: bigint;
  rawLog?: string;
}

/** Signs (hybrid unless `classical`) and broadcasts native messages, waiting for inclusion. */
export async function sendNative(
  account: Account,
  messages: readonly EncodeObject[],
  opts: { gas?: number; classical?: boolean; memo?: string; extraTypes?: [string, GeneratedType][] } = {},
): Promise<NativeTxResult> {
  const gas = opts.gas ?? 800_000;
  let registry;
  if (opts.extraTypes?.length) {
    registry = qorechainRegistry();
    for (const [url, t] of opts.extraTypes) registry.register(url, t);
  }
  const signer = new EthNativeSigner(account, {
    rest: DIANA.rest,
    signMode: opts.classical ? "classical" : "hybrid",
    ...(registry ? { registry } : {}),
  });
  const { accountNumber, sequence } = await accountSequence(account.cosmos);
  const res = await signer.signAndBroadcast(await getTransport(), {
    chainId: DIANA.chainId,
    accountNumber,
    sequence,
    messages,
    memo: opts.memo ?? "",
    fee: { amount: [{ denom: "uqor", amount: String(Math.ceil(gas * 0.15)) }], gas: String(gas) },
  });
  if (res.code !== 0) throw new Error(`native tx ${res.transactionHash} failed (code ${res.code}): ${res.rawLog ?? ""}`);
  return { hash: res.transactionHash, code: res.code, height: res.height, gasUsed: res.gasUsed, rawLog: res.rawLog };
}

export interface PqcAccountStatus {
  found: boolean;
  possessionProven: boolean;
  publicKeyB64?: string;
}

export async function pqcStatus(address: string): Promise<PqcAccountStatus> {
  const r = await restGet<any>(`/qorechain/pqc/v1/account/${address}`).catch(() => ({ found: false }));
  return {
    found: Boolean(r.found),
    possessionProven: Boolean(r.account?.possession_proven),
    publicKeyB64: r.account?.public_key,
  };
}

/** Registers the account's ML-DSA-87 key with a proof of possession, once. */
export async function ensurePqcKey(account: Account): Promise<NativeTxResult | "already-registered"> {
  const st = await pqcStatus(account.cosmos);
  if (st.found) return "already-registered";
  const pop = signProofOfPossession({ chainId: DIANA.chainId, account: account.cosmos, keypair: account.pqc });
  const msg = buildRegisterPqcKeyMsg(account.cosmos, { pqcKeypair: account.pqc, proofOfPossession: pop });
  return sendNative(account, [msg], { gas: 600_000, classical: true });
}

export interface WindowStatus {
  live: boolean;
  remainingTxs: bigint;
  remainingValue: bigint;
  remainingBlocks: bigint;
  allowedTargets: string[];
}

export async function evmWindow(address: string): Promise<WindowStatus> {
  const r = await restGet<any>(`/qorechain/pqc/v1/evm_window/${address}`);
  const w = r.window ?? r;
  return {
    live: Boolean(w.live),
    remainingTxs: BigInt(w.remaining_txs ?? 0),
    remainingValue: BigInt(w.remaining_value ?? 0),
    remainingBlocks: BigInt(w.remaining_blocks ?? 0),
    allowedTargets: w.allowed_targets ?? [],
  };
}

/**
 * Opens an EVM window. With `allowedTargets` the account can only call those contracts and cannot
 * deploy; without, it is a deployment window. `maxValueUqor` covers value plus max fee of every tx.
 */
export async function openWindow(
  account: Account,
  opts: { blocks: number; maxTxs: number; maxValueUqor: bigint; allowedTargets?: string[] },
): Promise<NativeTxResult> {
  const msg = openEvmWindowMsg({
    sender: account.cosmos,
    blocks: opts.blocks,
    maxTxs: opts.maxTxs,
    maxValue: opts.maxValueUqor.toString(),
    ...(opts.allowedTargets?.length ? { allowedTargets: opts.allowedTargets } : {}),
  } as any);
  return sendNative(account, [msg], { gas: 400_000 });
}

/** ML-DSA-87 signature by the account's registered key, in QoreX `signArbitrary` format. */
export function signAsQoreX(account: Account, data: Uint8Array): Uint8Array {
  const prefix = new TextEncoder().encode(`qorechain-msg-v1|${DIANA.chainId}|`);
  const full = new Uint8Array(prefix.length + data.length);
  full.set(prefix);
  full.set(data, prefix.length);
  return pqcSign(account.pqc.secretKey, full);
}

export function txUrl(hash: string): string {
  return `${DIANA.explorer}/tx/${hash.startsWith("0x") ? hash : hash.toUpperCase()}`;
}
