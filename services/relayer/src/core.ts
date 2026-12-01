/**
 * The relayer: one QoreChain account whose EVM window is scoped to Cutaway's own entry points
 * (router, factory, drill kit). It pays gas for actions users have already signed, and it runs the
 * lattice-break drill with real transactions. It cannot move anyone's money: every vault action is
 * authorised by signatures inside the call, never by the relayer.
 */
import { readFileSync } from "node:fs";
import {
  createPublicClient,
  createWalletClient,
  decodeErrorResult,
  defineChain,
  encodeFunctionData,
  encodePacked,
  formatEther,
  http,
  keccak256,
  parseEventLogs,
  toHex,
  type Abi,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { pqcSign } from "@qorechain/sdk";
import { DIANA, accountFromMnemonic, evmWindow, openWindow, ensurePqcKey, signAsQoreX, type Account } from "@cutaway/sdk/qore";
import { reserveKeysFromPhrase, signReserve, type ReserveKeys } from "@cutaway/sdk/keys";
import { drillCanaryKeys, drillForgeMlDsa } from "@cutaway/sdk/drill";
import {
  BreakRegistryAbi,
  CutawayFactoryAbi,
  CutawayRouterAbi,
  CutawayVaultAbi,
  DrillKitAbi,
  QDayVaultAbi,
} from "@cutaway/sdk/abi";

export const chain = defineChain({
  id: DIANA.evmChainId,
  name: "QoreChain testnet (diana)",
  nativeCurrency: { name: "QOR", symbol: "QOR", decimals: 18 },
  rpcUrls: { default: { http: [DIANA.evmRpc] } },
});
export const pub = createPublicClient({ chain, transport: http(DIANA.evmRpc, { timeout: 60_000 }) });

const ALL_ABIS = [...CutawayVaultAbi, ...BreakRegistryAbi, ...CutawayFactoryAbi, ...CutawayRouterAbi, ...DrillKitAbi, ...QDayVaultAbi] as Abi;

export interface Deployments {
  nativeVerifier: string;
  contracts: Record<string, { address: Hex; tx: Hex }>;
}

export function loadDeployments(): Deployments {
  const path = process.env.CUTAWAY_DEPLOYMENTS ?? new URL("../../../deployments/diana.json", import.meta.url);
  return JSON.parse(readFileSync(path, "utf8"));
}

// ------------------------------------------------------------------ state

export interface Ctx {
  d: Deployments;
  relayer: Account;
  owner: Account; // the drill's vault owner; its ML-DSA key plays the forged key
  reserve: ReserveKeys; // the drill owner's reserve phrase
  wallet: ReturnType<typeof createWalletClient>;
  nativeReady: boolean;
}

export async function makeCtx(): Promise<Ctx> {
  const d = loadDeployments();
  const relayer = await accountFromMnemonic(need("RELAYER_MNEMONIC"));
  const owner = await accountFromMnemonic(need("OWNER_DEMO_MNEMONIC"));
  const reserve = reserveKeysFromPhrase(need("DRILL_RESERVE_PHRASE"));
  const pk = (relayer.privateKey.startsWith("0x") ? relayer.privateKey : `0x${relayer.privateKey}`) as Hex;
  const wallet = createWalletClient({ chain, transport: http(DIANA.evmRpc, { timeout: 60_000 }), account: privateKeyToAccount(pk) });
  return { d, relayer, owner, reserve, wallet, nativeReady: await nativeVerifierReady(d) };
}

function need(name: string): string {
  const v = process.env[name]?.trim();
  if (!v) throw new Error(`Set ${name}`);
  return v;
}

export async function nativeVerifierReady(d: Deployments): Promise<boolean> {
  try {
    const r = await fetch(`${DIANA.rest}/qorechain/crossvm/v1/params`);
    const p = await r.json();
    const targets: string[] = (p.params ?? p).bridge_allowed_targets ?? [];
    return targets.includes(`cosmwasm:${d.nativeVerifier}`);
  } catch {
    return false;
  }
}

// --------------------------------------------------------------- tx queue

let queue: Promise<unknown> = Promise.resolve();
/** One transaction at a time: the relayer has one nonce sequence across both lanes. */
function serial<T>(fn: () => Promise<T>): Promise<T> {
  const next = queue.then(fn, fn);
  queue = next.catch(() => undefined);
  return next;
}

export async function ensureWindow(ctx: Ctx): Promise<void> {
  const w = await evmWindow(ctx.relayer.cosmos);
  const targets = [ctx.d.contracts.CutawayRouter.address, ctx.d.contracts.CutawayFactory.address, ctx.d.contracts.DrillKit.address];
  const scoped = targets.every((t) => w.allowedTargets.map((x) => x.toLowerCase()).includes(t.toLowerCase()));
  if (w.live && scoped && w.remainingTxs > 10n && w.remainingValue > 8_000_000n && w.remainingBlocks > 300n) return;
  await ensurePqcKey(ctx.relayer);
  await openWindow(ctx.relayer, { blocks: 17_280, maxTxs: 1000, maxValueUqor: 60_000_000n, allowedTargets: targets });
  await new Promise((r) => setTimeout(r, 2500));
}

export interface TxOutcome {
  hash: Hex;
  status: "success" | "reverted";
  reason?: string;
  gasUsed: string;
  block: string;
  url: string;
}

/** Thrown when a user-submitted call would revert; nothing is broadcast. */
export class WouldRevert extends Error {}

/**
 * Sends a call. Drill steps set `broadcastReverts`: a call expected to fail is still sent with a
 * bounded gas limit, so the refusal is a real reverted transaction anyone can look up. Calls that
 * come from users are never broadcast when eth_call says they revert.
 */
export function send(
  ctx: Ctx,
  to: Hex,
  data: Hex,
  opts: { value?: bigint; gas?: bigint; broadcastReverts?: boolean } = {},
): Promise<TxOutcome> {
  return serial(async () => {
    await ensureWindow(ctx);
    let reason: string | undefined;
    let gas: bigint;
    try {
      // QoreChain charges at least half the gas limit (feemarket min_gas_multiplier 0.5), so the
      // limit follows the estimate closely instead of a generous constant.
      const est = await pub.estimateGas({ account: ctx.wallet.account!, to, data, value: opts.value });
      gas = (est * 13n) / 10n + 20_000n;
    } catch (e: any) {
      // estimateGas errors carry no revert data on this node; eth_call does.
      try {
        await pub.call({ account: ctx.wallet.account!, to, data, value: opts.value });
      } catch (callErr: any) {
        reason = decodeReason(callErr);
      }
      reason ??= decodeReason(e);
      if (!opts.broadcastReverts) throw new WouldRevert(reason);
      gas = opts.gas ?? 800_000n; // the call reverts: enough gas to reach the refusal, no more
    }
    const hash = await ctx.wallet.sendTransaction({
      account: ctx.wallet.account!,
      chain,
      to,
      data,
      value: opts.value ?? 0n,
      gas,
    });
    const r = await pub.waitForTransactionReceipt({ hash, timeout: 120_000 });
    return {
      hash,
      status: r.status,
      reason: r.status === "reverted" ? reason ?? "reverted" : undefined,
      gasUsed: r.gasUsed.toString(),
      block: r.blockNumber.toString(),
      url: `${DIANA.explorer}/tx/${hash}`,
    };
  });
}

function decodeReason(e: any): string {
  const data: Hex | undefined = e?.cause?.data ?? e?.data ?? e?.cause?.cause?.data;
  if (typeof data === "string" && data.length >= 10) {
    try {
      const d = decodeErrorResult({ abi: ALL_ABIS, data });
      return d.errorName + (d.args?.length ? `(${d.args.join(",")})` : "");
    } catch {
      /* fall through */
    }
  }
  return (e?.shortMessage ?? e?.message ?? "reverted").split("\n")[0];
}

export function relayCall(
  ctx: Ctx,
  target: Hex,
  data: Hex,
  opts: { value?: bigint; gas?: bigint; broadcastReverts?: boolean } = {},
): Promise<TxOutcome> {
  const routerData = encodeFunctionData({ abi: CutawayRouterAbi, functionName: "relay", args: [target, data] });
  return send(ctx, ctx.d.contracts.CutawayRouter.address, routerData, opts);
}

// ------------------------------------------------------------------ drill

export const DRILL_ATTACKER = ("0x" + keccak256(toHex("Cutaway drill attacker")).slice(-40)) as Hex;

export type ModuleT = { family: Hex; group: number; key: Hex };
export type PolicyT = { modules: ModuleT[]; assets: Hex[]; dailyLimits: bigint[]; policyDelay: bigint; recoveryDelay: bigint };

/** MAIN module key: the account plus the hash of the ML-DSA-87 public key it is pinned to. */
export function mainKey(account: Hex, pubkey: Uint8Array): Hex {
  return encodePacked(["address", "bytes32"], [account, keccak256(toHex(pubkey))]);
}

const ZERO = "0x0000000000000000000000000000000000000000" as Hex;

export interface DrillState {
  id: number;
  registry: Hex;
  control: Hex;
  mainOnly: Hex;
  cutaway: Hex;
  funded: string;
  reserveSet: "slh256s" | "slh128s";
  steps: Record<string, { at: string; txs: (TxOutcome & { label: string })[] }>;
  setup: TxOutcome[];
}

const drills = new Map<number, DrillState>();

export function getDrill(id: number): DrillState | undefined {
  return drills.get(id);
}

function c(ctx: Ctx, name: string): Hex {
  return ctx.d.contracts[name].address;
}

export async function createDrill(ctx: Ctx, eachWei: bigint): Promise<DrillState> {
  const k = drillCanaryKeys();
  ctx.nativeReady = await nativeVerifierReady(ctx.d);
  const specs = [
    { family: c(ctx, "MlDsa87Family"), key: toHex(k.mlDsa87.publicKey), keyOrigin: "drill key, published in packages/sdk/src/drill.ts" },
    { family: c(ctx, "SlhDsaSha2_128sFamily"), key: toHex(k.slh128s.publicKey), keyOrigin: "drill key, published" },
    ...(ctx.nativeReady
      ? [{ family: c(ctx, "SlhDsaSha2_256sNativeFamily"), key: toHex(k.slh256s.publicKey), keyOrigin: "drill key, published" }]
      : []),
    { family: c(ctx, "Secp256k1Family"), key: toHex(k.secp256k1.address), keyOrigin: "drill key, published" },
  ];
  const t1 = await send(ctx, c(ctx, "DrillKit"), encodeFunctionData({ abi: DrillKitAbi, functionName: "newRegistry", args: [specs] }), {
    gas: 6_000_000n,
  });
  if (t1.status !== "success") throw new Error(`drill registry failed: ${t1.reason}`);
  const rc = await pub.getTransactionReceipt({ hash: t1.hash });
  const ev = parseEventLogs({ abi: DrillKitAbi, logs: rc.logs, eventName: "DrillRegistryCreated" })[0];
  const id = Number(ev.args.id);
  const registry = ev.args.registry as Hex;

  const main: ModuleT = { family: c(ctx, "MlDsa87AccountFamily"), group: 0, key: mainKey(ctx.owner.evm as Hex, ctx.owner.pqc.publicKey) };
  const reserves: ModuleT[] = [
    ...(ctx.nativeReady ? [{ family: c(ctx, "SlhDsaSha2_256sNativeFamily"), group: 1, key: toHex(ctx.reserve.slh256s.publicKey) }] : []),
    { family: c(ctx, "SlhDsaSha2_128sFamily"), group: 1, key: toHex(ctx.reserve.slh128s.publicKey) },
  ];
  const limit = eachWei / 10n;
  const base = { assets: [ZERO], dailyLimits: [limit], policyDelay: 600n, recoveryDelay: 3600n };
  const mainOnly: PolicyT = { modules: [main], ...base };
  const full: PolicyT = { modules: [main, ...reserves], ...base };
  const salt = keccak256(toHex(`drill-${id}`));

  const sigsFor = async (p: PolicyT) => {
    const msg = (await pub.readContract({
      address: c(ctx, "CutawayFactory"),
      abi: CutawayFactoryAbi,
      functionName: "createMessage",
      args: [registry, p, salt],
    })) as Hex;
    return p.modules.map((m) => toHex(signModule(ctx, m, hexBytes(msg))));
  };
  const data = encodeFunctionData({
    abi: DrillKitAbi,
    functionName: "newVaults",
    args: [BigInt(id), ctx.owner.evm as Hex, mainOnly, await sigsFor(mainOnly), full, await sigsFor(full), salt],
  });
  const t2 = await send(ctx, c(ctx, "DrillKit"), data, { value: eachWei * 3n, gas: 12_000_000n });
  if (t2.status !== "success") throw new Error(`drill vaults failed: ${t2.reason}`);
  const info = (await pub.readContract({ address: c(ctx, "DrillKit"), abi: DrillKitAbi, functionName: "drill", args: [BigInt(id)] })) as any;
  const state: DrillState = {
    id,
    registry,
    control: info.control,
    mainOnly: info.mainOnly,
    cutaway: info.cutaway,
    funded: formatEther(eachWei),
    reserveSet: ctx.nativeReady ? "slh256s" : "slh128s",
    steps: {},
    setup: [t1, t2],
  };
  drills.set(id, state);
  return state;
}

function hexBytes(h: Hex): Uint8Array {
  return Uint8Array.from(Buffer.from(h.slice(2), "hex"));
}

/** Signs `message` for a module the drill owner holds (QoreX-format ML-DSA, or a reserve key). */
function signModule(ctx: Ctx, m: ModuleT, message: Uint8Array): Uint8Array {
  if (m.family.toLowerCase() === c(ctx, "MlDsa87AccountFamily").toLowerCase()) {
    // The account family takes the pinned public key followed by the QoreX-format signature.
    const pk = ctx.owner.pqc.publicKey;
    const sig = signAsQoreX(ctx.owner, message);
    const out = new Uint8Array(pk.length + sig.length);
    out.set(pk);
    out.set(sig, pk.length);
    return out;
  }
  if (m.family.toLowerCase() === c(ctx, "SlhDsaSha2_128sFamily").toLowerCase()) return signReserve(ctx.reserve, "slh128s", message);
  if (m.family.toLowerCase() === c(ctx, "SlhDsaSha2_256sNativeFamily").toLowerCase()) return signReserve(ctx.reserve, "slh256s", message);
  throw new Error(`no drill key for family ${m.family}`);
}

async function vaultModules(vault: Hex): Promise<ModuleT[]> {
  return (await pub.readContract({ address: vault, abi: CutawayVaultAbi, functionName: "modules" })) as any;
}

/** Withdraw from a Cutaway vault, signed by the chosen keys of the drill owner. */
async function cutawayWithdraw(ctx: Ctx, vault: Hex, to: Hex, amount: bigint, signWith: ("main" | "reserve")[], label: string) {
  const mods = await vaultModules(vault);
  const id = keccak256(toHex(`${vault}-${to}-${amount}-${Date.now()}-${Math.random()}`));
  const deadline = BigInt(Math.floor(Date.now() / 1000) + 900);
  const msg = (await pub.readContract({
    address: vault,
    abi: CutawayVaultAbi,
    functionName: "withdrawMessage",
    args: [ZERO, to, amount, id, deadline],
  })) as Hex;
  let reserveUsed = false;
  const sigs = mods.map((m) => {
    if (m.group === 0 && signWith.includes("main")) return toHex(signModule(ctx, m, hexBytes(msg)));
    if (m.group === 1 && signWith.includes("reserve") && !reserveUsed) {
      reserveUsed = true;
      return toHex(signModule(ctx, m, hexBytes(msg)));
    }
    return "0x" as Hex;
  });
  const data = encodeFunctionData({ abi: CutawayVaultAbi, functionName: "withdraw", args: [ZERO, to, amount, deadline, id, sigs] });
  return { label, ...(await relayCall(ctx, vault, data, { gas: 1_500_000n, broadcastReverts: true })) };
}

/** The workshop vault: raw ML-DSA-87 over its own message, by the owner's (forged) key. */
async function controlWithdraw(ctx: Ctx, vault: Hex, to: Hex, amount: bigint, label: string) {
  const nonce = (await pub.readContract({ address: vault, abi: QDayVaultAbi, functionName: "nonce" })) as bigint;
  const msg = (await pub.readContract({ address: vault, abi: QDayVaultAbi, functionName: "withdrawalMessage", args: [to, amount, nonce] })) as Hex;
  const sig = pqcSign(ctx.owner.pqc.secretKey, hexBytes(msg));
  const data = encodeFunctionData({ abi: QDayVaultAbi, functionName: "withdraw", args: [to, amount, toHex(sig)] });
  return { label, ...(await relayCall(ctx, vault, data, { gas: 2_000_000n, broadcastReverts: true })) };
}

export async function balance(addr: Hex): Promise<bigint> {
  return pub.getBalance({ address: addr });
}

export async function runStep(ctx: Ctx, id: number, step: string): Promise<DrillState> {
  const d = drills.get(id);
  if (!d) throw new Error("unknown drill");
  const txs: (TxOutcome & { label: string })[] = [];
  const limit = (await pub.readContract({ address: d.cutaway, abi: CutawayVaultAbi, functionName: "remainingToday", args: [ZERO] })) as bigint;
  if (step === "silent") {
    txs.push(await controlWithdraw(ctx, d.control, DRILL_ATTACKER, await balance(d.control), "A · workshop vault, forged lattice signature"));
    txs.push(await cutawayWithdraw(ctx, d.cutaway, DRILL_ATTACKER, await balance(d.cutaway), ["main"], "C · Cutaway, everything with the forged key"));
    txs.push(await cutawayWithdraw(ctx, d.cutaway, DRILL_ATTACKER, limit, ["main"], "C · Cutaway, the daily allowance"));
  } else if (step === "prove") {
    const alg = keccak256(toHex("ML-DSA-87"));
    const claimant = ctx.relayer.evm as Hex;
    const msg = (await pub.readContract({ address: d.registry, abi: BreakRegistryAbi, functionName: "claimMessage", args: [alg, claimant] })) as Hex;
    const data = encodeFunctionData({ abi: BreakRegistryAbi, functionName: "claim", args: [alg, claimant, toHex(drillForgeMlDsa(hexBytes(msg)))] });
    txs.push({ label: "Proof of break: forged signature for the ML-DSA-87 canary", ...(await relayCall(ctx, d.registry, data, { gas: 3_000_000n, broadcastReverts: true })) });
  } else if (step === "after") {
    txs.push(await cutawayWithdraw(ctx, d.mainOnly, DRILL_ATTACKER, await balance(d.mainOnly), ["main"], "B · no reserve, forged key after the proof"));
    txs.push(await cutawayWithdraw(ctx, d.cutaway, DRILL_ATTACKER, 1n, ["main"], "C · Cutaway, forged key after the proof"));
  } else if (step === "rescue") {
    txs.push(await cutawayWithdraw(ctx, d.cutaway, ctx.owner.evm as Hex, await balance(d.cutaway), ["reserve"], "C · owner moves everything with the reserve key"));
    txs.push(await cutawayWithdraw(ctx, d.mainOnly, ctx.owner.evm as Hex, await balance(d.mainOnly), ["main"], "B · owner tries with the only key it has"));
  } else {
    throw new Error("unknown step");
  }
  d.steps[step] = { at: new Date().toISOString(), txs };
  return d;
}

export async function drillBalances(d: DrillState) {
  const [a, b, cc] = await Promise.all([balance(d.control), balance(d.mainOnly), balance(d.cutaway)]);
  const reg = { lattice: (await pub.readContract({ address: d.registry, abi: BreakRegistryAbi, functionName: "isBroken", args: [keccak256(toHex("ML-DSA-87"))] })) as boolean };
  const mode = async (v: Hex) => Number(await pub.readContract({ address: v, abi: CutawayVaultAbi, functionName: "mode" }));
  return { A: formatEther(a), B: formatEther(b), C: formatEther(cc), latticeBroken: reg.lattice, modeB: await mode(d.mainOnly), modeC: await mode(d.cutaway) };
}
