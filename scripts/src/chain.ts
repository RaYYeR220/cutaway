/**
 * Shared EVM plumbing for the scripts: viem clients for diana, forge artifacts, deployments file.
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { createPublicClient, createWalletClient, http, type Abi, type Hex, defineChain } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { DIANA, type Account } from "@cutaway/sdk/qore";

export const diana = defineChain({
  id: DIANA.evmChainId,
  name: "QoreChain testnet (diana)",
  nativeCurrency: { name: "QOR", symbol: "QOR", decimals: 18 },
  rpcUrls: { default: { http: [DIANA.evmRpc] } },
  blockExplorers: { default: { name: "QoreChain explorer", url: DIANA.explorer } },
});

export const publicClient = createPublicClient({ chain: diana, transport: http(DIANA.evmRpc, { timeout: 60_000 }) });

export function walletFor(account: Account) {
  const pk = (account.privateKey.startsWith("0x") ? account.privateKey : `0x${account.privateKey}`) as Hex;
  return createWalletClient({ chain: diana, transport: http(DIANA.evmRpc, { timeout: 60_000 }), account: privateKeyToAccount(pk) });
}

const OUT = new URL("../../contracts/out/", import.meta.url);

export function artifact(file: string, name = file.replace(/\.sol$/, "")): { abi: Abi; bytecode: Hex } {
  const json = JSON.parse(readFileSync(new URL(`${file}/${name}.json`, OUT), "utf8"));
  return { abi: json.abi, bytecode: json.bytecode.object };
}

const DEPLOYMENTS = new URL("../../deployments/", import.meta.url);

export function readDeployments(): Record<string, any> {
  const f = new URL("diana.json", DEPLOYMENTS);
  return existsSync(f) ? JSON.parse(readFileSync(f, "utf8")) : {};
}

export function writeDeployments(d: Record<string, any>): void {
  mkdirSync(DEPLOYMENTS, { recursive: true });
  writeFileSync(new URL("diana.json", DEPLOYMENTS), `${JSON.stringify(d, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2)}\n`);
}

/** Deploys a contract and waits for its receipt. */
export async function deploy(
  wallet: ReturnType<typeof walletFor>,
  file: string,
  args: unknown[] = [],
  name?: string,
): Promise<{ address: Hex; tx: Hex; gasUsed: bigint; block: bigint }> {
  const { abi, bytecode } = artifact(file, name);
  const tx = await wallet.deployContract({ abi, bytecode, args, account: wallet.account!, chain: diana });
  const r = await publicClient.waitForTransactionReceipt({ hash: tx, timeout: 120_000 });
  if (r.status !== "success" || !r.contractAddress) throw new Error(`${name ?? file} deployment failed: ${tx}`);
  console.log(`  ${(name ?? file.replace(/\.sol$/, "")).padEnd(24)} ${r.contractAddress}  gas ${r.gasUsed}  tx ${tx}`);
  return { address: r.contractAddress, tx, gasUsed: r.gasUsed, block: r.blockNumber };
}
