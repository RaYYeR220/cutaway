/**
 * Runs the whole drill once from the command line and writes results/drill-<id>.json.
 * Usage: tsx --env-file=<secrets> src/cli-drill.ts [eachQOR]
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { parseEther } from "viem";
import { createDrill, drillBalances, makeCtx, runStep } from "./core.ts";

const ctx = await makeCtx();
const each = parseEther(process.argv[2] ?? "0.3");
console.log(`native verifier on the bridge: ${ctx.nativeReady}`);
let d = await createDrill(ctx, each);
console.log(`drill ${d.id}: registry ${d.registry}\n  A ${d.control}\n  B ${d.mainOnly}\n  C ${d.cutaway}`);
const snapshots: Record<string, unknown> = { start: await drillBalances(d) };
for (const step of ["silent", "prove", "after", "rescue"]) {
  d = await runStep(ctx, d.id, step);
  snapshots[step] = await drillBalances(d);
  for (const t of d.steps[step].txs) console.log(`  [${step}] ${t.status.padEnd(8)} ${t.reason ?? ""} ${t.label}\n      ${t.url}`);
}
const out = { drill: d, balances: snapshots, at: new Date().toISOString() };
mkdirSync(new URL("../../../results/", import.meta.url), { recursive: true });
writeFileSync(new URL(`../../../results/drill-${d.id}.json`, import.meta.url), JSON.stringify(out, null, 2) + "\n");
console.log(JSON.stringify(snapshots, null, 2));
