/**
 * HTTP API for the Cutaway app.
 *
 *   GET  /api/health
 *   GET  /api/config                 deployments, whether the Native SLH-DSA verifier is on the bridge
 *   POST /api/drills                 set up a fresh drill (registry + three funded vaults)
 *   POST /api/drills/:id/:step       silent | prove | after | rescue
 *   GET  /api/drills/:id             recorded steps and live balances
 *   POST /api/relay                  { target, data } a signed vault/registry action, sent through the router
 *   POST /api/create                 { registry, policy, salt, sigs } create a vault through the factory
 *
 * The relayer never signs for vaults; it only pays gas. Its EVM window lists the router, the factory
 * and the drill kit, so even its own key cannot call anything else on the EVM lane.
 */
import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { cors } from "hono/cors";
import { encodeFunctionData, parseEther, toFunctionSelector, type Hex } from "viem";
import { CutawayFactoryAbi, CutawayRouterAbi, CutawayVaultAbi, BreakRegistryAbi } from "@cutaway/sdk/abi";
import { createDrill, drillBalances, getDrill, makeCtx, nativeVerifierReady, pub, relayCall, runStep, send, WouldRevert, type Ctx } from "./core.ts";
import { balanceUqor } from "@cutaway/sdk/qore";

const ctx: Ctx = await makeCtx();
const app = new Hono();
app.use("/api/*", cors());

// A small per-address budget keeps the shared test QOR safe from loops and scripts.
const hits = new Map<string, number[]>();
function allow(ip: string, perHour: number): boolean {
  const now = Date.now();
  const list = (hits.get(ip) ?? []).filter((t) => now - t < 3_600_000);
  if (list.length >= perHour) return false;
  list.push(now);
  hits.set(ip, list);
  return true;
}
// Cloud Run appends the address it saw to X-Forwarded-For; anything before it is client-supplied.
const ipOf = (c: any) => c.req.header("x-forwarded-for")?.split(",").pop()?.trim() || "local";

// A day's budget for the shared relayer, and an hourly cap on drills from everyone together.
const DAILY_CAP_UQOR = BigInt(Math.round(Number(process.env.RELAYER_DAILY_CAP_QOR ?? "25") * 1e6));
let budgetDay = "";
let budgetStart = 0n;
async function withinBudget(): Promise<boolean> {
  const day = new Date().toISOString().slice(0, 10);
  const bal = await balanceUqor(ctx.relayer.cosmos);
  if (day !== budgetDay) {
    budgetDay = day;
    budgetStart = bal;
  }
  return budgetStart - bal < DAILY_CAP_UQOR;
}

const ALLOWED_SELECTORS = new Set(
  (
    [
      ["withdraw", CutawayVaultAbi],
      ["proposePolicy", CutawayVaultAbi],
      ["proposeRecovery", CutawayVaultAbi],
      ["applyPolicy", CutawayVaultAbi],
      ["cancelPolicy", CutawayVaultAbi],
      ["claim", BreakRegistryAbi],
    ] as const
  ).map(([fn, abi]) => toFunctionSelector((abi as readonly any[]).find((x) => x.type === "function" && x.name === fn))),
);

app.get("/api/health", (c) => c.json({ ok: true }));

app.get("/api/config", async (c) => {
  ctx.nativeReady = await nativeVerifierReady(ctx.d);
  return c.json({ contracts: ctx.d.contracts, nativeVerifier: ctx.d.nativeVerifier, nativeReady: ctx.nativeReady, relayer: ctx.relayer.evm, demoOwner: ctx.owner.evm });
});

app.post("/api/drills", async (c) => {
  if (!allow(ipOf(c), 6)) return c.json({ error: "Too many drills from this address this hour" }, 429);
  if (!allow("all-drills", 20)) return c.json({ error: "The drill is busy; try again in a few minutes" }, 429);
  if (!(await withinBudget())) return c.json({ error: "Today's relayer budget is spent; the recorded runs are in the README" }, 503);
  const d = await createDrill(ctx, parseEther(process.env.DRILL_EACH_QOR ?? "0.3"));
  return c.json({ drill: d, balances: await drillBalances(d) });
});

app.post("/api/drills/:id/:step", async (c) => {
  if (!allow(ipOf(c), 40)) return c.json({ error: "Slow down" }, 429);
  const id = Number(c.req.param("id"));
  const d = await runStep(ctx, id, c.req.param("step"));
  return c.json({ drill: d, balances: await drillBalances(d) });
});

app.get("/api/drills/:id", async (c) => {
  const d = getDrill(Number(c.req.param("id")));
  if (!d) return c.json({ error: "unknown drill" }, 404);
  return c.json({ drill: d, balances: await drillBalances(d) });
});

app.post("/api/relay", async (c) => {
  if (!allow(ipOf(c), 30)) return c.json({ error: "Slow down" }, 429);
  if (!(await withinBudget())) return c.json({ error: "Today's relayer budget is spent" }, 503);
  const { target, data } = (await c.req.json()) as { target: Hex; data: Hex };
  if (!ALLOWED_SELECTORS.has(data.slice(0, 10))) return c.json({ error: "Only signed vault and registry actions are relayed" }, 400);
  const known = await pub.readContract({ address: ctx.d.contracts.CutawayRouter.address, abi: CutawayRouterAbi, functionName: "isKnown", args: [target] });
  if (!known) return c.json({ error: "Not a Cutaway vault or registry" }, 400);
  return c.json(await relayCall(ctx, target, data, { gas: 8_000_000n }));
});

app.post("/api/create", async (c) => {
  if (!allow(ipOf(c), 6)) return c.json({ error: "Slow down" }, 429);
  const { registry, policy, salt, sigs } = (await c.req.json()) as any;
  const p = { ...policy, dailyLimits: policy.dailyLimits.map(BigInt), policyDelay: BigInt(policy.policyDelay), recoveryDelay: BigInt(policy.recoveryDelay ?? policy.policyDelay) };
  const data = encodeFunctionData({ abi: CutawayFactoryAbi, functionName: "createVault", args: [registry, p, salt, sigs] });
  return c.json(await send(ctx, ctx.d.contracts.CutawayFactory.address, data, { gas: 10_000_000n }));
});

app.onError((err, c) => {
  if (err instanceof WouldRevert) return c.json({ error: `Refused before sending: ${err.message}`, reason: err.message }, 400);
  return c.json({ error: err.message.split("\n")[0] }, 500);
});

const port = Number(process.env.PORT ?? 8787);
serve({ fetch: app.fetch, port });
console.log(`relayer ${ctx.relayer.evm} listening on :${port} (native verifier ${ctx.nativeReady ? "on" : "not yet"} on the bridge)`);
