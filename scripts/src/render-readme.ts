/**
 * Fills the generated blocks in README.md and docs/PROOF.md from deployments/diana.json and
 * results/*.json, so every number and link in them comes from a recorded run.
 *
 *   <!-- gen:NAME --> ... <!-- /gen:NAME -->
 */
import { readFileSync, writeFileSync, readdirSync, existsSync } from "node:fs";

const root = new URL("../../", import.meta.url);
const read = (p: string) => JSON.parse(readFileSync(new URL(p, root), "utf8"));
const EXPLORER = "https://explore.qore.network";
const tx = (h: string) => `[${h.slice(0, 10)}…](${EXPLORER}/tx/${h})`;
const addr = (a: string) => `[\`${a}\`](${EXPLORER}/address/${a})`;
const fmt = (n: number | string) => Number(n).toLocaleString("en-US");

const deployments = read("deployments/diana.json");
const summary = read("results/summary.json");
const gas = existsSync(new URL("results/onchain-gas.json", root)) ? read("results/onchain-gas.json") : null;
const drills = readdirSync(new URL("results/", root))
  .filter((f) => /^drill-\d+\.json$/.test(f))
  .map((f) => read(`results/${f}`))
  .sort((a, b) => b.drill.id - a.drill.id);
const drill = drills[0];

const blocks: Record<string, string> = {};

blocks.addresses = [
  "| Contract | Address | Deployed in |",
  "|---|---|---|",
  ...Object.entries(deployments.contracts).map(([name, c]: [string, any]) => `| ${name} | ${addr(c.address)} | ${tx(c.tx)} |`),
  `| Native SLH-DSA verifier (CosmWasm) | \`${deployments.nativeVerifier}\` | governance proposal |`,
].join("\n");

if (drill) {
  const b = drill.balances;
  const rows: string[] = [];
  for (const step of ["silent", "prove", "after", "rescue"]) {
    for (const t of drill.drill.steps[step]?.txs ?? []) {
      rows.push(`| ${step} | ${t.label} | ${t.status === "success" ? "✅ executed" : `⛔ refused: \`${t.reason}\``} | ${tx(t.hash)} |`);
    }
  }
  blocks.drill = [
    `Drill ${drill.drill.id}, ${drill.at.slice(0, 16).replace("T", " ")} UTC, ${drill.drill.funded} QOR in each vault, reserve checked with ${drill.drill.reserveSet === "slh256s" ? "SLH-DSA-SHA2-256s on the Native lane" : "SLH-DSA-SHA2-128s in the EVM"}.`,
    "",
    "| Vault | Start | After the silent break | After the proof | End | Outcome |",
    "|---|---|---|---|---|---|",
    `| A · workshop QDayVault (${addr(drill.drill.control)}) | ${b.start.A} | ${b.silent.A} | ${b.prove.A} | ${b.rescue.A} | drained by the attacker |`,
    `| B · Cutaway, ML-DSA-87 only (${addr(drill.drill.mainOnly)}) | ${b.start.B} | ${b.silent.B} | ${b.prove.B} | ${b.rescue.B} | frozen: the owner is locked out too |`,
    `| C · Cutaway with reserve (${addr(drill.drill.cutaway)}) | ${b.start.C} | ${b.silent.C} | ${b.prove.C} | ${b.rescue.C} | attacker got the daily limit only; owner recovered the rest |`,
    "",
    "| Step | Transaction | Result | Tx |",
    "|---|---|---|---|",
    ...rows,
    "",
    `Drill registry: ${addr(drill.drill.registry)} (canary keys published in \`packages/sdk/src/drill.ts\`).`,
  ].join("\n");
}

const t = summary.tests;
blocks.numbers = [
  "| What | Number | Where it comes from |",
  "|---|---|---|",
  `| Solidity tests | ${t.solidity.tests} + ${t.solidity.invariants} invariants × ${fmt(t.solidity.invariantCallsEach)} calls | \`contracts/test\` (\`forge test\`) |`,
  `| CosmWasm verifier tests | ${t.native.tests} | \`native/slh-verifier/tests\` (\`cargo test\`) |`,
  `| NIST ACVP SLH-DSA sigVer, Solidity 128s | ${summary.vectors.acvpSolidity128s.passed}/${summary.vectors.acvpSolidity128s.cases} | \`contracts/test/vectors\` |`,
  `| NIST ACVP SLH-DSA sigVer, Native (all SHA2 sets) | ${summary.vectors.acvpNative.passed}/${summary.vectors.acvpNative.cases} | \`native/slh-verifier/tests/vectors\` |`,
  `| SLH-DSA-SHA2-128s verify in the EVM (Foundry, avg) | ${fmt(summary.gas.slh128sEvmVerifyAvg)} gas, ${fmt(summary.gas.slh128sSha256CallsPerVerify)} SHA-256 calls | \`test/slh/SlhDsaSha2_128sGas.t.sol\` |`,
  ...(gas
    ? Object.entries(gas)
        .filter(([, v]) => typeof v === "object")
        .map(([k, v]: [string, any]) => `| ${k}, on diana (whole tx) | ${fmt(v.estimateGas)} gas · valid ✅ · tampered rejected ${v.tamperedVerifies ? "❌" : "✅"} | \`results/onchain-gas.json\` |`)
    : []),
  `| SLH-DSA-SHA2-256s verify on the Native lane | ~${fmt(summary.gas.slh256sNativeExec)} gas (wasm execution) | \`native/tools/vm-check\` |`,
].join("\n");

for (const file of ["README.md", "docs/PROOF.md"]) {
  const url = new URL(file, root);
  if (!existsSync(url)) continue;
  let s = readFileSync(url, "utf8");
  for (const [name, body] of Object.entries(blocks)) {
    const re = new RegExp(`(<!-- gen:${name} -->)[\\s\\S]*?(<!-- /gen:${name} -->)`, "g");
    s = s.replace(re, `$1\n${body}\n$2`);
  }
  writeFileSync(url, s);
  console.log(`rendered ${file}`);
}
