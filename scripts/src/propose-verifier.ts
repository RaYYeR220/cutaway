/**
 * Governance proposal that puts the Cutaway SLH-DSA verifier on QoreChain's Native lane and lets
 * EVM contracts reach it through the cross-VM bridge, in one proposal:
 *
 *   1. MsgResetCircuitBreaker  (open code upload, which is closed on QoreChain)
 *   2. MsgStoreCode            (the optimized verifier wasm, gzipped)
 *   3. MsgTripCircuitBreaker   (close code upload again)
 *   4. MsgInstantiateContract2 (no admin, so nobody can ever migrate it)
 *   5. crossvm MsgUpdateParams (current params + the verifier in bridge_allowed_targets, pinned)
 *
 * The same shape as testnet proposal 40. Step 4 needs the code id the store will get, so the script
 * predicts it from the latest stored code plus the store proposals that end before this one, and
 * prints the reasoning. The contract address does not depend on the code id (instantiate2).
 *
 * Usage: tsx --env-file=<secrets> src/propose-verifier.ts [--expedited] [--dry-run] [--code-id N]
 */
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { fromBech32, fromHex, toBech32, toUtf8 } from "@cosmjs/encoding";
import { MsgStoreCode, MsgInstantiateContract2 } from "cosmjs-types/cosmwasm/wasm/v1/tx";
import { AccessType } from "cosmjs-types/cosmwasm/wasm/v1/types";
import { MsgResetCircuitBreaker, MsgTripCircuitBreaker } from "cosmjs-types/cosmos/circuit/v1/tx";
import { msg } from "@qorechain/sdk";
import { encodeCrossvmUpdateParams } from "./crossvm-params.ts";
import { DIANA, accountFromMnemonic, balanceUqor, restGet, sendNative } from "@cutaway/sdk/qore";

const WASM = process.env.CUTAWAY_VERIFIER_WASM ?? "../native/artifacts/cutaway_slh_verifier.wasm";
const LABEL = "cutaway-slh-verifier-v1";
const SALT = toUtf8(LABEL);
const STORE_CODE = "/cosmwasm.wasm.v1.MsgStoreCode";

const args = new Set(process.argv.slice(2));
const expedited = args.has("--expedited");
const dryRun = args.has("--dry-run");
const forcedCodeId = (() => {
  const i = process.argv.indexOf("--code-id");
  return i > 0 ? BigInt(process.argv[i + 1]) : undefined;
})();

/** wasmd MsgInstantiateContract2 address (fix_msg = false): Module("wasm", lp(checksum) lp(creator) lp(salt) lp("")). */
function instantiate2Address(checksum: Uint8Array, creator: string, salt: Uint8Array, prefix: string): string {
  const u64 = (n: number) => {
    const b = Buffer.alloc(8);
    b.writeBigUInt64BE(BigInt(n));
    return b;
  };
  const creatorData = fromBech32(creator).data;
  const key = Buffer.concat([
    Buffer.from("wasm"), Buffer.from([0]),
    u64(checksum.length), Buffer.from(checksum),
    u64(creatorData.length), Buffer.from(creatorData),
    u64(salt.length), Buffer.from(salt),
    u64(0),
  ]);
  const typeHash = createHash("sha256").update("module").digest();
  const data = createHash("sha256").update(Buffer.concat([typeHash, key])).digest();
  return toBech32(prefix, data);
}

async function govAuthority(): Promise<string> {
  const r = await restGet<any>("/cosmos/auth/v1beta1/module_accounts/gov");
  return r.account?.base_account?.address ?? r.account?.address ?? r.account?.value?.address;
}

/** Checks our address prediction against a contract proposal 40 created the same way. */
async function selfCheckPrediction(authority: string): Promise<void> {
  const code = await restGet<any>("/cosmwasm/wasm/v1/code/865");
  const checksum = fromHex(code.code_info.data_hash);
  const predicted = instantiate2Address(checksum, authority, toUtf8("qday-receipts-w3"), "qor");
  const expected = "qor1xjayq5ev55tkzpml9klxwyshr7gdrha0nurha9jhm0f0gdckksgs3gltw8";
  if (predicted !== expected) throw new Error(`instantiate2 prediction mismatch: ${predicted} != ${expected}`);
}

async function predictCodeId(votingEnd: Date): Promise<{ codeId: bigint; reasoning: string[] }> {
  const latest = await restGet<any>("/cosmwasm/wasm/v1/code?pagination.reverse=true&pagination.limit=1");
  let next = BigInt(latest.code_infos[0].code_id) + 1n;
  const reasoning = [`latest stored code id: ${latest.code_infos[0].code_id}`];
  const voting = await restGet<any>("/cosmos/gov/v1/proposals?proposal_status=2&pagination.limit=50");
  for (const p of voting.proposals ?? []) {
    const stores = (p.messages ?? []).filter((m: any) => m["@type"] === STORE_CODE).length;
    if (!stores) continue;
    const ends = new Date(p.voting_end_time);
    const tally = p.final_tally_result ?? {};
    const before = ends < votingEnd;
    reasoning.push(
      `proposal ${p.id} stores ${stores} code(s), ends ${ends.toISOString()} (${before ? "before" : "after"} ours), yes=${tally.yes_count ?? "?"}`,
    );
    if (before) next += BigInt(stores);
  }
  return { codeId: next, reasoning };
}

async function main(): Promise<void> {
  const mnemonic = process.env.DEPLOYER_MNEMONIC;
  if (!mnemonic) throw new Error("Set DEPLOYER_MNEMONIC (see .env.example)");
  const proposer = await accountFromMnemonic(mnemonic);
  const authority = await govAuthority();
  await selfCheckPrediction(authority);

  const wasm = readFileSync(WASM);
  const checksum = createHash("sha256").update(wasm).digest();
  const verifier = instantiate2Address(checksum, authority, SALT, "qor");

  const govParams = await restGet<any>("/cosmos/gov/v1/params/voting");
  const votingPeriodS = Number.parseInt((expedited ? govParams.params.expedited_voting_period : govParams.params.voting_period) ?? "14400s");
  const votingEnd = new Date(Date.now() + votingPeriodS * 1000 + 60_000);
  const { codeId: predicted, reasoning } = await predictCodeId(votingEnd);
  const codeId = forcedCodeId ?? predicted;

  const store = MsgStoreCode.fromPartial({
    sender: authority,
    wasmByteCode: gzipSync(wasm, { level: 9 }),
    instantiatePermission: { permission: AccessType.ACCESS_TYPE_EVERYBODY, addresses: [] },
  });
  const inst = MsgInstantiateContract2.fromPartial({
    sender: authority,
    admin: "",
    codeId,
    label: LABEL,
    msg: toUtf8("{}"),
    funds: [],
    salt: SALT,
    fixMsg: false,
  });
  const current = await restGet<any>("/qorechain/crossvm/v1/params");
  const target = `cosmwasm:${verifier}`;
  const updateBytes = encodeCrossvmUpdateParams(authority, current, [target], [{ target, code_id: codeId, history_len: 1 }]);

  const messages = [
    { typeUrl: "/cosmos.circuit.v1.MsgResetCircuitBreaker", value: MsgResetCircuitBreaker.encode(MsgResetCircuitBreaker.fromPartial({ authority, msgTypeUrls: [STORE_CODE] })).finish() },
    { typeUrl: STORE_CODE, value: MsgStoreCode.encode(store).finish() },
    { typeUrl: "/cosmos.circuit.v1.MsgTripCircuitBreaker", value: MsgTripCircuitBreaker.encode(MsgTripCircuitBreaker.fromPartial({ authority, msgTypeUrls: [STORE_CODE] })).finish() },
    { typeUrl: "/cosmwasm.wasm.v1.MsgInstantiateContract2", value: MsgInstantiateContract2.encode(inst).finish() },
    { typeUrl: "/qorechain.crossvm.v1.MsgUpdateParams", value: updateBytes },
  ];

  const deposit = await restGet<any>("/cosmos/gov/v1/params/deposit");
  const minDeposit = expedited ? deposit.params.expedited_min_deposit : deposit.params.min_deposit;

  const summary = [
    "Stores the Cutaway SLH-DSA verifier (FIPS 205 hash-based signatures: SHA2-128s/192s/256s) on the Native lane,",
    "instantiates it with no admin, and adds it to the cross-VM bridge allowlist pinned to this code.",
    `wasm sha256 ${checksum.toString("hex")}; contract ${verifier}.`,
    "Source, reproducible build (cosmwasm/optimizer 0.16.1) and test vectors: native/slh-verifier in the Cutaway repository.",
    "It lets EVM contracts check hash-based signatures atomically, so funds can rely on SHA-2 alone if lattices weaken.",
  ].join(" ");

  const proposal = msg.gov.submitProposal({
    messages,
    initialDeposit: minDeposit,
    proposer: proposer.cosmos,
    metadata: "",
    title: "Testnet: Cutaway SLH-DSA verifier on the cross-VM bridge",
    summary,
    expedited,
  } as any);

  console.log(`proposer:   ${proposer.cosmos} (balance ${(await balanceUqor(proposer.cosmos)) / 1_000_000n} QOR)`);
  console.log(`authority:  ${authority}`);
  console.log(`wasm:       ${WASM} ${wasm.length} B, sha256 ${checksum.toString("hex")}`);
  console.log(`verifier:   ${verifier}`);
  console.log(`code id:    ${codeId}${forcedCodeId ? " (forced)" : ""}`);
  for (const r of reasoning) console.log(`            ${r}`);
  console.log(`expedited:  ${expedited}  deposit ${JSON.stringify(minDeposit)}  voting ends ~${votingEnd.toISOString()}`);
  if (dryRun) return;
  const res = await sendNative(proposer, [proposal], { gas: 8_000_000 });
  console.log(`submitted:  ${res.hash} at height ${res.height}`);
  console.log("Next: post the proposal number in the QoreChain Discord #builders so validators vote.");
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.stack : err);
  process.exitCode = 1;
});
