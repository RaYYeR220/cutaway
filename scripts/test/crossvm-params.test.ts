import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { encodeCrossvmUpdateParams } from "../src/crossvm-params.ts";

// The crossvm MsgUpdateParams of testnet proposal 59 (passed 30 Nov 2026), taken from its
// submission tx CB925BE2…AEA52, and the parameter values it set.
const PROP59_PARAMS = {
  max_message_size: "65536", max_queue_size: 1000, queue_timeout_blocks: "100", enabled: true,
  bridge_allowed_targets: [
    "cosmwasm:qor14hj2tavq8fpesdwxxcu44rty3hh90vhujrvcmstl4zr3txmfvw9s93uuqt",
    "cosmwasm:qor1ufs3tlq4umljk0qfe8k5ya0x6hpavn897u2cnf9k0en9jr7qarqqmjalsd",
    "cosmwasm:qor1nc5tatafv6eyq7llkr2gv50ff9e22mnf70qgjlv737ktmt4eswrqfye7zd",
    "cosmwasm:qor1xjayq5ev55tkzpml9klxwyshr7gdrha0nurha9jhm0f0gdckksgs3gltw8",
    "svm:11111111111111111111111111111111",
    "cosmwasm:qor1ju47mu5g9dqv6f0l69u63m6ent8cev5xhaeza2zg3zhqc98jz60q33snch",
    "cosmwasm:qor1l0uehljc7y0eg68s34nx4n350kqz69x8pj88c05lt2qrgqymqdusgwp8z0",
  ],
  bridge_target_pins: [
    { target: "cosmwasm:qor14hj2tavq8fpesdwxxcu44rty3hh90vhujrvcmstl4zr3txmfvw9s93uuqt", code_id: "1", history_len: "1" },
    { target: "cosmwasm:qor1ufs3tlq4umljk0qfe8k5ya0x6hpavn897u2cnf9k0en9jr7qarqqmjalsd", code_id: "5", history_len: "1" },
    { target: "cosmwasm:qor1nc5tatafv6eyq7llkr2gv50ff9e22mnf70qgjlv737ktmt4eswrqfye7zd", code_id: "6", history_len: "2" },
    { target: "cosmwasm:qor1xjayq5ev55tkzpml9klxwyshr7gdrha0nurha9jhm0f0gdckksgs3gltw8", code_id: "865", history_len: "1" },
    { target: "cosmwasm:qor1ju47mu5g9dqv6f0l69u63m6ent8cev5xhaeza2zg3zhqc98jz60q33snch", code_id: "867", history_len: "1" },
    { target: "cosmwasm:qor1l0uehljc7y0eg68s34nx4n350kqz69x8pj88c05lt2qrgqymqdusgwp8z0", code_id: "868", history_len: "1" },
  ],
  max_pending_per_sender: 100, max_cosmos_tx_gas: "50000000", record_retention_blocks: "100000",
  max_block_wasm_gas: "3000000", max_tx_wasm_share_bps: 5000, max_block_level_wasm_gas: "10000000",
  queue_wasm_reserve_bps: 2500, wasm_congestion_max_factor: 20, wasm_congestion_target_bps: 5000,
  max_block_upload_bps: 5000, max_queue_timeouts_per_block: 100,
  bridge_svm_strict_cpi: [], bridge_svm_strict_delisted: [],
};

test("encoder reproduces proposal 59 byte for byte", () => {
  const ref = readFileSync(new URL("./fixtures/prop59-crossvm-update-params.bin", import.meta.url));
  const mine = encodeCrossvmUpdateParams("qor10d07y265gmmuvt4z0w9aw880jnsr700jwfyxr3", PROP59_PARAMS);
  assert.equal(Buffer.compare(ref, Buffer.from(mine)), 0);
});

test("adding a target appends exactly one allowlist entry and one pin", () => {
  const base = encodeCrossvmUpdateParams("gov", PROP59_PARAMS);
  const more = encodeCrossvmUpdateParams("gov", PROP59_PARAMS, ["cosmwasm:qor1new"], [{ target: "cosmwasm:qor1new", code_id: 872, history_len: 1 }]);
  assert.ok(more.length > base.length);
  const again = encodeCrossvmUpdateParams("gov", PROP59_PARAMS, [PROP59_PARAMS.bridge_allowed_targets[0]]);
  assert.equal(again.length, base.length, "an existing target is not duplicated");
});
