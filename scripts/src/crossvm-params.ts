/**
 * Encodes qorechain.crossvm.v1.MsgUpdateParams straight from the live parameters.
 *
 * The published TypeScript SDK (0.14) refuses today's parameters (it does not accept the SVM target
 * already on the allowlist), so the message is written field by field. Field numbers match the
 * message of testnet proposal 59, and `selfTest` checks the encoder against it byte for byte.
 */
const enc = new TextEncoder();

function varint(n: bigint): number[] {
  const out: number[] = [];
  let v = n;
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
  return out;
}

function tag(field: number, wire: number): number[] {
  return varint(BigInt((field << 3) | wire));
}

function u(field: number, value: bigint | number | string | boolean | undefined): number[] {
  const n = typeof value === "boolean" ? (value ? 1n : 0n) : BigInt(value ?? 0);
  return n === 0n ? [] : [...tag(field, 0), ...varint(n)];
}

function bytesField(field: number, data: Uint8Array): number[] {
  return [...tag(field, 2), ...varint(BigInt(data.length)), ...data];
}

function str(field: number, value: string | undefined): number[] {
  return value ? bytesField(field, enc.encode(value)) : [];
}

export interface Pin {
  target: string;
  code_id: string | number | bigint;
  history_len: string | number | bigint;
}

function pin(p: Pin): Uint8Array {
  return new Uint8Array([...str(1, p.target), ...u(2, p.code_id), ...u(3, p.history_len)]);
}

/** `live` is the JSON of GET /qorechain/crossvm/v1/params (flat or under `params`). */
export function encodeCrossvmUpdateParams(authority: string, live: any, extraTargets: string[] = [], extraPins: Pin[] = []): Uint8Array {
  const p = live.params ?? live;
  for (const k of ["bridge_svm_strict_cpi", "bridge_svm_strict_delisted"]) {
    if ((p[k] ?? []).length) throw new Error(`${k} is not empty; extend the encoder before proposing`);
  }
  const pinsIn: any[] = p.bridge_target_pins ?? [];
  for (const x of pinsIn) {
    if (x.svm_code_hash || (x.svm_deploy_slot && x.svm_deploy_slot !== "0")) throw new Error("SVM pin present; extend the encoder");
  }
  const targets = [...p.bridge_allowed_targets, ...extraTargets.filter((t) => !p.bridge_allowed_targets.includes(t))];
  const pins = [...pinsIn, ...extraPins];
  return new Uint8Array([
    ...str(1, authority),
    ...u(2, p.max_message_size),
    ...u(3, p.max_queue_size),
    ...u(4, p.queue_timeout_blocks),
    ...u(5, p.enabled),
    ...targets.flatMap((t) => str(6, t)),
    ...pins.flatMap((x) => bytesField(7, pin(x))),
    ...u(8, p.max_pending_per_sender),
    ...u(9, p.max_cosmos_tx_gas),
    ...u(10, p.record_retention_blocks),
    ...u(11, p.max_block_wasm_gas),
    ...u(12, p.max_tx_wasm_share_bps),
    ...u(13, p.max_block_level_wasm_gas),
    ...u(14, p.queue_wasm_reserve_bps),
    ...u(15, p.wasm_congestion_max_factor),
    ...u(16, p.wasm_congestion_target_bps),
    ...u(17, p.max_block_upload_bps),
    ...u(18, p.max_queue_timeouts_per_block),
  ]);
}
