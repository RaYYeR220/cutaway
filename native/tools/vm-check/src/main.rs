//! Runs the optimized verifier wasm in cosmwasm-vm, the same VM the chain
//! uses, against the committed test vectors, and prints gas per parameter set.
//!
//!   vm-check <cutaway_slh_verifier.wasm> <slh-verifier/tests/vectors>
//!
//! The instance gets no capabilities at all and a 16 MiB memory limit. Any
//! wrong answer aborts with a non-zero exit code.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use cosmwasm_std::testing::{message_info, mock_env};
use cosmwasm_std::{Addr, Binary, ContractResult, Empty, Response};
use cosmwasm_vm::testing::{
    mock_instance_with_options, MockApi, MockInstanceOptions, MockQuerier, MockStorage,
};
use cosmwasm_vm::{call_execute, call_instantiate, call_query, Instance, Size};
use serde_json::{json, Value};

/// wasmd's DefaultGasMultiplier: CosmWasm gas per Cosmos SDK gas.
const GAS_MULTIPLIER: u64 = 140_000;
/// wasmd's DefaultInstanceCost, charged in SDK gas for every call to an unpinned contract.
const INSTANCE_COST: u64 = 60_000;
/// wasmd's default smart-query gas limit, in SDK gas.
const QUERY_LIMIT: u64 = 3_000_000;
const MAGIC: &str = "2faf0e456cfea1d313d53383291f0794c98cd45e34783e436e551dcbdb1fea98";

type Contract = Instance<MockApi, MockStorage, MockQuerier>;

fn b64(v: &Value) -> Vec<u8> {
    Binary::from_base64(v.as_str().expect("base64 string")).expect("base64").to_vec()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn verify_msg(set: &str, pk: &[u8], msg: &[u8], sig: &[u8], ctx: Option<&[u8]>) -> Value {
    let mut fields = json!({
        "param_set": set,
        "pk": Binary::from(pk).to_base64(),
        "msg": Binary::from(msg).to_base64(),
        "sig": Binary::from(sig).to_base64(),
    });
    if let Some(c) = ctx {
        fields["context"] = json!(Binary::from(c).to_base64());
    }
    json!({ "verify": fields })
}

fn execute(contract: &mut Contract, msg: &Value) -> (Result<Response<Empty>, String>, u64) {
    let before = contract.get_gas_left();
    let info = message_info(&Addr::unchecked("caller"), &[]);
    let raw = serde_json::to_vec(msg).unwrap();
    let res: ContractResult<Response<Empty>> =
        call_execute(contract, &mock_env(), &info, &raw).expect("vm error");
    (res.into_result(), before - contract.get_gas_left())
}

fn query(contract: &mut Contract, msg: &Value) -> (Result<Value, String>, u64) {
    let before = contract.get_gas_left();
    let raw = serde_json::to_vec(msg).unwrap();
    let res = call_query(contract, &mock_env(), &raw).expect("vm error");
    let parsed = res
        .into_result()
        .map(|b| serde_json::from_slice(&b).expect("query json"));
    (parsed, before - contract.get_gas_left())
}

fn reply_hex(res: Result<Response<Empty>, String>, id: &str) -> String {
    let res = res.unwrap_or_else(|e| panic!("{id}: {e}"));
    hex(res.data.expect("data").as_slice())
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("read vectors")).expect("vector json")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: vm-check <contract.wasm> <vectors dir>");
        std::process::exit(2);
    }
    let wasm = std::fs::read(&args[1]).expect("read wasm");
    let dir = Path::new(&args[2]);
    let noble = read_json(&dir.join("noble-slh-dsa.json"));
    let acvp = read_json(&dir.join("acvp-slh-dsa-sigver.json"));

    let mut contract = mock_instance_with_options(
        &wasm,
        MockInstanceOptions {
            available_capabilities: HashSet::new(),
            gas_limit: u64::MAX / 2,
            memory_limit: Some(Size::mebi(16)),
            ..Default::default()
        },
    );
    let info = message_info(&Addr::unchecked("creator"), &[]);
    let res: ContractResult<Response<Empty>> =
        call_instantiate(&mut contract, &mock_env(), &info, b"{}").expect("vm error");
    res.into_result().expect("instantiate");

    let yes = format!("{MAGIC}{}01", "0".repeat(62));
    let no = format!("{MAGIC}{}", "0".repeat(64));

    // per set: (max execute gas, max query gas)
    let mut gas: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut executions = 0u64;
    let mut queries = 0u64;

    for v in noble["valid"].as_array().expect("valid") {
        let id = v["id"].as_str().unwrap();
        let set = v["param_set"].as_str().unwrap();
        let (pk, msg, mut sig) = (b64(&v["pk"]), b64(&v["msg"]), b64(&v["sig"]));
        let ctx = (!v["context"].is_null()).then(|| b64(&v["context"]));
        let good = verify_msg(set, &pk, &msg, &sig, ctx.as_deref());

        let (res, g_good) = execute(&mut contract, &good);
        assert_eq!(reply_hex(res, id), yes, "{id}");
        let (res, g_query) = query(&mut contract, &good);
        assert_eq!(res.expect(id), json!({ "valid": true }), "{id} (query)");

        let mid = sig.len() / 2;
        sig[mid] ^= 0x01;
        let (res, g_bad) = execute(&mut contract, &verify_msg(set, &pk, &msg, &sig, ctx.as_deref()));
        assert_eq!(reply_hex(res, id), no, "{id} with a flipped bit");

        executions += 2;
        queries += 1;
        let e = gas.entry(set.to_string()).or_default();
        e.0 = e.0.max(g_good).max(g_bad);
        e.1 = e.1.max(g_query);
    }

    let mut acvp_cases = 0u64;
    for t in acvp["tests"].as_array().expect("tests") {
        if t["signatureInterface"] != "external" {
            continue;
        }
        let tc = &t["tcId"];
        let msg = verify_msg(
            t["param_set"].as_str().unwrap(),
            &b64(&t["pk"]),
            &b64(&t["message"]),
            &b64(&t["signature"]),
            Some(&b64(&t["context"])),
        );
        let (res, _) = query(&mut contract, &msg);
        if t["reason"].as_str().unwrap().starts_with("invalid signature - too") {
            assert!(res.is_err(), "ACVP tcId {tc}: wrong-length signature must be an error");
        } else {
            assert_eq!(res.expect("query"), json!({ "valid": t["testPassed"] }), "ACVP tcId {tc}");
        }
        acvp_cases += 1;
        queries += 1;
    }

    let (stats, _) = query(&mut contract, &json!({ "stats": {} }));
    let stats = stats.expect("stats");
    assert_eq!(stats["total"]["verifications"], json!(executions));
    assert_eq!(stats["total"]["valid"], json!(executions / 2));
    let (info, _) = query(&mut contract, &json!({ "info": {} }));
    let info = info.expect("info");
    assert_eq!(info["magic"], json!(MAGIC));

    println!("wasm: {} ({} bytes)", args[1], wasm.len());
    println!("no capabilities, 16 MiB memory limit");
    println!(
        "{executions} executions and {queries} queries ({acvp_cases} of them ACVP) gave the expected answers"
    );
    println!();
    println!("| param set | CosmWasm gas | SDK gas in the contract | SDK gas per execute, with the {INSTANCE_COST} call cost | share of the query limit |");
    println!("|---|---:|---:|---:|---:|");
    for set in info["supported_param_sets"].as_array().unwrap() {
        let set = set.as_str().unwrap();
        let (exec, q) = gas[set];
        let sdk = exec.div_ceil(GAS_MULTIPLIER);
        let share = q as f64 / (QUERY_LIMIT * GAS_MULTIPLIER) as f64 * 100.0;
        println!(
            "| {set} | {exec} | {sdk} | {} | {share:.1}% |",
            sdk + INSTANCE_COST
        );
    }
}
