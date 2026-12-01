//! Shared helpers for the integration tests: vector files and a mock contract.

#![allow(dead_code)]

use std::path::PathBuf;

use cosmwasm_std::testing::{
    message_info, mock_dependencies, mock_env, MockApi, MockQuerier, MockStorage,
};
use cosmwasm_std::{from_json, Binary, OwnedDeps, Response};
use cutaway_slh_verifier::contract::{execute, instantiate, query};
use cutaway_slh_verifier::msg::{
    ExecuteMsg, InstantiateMsg, QueryMsg, StatsResponse, VerifyResponse,
};
use cutaway_slh_verifier::ContractError;
use serde::Deserialize;

pub type Deps = OwnedDeps<MockStorage, MockApi, MockQuerier>;

pub fn vector_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
        .join(name)
}

pub fn read_json<T: for<'de> Deserialize<'de>>(name: &str) -> T {
    let text = std::fs::read_to_string(vector_path(name)).expect("vector file");
    serde_json::from_str(&text).expect("vector json")
}

pub fn b64(s: &str) -> Vec<u8> {
    Binary::from_base64(s).expect("base64").to_vec()
}

/// One verification input, already decoded.
#[derive(Clone, Debug)]
pub struct Input {
    pub param_set: String,
    pub pk: Vec<u8>,
    pub msg: Vec<u8>,
    pub context: Option<Vec<u8>>,
    pub sig: Vec<u8>,
}

impl Input {
    pub fn execute_msg(&self) -> ExecuteMsg {
        ExecuteMsg::Verify {
            param_set: self.param_set.clone(),
            pk: Binary::from(self.pk.clone()),
            msg: Binary::from(self.msg.clone()),
            sig: Binary::from(self.sig.clone()),
            context: self.context.clone().map(Binary::from),
        }
    }

    pub fn query_msg(&self) -> QueryMsg {
        QueryMsg::Verify {
            param_set: self.param_set.clone(),
            pk: Binary::from(self.pk.clone()),
            msg: Binary::from(self.msg.clone()),
            sig: Binary::from(self.sig.clone()),
            context: self.context.clone().map(Binary::from),
        }
    }

    pub fn ctx(&self) -> &[u8] {
        self.context.as_deref().unwrap_or(&[])
    }
}

/// A freshly instantiated contract on mock dependencies.
pub fn setup() -> Deps {
    let mut deps = mock_dependencies();
    let creator = deps.api.addr_make("creator");
    instantiate(
        deps.as_mut(),
        mock_env(),
        message_info(&creator, &[]),
        InstantiateMsg {},
    )
    .expect("instantiate");
    deps
}

pub fn exec(deps: &mut Deps, msg: ExecuteMsg) -> Result<Response, ContractError> {
    let caller = deps.api.addr_make("caller");
    execute(deps.as_mut(), mock_env(), message_info(&caller, &[]), msg)
}

pub fn query_valid(deps: &Deps, input: &Input) -> Result<bool, ContractError> {
    let bin = query(deps.as_ref(), mock_env(), input.query_msg())?;
    Ok(from_json::<VerifyResponse>(&bin)
        .expect("verify response")
        .valid)
}

pub fn stats(deps: &Deps) -> StatsResponse {
    from_json(query(deps.as_ref(), mock_env(), QueryMsg::Stats {}).expect("stats"))
        .expect("stats json")
}

/// Decodes `Response.data` the way the Solidity side does with
/// `abi.decode(reply, (bytes32, bool))`, including its strict bool check.
pub fn decode_reply(data: &[u8]) -> ([u8; 32], bool) {
    assert_eq!(data.len(), 64, "reply must be exactly 64 bytes");
    let mut magic = [0u8; 32];
    magic.copy_from_slice(&data[..32]);
    assert!(
        data[32..63].iter().all(|b| *b == 0),
        "bool word must be 0 or 1"
    );
    let valid = match data[63] {
        0 => false,
        1 => true,
        other => panic!("bool word ends in {other}"),
    };
    (magic, valid)
}

pub fn attr<'a>(res: &'a Response, key: &str) -> &'a str {
    res.attributes
        .iter()
        .find(|a| a.key == key)
        .map(|a| a.value.as_str())
        .unwrap_or_else(|| panic!("missing attribute {key}"))
}

/// One valid case from the noble vector file, by id (e.g. "sha2-256s/empty").
pub fn noble_case(id: &str) -> Input {
    let file: serde_json::Value = read_json("noble-slh-dsa.json");
    let v = file["valid"]
        .as_array()
        .expect("valid array")
        .iter()
        .find(|v| v["id"] == id)
        .unwrap_or_else(|| panic!("no noble case {id}"));
    let s = |k: &str| v[k].as_str().expect(k).to_string();
    Input {
        param_set: s("param_set"),
        pk: b64(&s("pk")),
        msg: b64(&s("msg")),
        context: v["context"].as_str().map(b64),
        sig: b64(&s("sig")),
    }
}
