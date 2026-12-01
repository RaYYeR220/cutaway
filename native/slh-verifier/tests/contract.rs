//! Contract behaviour on mock dependencies: reply format, counters, queries,
//! errors and the JSON message shapes.

mod common;

use common::*;
use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env};
use cosmwasm_std::{coins, from_json, to_json_vec, Binary};
use cutaway_slh_verifier::contract::{execute, instantiate, query};
use cutaway_slh_verifier::msg::{ExecuteMsg, InfoResponse, InstantiateMsg, QueryMsg};
use cutaway_slh_verifier::{ContractError, ParamSet, MAGIC, MAX_CONTEXT_LEN};
use sha2::{Digest, Sha256};

const MAGIC_HEX: &str = "2faf0e456cfea1d313d53383291f0794c98cd45e34783e436e551dcbdb1fea98";

fn flip_sig(mut input: Input) -> Input {
    let i = input.sig.len() / 3;
    input.sig[i] ^= 0x04;
    input
}

#[test]
fn magic_constant() {
    assert_eq!(hex::encode(MAGIC), MAGIC_HEX);
    assert_eq!(
        MAGIC.as_slice(),
        Sha256::digest(b"cutaway.slh-verifier.v1").as_slice()
    );
}

#[test]
fn valid_signature_replies_magic_and_true() {
    let mut deps = setup();
    let input = noble_case("sha2-256s/one-byte");
    let res = exec(&mut deps, input.execute_msg()).unwrap();

    let data = res.data.clone().expect("data is set");
    assert_eq!(data.len(), 64);
    let mut want = [0u8; 64];
    want[..32].copy_from_slice(&MAGIC);
    want[63] = 1;
    assert_eq!(data.as_slice(), want.as_slice());
    assert_eq!(decode_reply(&data), (MAGIC, true));

    assert_eq!(attr(&res, "action"), "verify");
    assert_eq!(attr(&res, "param_set"), "sha2-256s");
    assert_eq!(attr(&res, "valid"), "true");
    assert_eq!(
        attr(&res, "msg_sha256"),
        hex::encode(Sha256::digest(&input.msg))
    );
    assert_eq!(res.attributes.len(), 4);
    assert!(res.messages.is_empty());
    assert!(res.events.is_empty());
}

#[test]
fn invalid_signature_is_not_an_error() {
    let mut deps = setup();
    let input = flip_sig(noble_case("sha2-128s/empty"));
    let res = exec(&mut deps, input.execute_msg()).unwrap();

    let data = res.data.clone().expect("data is set");
    let mut want = [0u8; 64];
    want[..32].copy_from_slice(&MAGIC);
    assert_eq!(data.as_slice(), want.as_slice());
    assert_eq!(decode_reply(&data), (MAGIC, false));
    assert_eq!(attr(&res, "valid"), "false");
    // sha256 of the empty message
    assert_eq!(
        attr(&res, "msg_sha256"),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn counters_track_executions_per_set_and_ignore_queries() {
    let mut deps = setup();
    let s = stats(&deps);
    assert_eq!(s.total.verifications, 0);
    assert_eq!(s.param_sets.len(), ParamSet::ALL.len());
    assert!(s
        .param_sets
        .iter()
        .all(|p| p.verifications == 0 && p.valid == 0));

    let good_128 = noble_case("sha2-128s/one-byte");
    let good_256 = noble_case("sha2-256s/empty");
    exec(&mut deps, good_128.execute_msg()).unwrap();
    exec(&mut deps, good_128.execute_msg()).unwrap();
    exec(&mut deps, flip_sig(good_128.clone()).execute_msg()).unwrap();
    exec(&mut deps, good_256.execute_msg()).unwrap();
    exec(&mut deps, flip_sig(good_256.clone()).execute_msg()).unwrap();

    // Queries are free and do not count.
    assert!(query_valid(&deps, &good_128).unwrap());
    assert!(!query_valid(&deps, &flip_sig(good_256.clone())).unwrap());

    // Failed (malformed) executions do not count either.
    let mut short = good_128.clone();
    short.sig.pop();
    assert!(exec(&mut deps, short.execute_msg()).is_err());

    let s = stats(&deps);
    assert_eq!((s.total.verifications, s.total.valid), (5, 3));
    let get = |name: &str| s.param_sets.iter().find(|p| p.param_set == name).unwrap();
    assert_eq!(
        (get("sha2-128s").verifications, get("sha2-128s").valid),
        (3, 2)
    );
    assert_eq!(
        (get("sha2-256s").verifications, get("sha2-256s").valid),
        (2, 1)
    );
    assert_eq!(get("sha2-192s").verifications, 0);
    let order: Vec<&str> = s.param_sets.iter().map(|p| p.param_set.as_str()).collect();
    let expected: Vec<&str> = ParamSet::ALL.iter().map(|p| p.name()).collect();
    assert_eq!(order, expected);
}

#[test]
fn info_query() {
    let deps = setup();
    let info: InfoResponse =
        from_json(query(deps.as_ref(), mock_env(), QueryMsg::Info {}).unwrap()).unwrap();
    assert_eq!(info.magic, MAGIC_HEX);
    assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(
        info.supported_param_sets,
        [
            "sha2-128s",
            "sha2-128f",
            "sha2-192s",
            "sha2-192f",
            "sha2-256s",
            "sha2-256f",
            "shake-128s",
            "shake-128f",
            "shake-192s",
            "shake-192f",
            "shake-256s",
            "shake-256f",
        ]
    );
}

#[test]
fn context_none_and_empty_are_the_same() {
    let mut deps = setup();
    let mut input = noble_case("sha2-192s/empty");
    assert!(input.context.is_none());
    assert!(query_valid(&deps, &input).unwrap());
    input.context = Some(vec![]);
    assert!(query_valid(&deps, &input).unwrap());
    let res = exec(&mut deps, input.execute_msg()).unwrap();
    assert_eq!(decode_reply(res.data.as_ref().unwrap()), (MAGIC, true));
}

#[test]
fn context_is_bound_to_the_signature() {
    let deps = setup();
    let mut input = noble_case("sha2-256s/context");
    assert!(query_valid(&deps, &input).unwrap());
    input.context = None;
    assert!(!query_valid(&deps, &input).unwrap());
    // 255 bytes is the longest allowed context: accepted, just not matching.
    input.context = Some(vec![7u8; MAX_CONTEXT_LEN]);
    assert!(!query_valid(&deps, &input).unwrap());
}

#[test]
fn malformed_input_errors() {
    let mut deps = setup();
    let base = noble_case("sha2-128s/empty");

    let mut unknown = base.clone();
    unknown.param_set = "sha2-128x".into();
    let err = exec(&mut deps, unknown.execute_msg()).unwrap_err();
    assert!(
        matches!(err, ContractError::UnknownParamSet { ref param_set, .. } if param_set == "sha2-128x")
    );
    assert!(
        err.to_string().contains("sha2-256s"),
        "error lists supported sets: {err}"
    );

    let mut wrong_case = base.clone();
    wrong_case.param_set = "SHA2-128s".into();
    assert!(matches!(
        exec(&mut deps, wrong_case.execute_msg()),
        Err(ContractError::UnknownParamSet { .. })
    ));

    let mut pk = base.clone();
    pk.pk.push(0);
    assert_eq!(
        exec(&mut deps, pk.execute_msg()).unwrap_err(),
        ContractError::PublicKeyLength {
            param_set: "sha2-128s",
            expected: 32,
            got: 33
        }
    );

    let mut sig = base.clone();
    sig.sig.truncate(100);
    assert_eq!(
        exec(&mut deps, sig.execute_msg()).unwrap_err(),
        ContractError::SignatureLength {
            param_set: "sha2-128s",
            expected: 7856,
            got: 100
        }
    );

    // A sha2-256s signature sent as sha2-128s is a length error, not "false".
    let mut mixed = noble_case("sha2-256s/empty");
    mixed.param_set = "sha2-128s".into();
    assert!(matches!(
        exec(&mut deps, mixed.execute_msg()),
        Err(ContractError::PublicKeyLength {
            expected: 32,
            got: 64,
            ..
        })
    ));

    let mut ctx = base.clone();
    ctx.context = Some(vec![0u8; MAX_CONTEXT_LEN + 1]);
    assert_eq!(
        exec(&mut deps, ctx.execute_msg()).unwrap_err(),
        ContractError::ContextTooLong { got: 256 }
    );

    // The same checks apply to the query.
    assert!(matches!(
        query_valid(&deps, &unknown),
        Err(ContractError::UnknownParamSet { .. })
    ));
    assert!(matches!(
        query_valid(&deps, &ctx),
        Err(ContractError::ContextTooLong { .. })
    ));

    assert_eq!(stats(&deps).total.verifications, 0);
}

#[test]
fn funds_are_refused() {
    let mut deps = mock_dependencies();
    let who = deps.api.addr_make("who");
    let err = instantiate(
        deps.as_mut(),
        mock_env(),
        message_info(&who, &coins(1, "uqor")),
        InstantiateMsg {},
    )
    .unwrap_err();
    assert_eq!(err, ContractError::FundsNotAccepted);

    let mut deps = setup();
    let input = noble_case("sha2-128s/empty");
    let err = execute(
        deps.as_mut(),
        mock_env(),
        message_info(&who, &coins(5, "uqor")),
        input.execute_msg(),
    )
    .unwrap_err();
    assert_eq!(err, ContractError::FundsNotAccepted);
    assert_eq!(stats(&deps).total.verifications, 0);
}

#[test]
fn instantiate_has_no_state_but_counters() {
    let mut deps = mock_dependencies();
    let who = deps.api.addr_make("who");
    let res = instantiate(
        deps.as_mut(),
        mock_env(),
        message_info(&who, &[]),
        InstantiateMsg {},
    )
    .unwrap();
    assert_eq!(res.attributes.len(), 1);
    assert!(res.messages.is_empty());
    assert!(res.data.is_none());
    use cosmwasm_std::Storage;
    assert!(deps.storage.get(b"stats:sha2-128s").is_none());
}

#[test]
fn json_shapes() {
    // What an EVM contract sends through the bridge.
    let input = noble_case("sha2-256s/empty");
    let payload = format!(
        r#"{{"verify":{{"param_set":"sha2-256s","pk":"{}","msg":"","sig":"{}"}}}}"#,
        Binary::from(input.pk.clone()).to_base64(),
        Binary::from(input.sig.clone()).to_base64(),
    );
    let msg: ExecuteMsg = from_json(payload.as_bytes()).unwrap();
    assert_eq!(msg, input.execute_msg());

    let with_ctx: ExecuteMsg = from_json(
        br#"{"verify":{"param_set":"sha2-128s","pk":"","msg":"","sig":"","context":"AQI="}}"#,
    )
    .unwrap();
    let ExecuteMsg::Verify { context, .. } = with_ctx;
    assert_eq!(context.unwrap().as_slice(), &[1, 2]);

    let null_ctx: ExecuteMsg = from_json(
        br#"{"verify":{"param_set":"sha2-128s","pk":"","msg":"","sig":"","context":null}}"#,
    )
    .unwrap();
    let ExecuteMsg::Verify { context, .. } = null_ctx;
    assert!(context.is_none());

    // Unknown fields are rejected rather than ignored.
    assert!(from_json::<ExecuteMsg>(
        br#"{"verify":{"param_set":"sha2-128s","pk":"","msg":"","sig":"","ctx":"AA=="}}"#
    )
    .is_err());
    assert!(from_json::<QueryMsg>(
        br#"{"verify":{"param_set":"sha2-128s","pk":"","msg":"","sig":"","ctx":"AA=="}}"#
    )
    .is_err());
    assert!(from_json::<QueryMsg>(br#"{"stats":{"x":1}}"#).is_err());
    assert!(from_json::<InstantiateMsg>(br#"{"admin":"x"}"#).is_err());
    // Missing required fields are errors too.
    assert!(
        from_json::<ExecuteMsg>(br#"{"verify":{"param_set":"sha2-128s","pk":"","msg":""}}"#)
            .is_err()
    );

    assert_eq!(
        to_json_vec(&QueryMsg::Stats {}).unwrap(),
        br#"{"stats":{}}"#
    );
    assert_eq!(to_json_vec(&QueryMsg::Info {}).unwrap(), br#"{"info":{}}"#);
    assert_eq!(to_json_vec(&InstantiateMsg {}).unwrap(), b"{}");
    let q = to_json_vec(&QueryMsg::Verify {
        param_set: "sha2-128s".into(),
        pk: Binary::from(vec![1]),
        msg: Binary::from(vec![]),
        sig: Binary::from(vec![2]),
        context: None,
    })
    .unwrap();
    assert_eq!(
        q,
        br#"{"verify":{"param_set":"sha2-128s","pk":"AQ==","msg":"","sig":"Ag==","context":null}}"#
    );
}

#[test]
fn bridge_round_trip() {
    // The bridge hands the EVM caller `abi.encode(bytes data)`: offset 0x20,
    // length, then the data padded to 32 bytes. Decode it the Solidity way.
    let mut deps = setup();
    let res = exec(&mut deps, noble_case("shake-128s/long").execute_msg()).unwrap();
    let data = res.data.unwrap();

    let mut ret = vec![0u8; 64];
    ret[31] = 0x20;
    ret[63] = u8::try_from(data.len()).unwrap();
    ret.extend_from_slice(&data);
    assert_eq!(ret.len(), 128);

    // abi.decode(ret, (bytes))
    let offset = usize::from(ret[31]);
    let len = usize::from(ret[offset + 31]);
    let reply = &ret[offset + 32..offset + 32 + len];
    // abi.decode(reply, (bytes32, bool))
    assert_eq!(decode_reply(reply), (MAGIC, true));
    // The caller's "is this raw or wrapped" check (first word == 32) cannot
    // confuse a raw reply with a wrapped one, because a raw reply starts with MAGIC.
    assert_ne!(&data[..32], &ret[..32]);
}
