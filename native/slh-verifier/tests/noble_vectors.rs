//! Cross-checks against @noble/post-quantum (vectors from tools/gen-vectors.mjs).

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;
use cutaway_slh_verifier::params::{self, ParamSet};
use cutaway_slh_verifier::MAGIC;
use serde::Deserialize;
use sha2::{Digest, Sha256};

const FILE: &str = "noble-slh-dsa.json";

#[derive(Deserialize)]
struct File {
    library: String,
    valid: Vec<Valid>,
    derived: Vec<Derived>,
}

#[derive(Deserialize)]
struct Valid {
    id: String,
    param_set: String,
    pk: String,
    msg: String,
    context: Option<String>,
    sig: String,
}

#[derive(Deserialize)]
struct Derived {
    id: String,
    base: String,
    param_set: String,
    mutation: Mutation,
    valid: bool,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Mutation {
    Flip {
        field: String,
        index: usize,
        mask: u8,
    },
    Append {
        field: String,
        bytes: String,
    },
    Context {
        context: Option<String>,
    },
    ParamSet {
        param_set: String,
    },
}

fn load() -> (File, BTreeMap<String, Input>) {
    let file: File = read_json(FILE);
    let bases = file
        .valid
        .iter()
        .map(|v| {
            let input = Input {
                param_set: v.param_set.clone(),
                pk: b64(&v.pk),
                msg: b64(&v.msg),
                context: v.context.as_deref().map(b64),
                sig: b64(&v.sig),
            };
            (v.id.clone(), input)
        })
        .collect();
    (file, bases)
}

fn field_mut<'a>(input: &'a mut Input, name: &str) -> &'a mut Vec<u8> {
    match name {
        "sig" => &mut input.sig,
        "msg" => &mut input.msg,
        "pk" => &mut input.pk,
        other => panic!("unknown field {other}"),
    }
}

fn apply(base: &Input, d: &Derived) -> Input {
    let mut input = base.clone();
    input.param_set = d.param_set.clone();
    match &d.mutation {
        Mutation::Flip { field, index, mask } => field_mut(&mut input, field)[*index] ^= *mask,
        Mutation::Append { field, bytes } => {
            field_mut(&mut input, field).extend_from_slice(&b64(bytes))
        }
        Mutation::Context { context } => input.context = context.as_deref().map(b64),
        Mutation::ParamSet { param_set } => assert_eq!(&input.param_set, param_set),
    }
    input
}

#[test]
fn file_covers_every_supported_set() {
    let (file, _) = load();
    assert_eq!(file.library, "@noble/post-quantum@0.7.1");
    let in_file: BTreeSet<&str> = file.valid.iter().map(|v| v.param_set.as_str()).collect();
    let supported: BTreeSet<&str> = ParamSet::ALL.iter().map(|p| p.name()).collect();
    assert_eq!(in_file, supported);
    for set in ParamSet::ALL {
        let n = file
            .valid
            .iter()
            .filter(|v| v.param_set == set.name())
            .count();
        assert_eq!(n, 4, "{} valid vectors", set.name());
    }
    assert_eq!(file.valid.len(), 4 * ParamSet::ALL.len());
    assert_eq!(file.derived.len(), 13 * ParamSet::ALL.len());
}

#[test]
fn noble_signatures_verify() {
    let (_, bases) = load();
    for (id, input) in &bases {
        let set = params::parse_param_set(&input.param_set).unwrap();
        let ok = params::verify(set, &input.pk, &input.msg, input.ctx(), &input.sig);
        assert_eq!(ok, Ok(true), "{id}");
    }
    // The four shapes the generator promises, for every set.
    for set in ParamSet::ALL {
        let get = |label: &str| &bases[&format!("{}/{label}", set.name())];
        assert!(get("empty").msg.is_empty());
        assert_eq!(get("one-byte").msg.len(), 1);
        assert!(get("long").msg.len() > 4096);
        assert!(!get("context").ctx().is_empty());
        let keys: BTreeSet<&Vec<u8>> = ["empty", "one-byte", "long"]
            .iter()
            .map(|l| &get(l).pk)
            .collect();
        assert_eq!(keys.len(), 3, "{}: three key pairs", set.name());
    }
}

#[test]
fn derived_cases_match_noble() {
    let (file, bases) = load();
    let mut seen_false = 0;
    for d in &file.derived {
        let input = apply(&bases[&d.base], d);
        let set = params::parse_param_set(&input.param_set).unwrap();
        let got = params::verify(set, &input.pk, &input.msg, input.ctx(), &input.sig);
        assert_eq!(got, Ok(d.valid), "{}", d.id);
        if !d.valid {
            seen_false += 1;
        }
    }
    // Everything but the explicit-empty-context alias must be rejected.
    assert_eq!(seen_false, 12 * ParamSet::ALL.len());
}

#[test]
fn contract_execute_and_query_agree_with_noble() {
    let (file, bases) = load();
    let mut deps = setup();
    let mut expected_total = 0u64;
    let mut expected_valid = 0u64;

    let mut run = |input: &Input, want: bool, id: &str| {
        let res = exec(&mut deps, input.execute_msg()).unwrap_or_else(|e| panic!("{id}: {e}"));
        let data = res.data.as_ref().expect("data");
        let (magic, valid) = decode_reply(data);
        assert_eq!(magic, MAGIC, "{id}");
        assert_eq!(valid, want, "{id}");
        assert_eq!(attr(&res, "valid"), if want { "true" } else { "false" });
        assert_eq!(attr(&res, "param_set"), input.param_set);
        assert_eq!(
            attr(&res, "msg_sha256"),
            hex::encode(Sha256::digest(&input.msg))
        );
        assert_eq!(query_valid(&deps, input).unwrap(), want, "{id} (query)");
        expected_total += 1;
        expected_valid += u64::from(want);
    };

    for (id, input) in &bases {
        run(input, true, id);
    }
    for d in &file.derived {
        run(&apply(&bases[&d.base], d), d.valid, &d.id);
    }

    let s = stats(&deps);
    assert_eq!(s.total.verifications, expected_total);
    assert_eq!(s.total.valid, expected_valid);
    for p in &s.param_sets {
        // 4 valid + 13 derived per set, plus the sibling-family cases aimed at it.
        assert_eq!(p.verifications, 4 + 12 + 1, "{}", p.param_set);
        assert_eq!(p.valid, 4 + 1, "{}", p.param_set);
    }
}
