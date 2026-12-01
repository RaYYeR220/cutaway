//! NIST ACVP SLH-DSA sigVer vectors (FIPS 205). See tests/vectors/README.md.

mod common;

use std::collections::BTreeMap;

use common::*;
use cutaway_slh_verifier::params::{self, ParamSet};
use cutaway_slh_verifier::ContractError;
use serde::Deserialize;
use slh_dsa::{ParameterSet as SlhParams, Signature, VerifyingKey};

const FILE: &str = "acvp-slh-dsa-sigver.json";

#[derive(Deserialize)]
struct File {
    commit: String,
    tests: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    tc_id: u32,
    parameter_set: String,
    #[serde(rename = "param_set")]
    param_set: String,
    signature_interface: String,
    pk: String,
    message: String,
    context: Option<String>,
    signature: String,
    test_passed: bool,
    reason: String,
}

impl Case {
    fn label(&self) -> String {
        format!(
            "tcId {} ({}, {}: {})",
            self.tc_id, self.parameter_set, self.signature_interface, self.reason
        )
    }
}

fn load() -> File {
    let file: File = read_json(FILE);
    assert_eq!(file.commit.len(), 40);
    file
}

/// slh_verify_internal (FIPS 205, Algorithm 20) on an already-encoded message.
fn verify_internal_with<P: SlhParams>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(vk), Ok(sig)) = (
        VerifyingKey::<P>::try_from(pk),
        Signature::<P>::try_from(sig),
    ) else {
        return false;
    };
    vk.slh_verify_internal(msg, &sig).is_ok()
}

fn verify_internal(set: ParamSet, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match set {
        ParamSet::Sha2_128s => verify_internal_with::<slh_dsa::Sha2_128s>(pk, msg, sig),
        ParamSet::Sha2_128f => verify_internal_with::<slh_dsa::Sha2_128f>(pk, msg, sig),
        ParamSet::Sha2_192s => verify_internal_with::<slh_dsa::Sha2_192s>(pk, msg, sig),
        ParamSet::Sha2_192f => verify_internal_with::<slh_dsa::Sha2_192f>(pk, msg, sig),
        ParamSet::Sha2_256s => verify_internal_with::<slh_dsa::Sha2_256s>(pk, msg, sig),
        ParamSet::Sha2_256f => verify_internal_with::<slh_dsa::Sha2_256f>(pk, msg, sig),
        ParamSet::Shake128s => verify_internal_with::<slh_dsa::Shake128s>(pk, msg, sig),
        ParamSet::Shake128f => verify_internal_with::<slh_dsa::Shake128f>(pk, msg, sig),
        ParamSet::Shake192s => verify_internal_with::<slh_dsa::Shake192s>(pk, msg, sig),
        ParamSet::Shake192f => verify_internal_with::<slh_dsa::Shake192f>(pk, msg, sig),
        ParamSet::Shake256s => verify_internal_with::<slh_dsa::Shake256s>(pk, msg, sig),
        ParamSet::Shake256f => verify_internal_with::<slh_dsa::Shake256f>(pk, msg, sig),
    }
}

fn is_length_case(c: &Case) -> bool {
    c.reason.starts_with("invalid signature - too")
}

#[test]
fn subset_has_the_expected_shape() {
    let file = load();
    let mut groups: BTreeMap<(String, String), (usize, usize)> = BTreeMap::new();
    for c in &file.tests {
        let e = groups
            .entry((c.param_set.clone(), c.signature_interface.clone()))
            .or_default();
        e.0 += 1;
        e.1 += usize::from(c.test_passed);
    }
    for set in ["sha2-128s", "sha2-192s", "sha2-256s"] {
        for iface in ["external", "internal"] {
            // Complete ACVP groups: 14 cases, 2 of them valid.
            assert_eq!(
                groups.get(&(set.into(), iface.into())),
                Some(&(14, 2)),
                "{set} {iface}"
            );
        }
    }
    // Every other supported set: one passing external/pure case.
    for set in ParamSet::ALL {
        if !["sha2-128s", "sha2-192s", "sha2-256s"].contains(&set.name()) {
            assert_eq!(
                groups.get(&(set.name().into(), "external".into())),
                Some(&(1, 1)),
                "{}",
                set.name()
            );
        }
    }
    assert_eq!(file.tests.len(), 6 * 14 + 9);
}

/// External (pure) cases: FIPS 205 SLH-DSA.Verify with the ACVP context,
/// through the same function the contract uses, and through the query entry
/// point.
#[test]
fn external_pure_cases() {
    let file = load();
    let deps = setup();
    let mut checked = 0;
    for c in file
        .tests
        .iter()
        .filter(|c| c.signature_interface == "external")
    {
        let input = Input {
            param_set: c.param_set.clone(),
            pk: b64(&c.pk),
            msg: b64(&c.message),
            context: Some(b64(c
                .context
                .as_deref()
                .expect("external cases carry a context"))),
            sig: b64(&c.signature),
        };
        let set = params::parse_param_set(&input.param_set).unwrap();
        let direct = params::verify(set, &input.pk, &input.msg, input.ctx(), &input.sig);
        let via_query = query_valid(&deps, &input);

        if is_length_case(c) {
            // A signature of the wrong length is malformed input: the contract
            // refuses it with an error instead of answering false.
            assert!(!c.test_passed);
            assert!(
                matches!(direct, Err(ContractError::SignatureLength { .. })),
                "{}",
                c.label()
            );
            assert!(
                matches!(via_query, Err(ContractError::SignatureLength { .. })),
                "{}",
                c.label()
            );
        } else {
            assert_eq!(direct, Ok(c.test_passed), "{}", c.label());
            assert_eq!(via_query, Ok(c.test_passed), "{} (query)", c.label());
        }
        checked += 1;
    }
    assert_eq!(checked, 3 * 14 + 9);
}

/// Internal cases: slh_verify_internal, where the message is M' itself.
#[test]
fn internal_cases() {
    let file = load();
    let mut checked = 0;
    for c in file
        .tests
        .iter()
        .filter(|c| c.signature_interface == "internal")
    {
        assert!(c.context.is_none());
        let set = params::parse_param_set(&c.param_set).unwrap();
        let got = verify_internal(set, &b64(&c.pk), &b64(&c.message), &b64(&c.signature));
        assert_eq!(got, c.test_passed, "{}", c.label());
        checked += 1;
    }
    assert_eq!(checked, 3 * 14);
}

/// The pure interface is the internal one on M' = 0x00 || len(ctx) || ctx || M.
/// Checked on the valid external cases, so the context encoding is pinned
/// down independently of the crate's own wrapper.
#[test]
fn pure_equals_internal_on_encoded_message() {
    let file = load();
    for c in file
        .tests
        .iter()
        .filter(|c| c.signature_interface == "external" && c.test_passed)
    {
        let ctx = b64(c.context.as_deref().unwrap());
        let mut m_prime = vec![0u8, u8::try_from(ctx.len()).unwrap()];
        m_prime.extend_from_slice(&ctx);
        m_prime.extend_from_slice(&b64(&c.message));
        let set = params::parse_param_set(&c.param_set).unwrap();
        assert!(
            verify_internal(set, &b64(&c.pk), &m_prime, &b64(&c.signature)),
            "{}",
            c.label()
        );
    }
}
