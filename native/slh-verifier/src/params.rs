//! The SLH-DSA parameter sets this contract accepts, and the verification call
//! for each of them.

use slh_dsa::{ParameterSet as SlhParams, Signature, VerifyingKey};

use crate::error::ContractError;

/// Longest context string FIPS 205 allows (its length is encoded in one byte).
pub const MAX_CONTEXT_LEN: usize = 255;

/// A FIPS 205 parameter set, named the way callers spell it in messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamSet {
    Sha2_128s,
    Sha2_128f,
    Sha2_192s,
    Sha2_192f,
    Sha2_256s,
    Sha2_256f,
    Shake128s,
    Shake128f,
    Shake192s,
    Shake192f,
    Shake256s,
    Shake256f,
}

impl ParamSet {
    /// Every supported set, in the order queries report them.
    pub const ALL: [ParamSet; 12] = [
        ParamSet::Sha2_128s,
        ParamSet::Sha2_128f,
        ParamSet::Sha2_192s,
        ParamSet::Sha2_192f,
        ParamSet::Sha2_256s,
        ParamSet::Sha2_256f,
        ParamSet::Shake128s,
        ParamSet::Shake128f,
        ParamSet::Shake192s,
        ParamSet::Shake192f,
        ParamSet::Shake256s,
        ParamSet::Shake256f,
    ];

    /// The name used in messages, e.g. `"sha2-256s"`.
    pub const fn name(self) -> &'static str {
        match self {
            ParamSet::Sha2_128s => "sha2-128s",
            ParamSet::Sha2_128f => "sha2-128f",
            ParamSet::Sha2_192s => "sha2-192s",
            ParamSet::Sha2_192f => "sha2-192f",
            ParamSet::Sha2_256s => "sha2-256s",
            ParamSet::Sha2_256f => "sha2-256f",
            ParamSet::Shake128s => "shake-128s",
            ParamSet::Shake128f => "shake-128f",
            ParamSet::Shake192s => "shake-192s",
            ParamSet::Shake192f => "shake-192f",
            ParamSet::Shake256s => "shake-256s",
            ParamSet::Shake256f => "shake-256f",
        }
    }

    /// Looks a set up by its exact message name. Matching is case sensitive.
    pub fn from_name(name: &str) -> Option<ParamSet> {
        ParamSet::ALL.into_iter().find(|p| p.name() == name)
    }

    /// Public key length in bytes (FIPS 205, Table 2).
    pub const fn pk_len(self) -> usize {
        2 * self.n()
    }

    /// Signature length in bytes (FIPS 205, Table 2).
    pub const fn sig_len(self) -> usize {
        match self {
            ParamSet::Sha2_128s | ParamSet::Shake128s => 7_856,
            ParamSet::Sha2_128f | ParamSet::Shake128f => 17_088,
            ParamSet::Sha2_192s | ParamSet::Shake192s => 16_224,
            ParamSet::Sha2_192f | ParamSet::Shake192f => 35_664,
            ParamSet::Sha2_256s | ParamSet::Shake256s => 29_792,
            ParamSet::Sha2_256f | ParamSet::Shake256f => 49_856,
        }
    }

    /// Security parameter n in bytes.
    const fn n(self) -> usize {
        match self {
            ParamSet::Sha2_128s
            | ParamSet::Sha2_128f
            | ParamSet::Shake128s
            | ParamSet::Shake128f => 16,
            ParamSet::Sha2_192s
            | ParamSet::Sha2_192f
            | ParamSet::Shake192s
            | ParamSet::Shake192f => 24,
            ParamSet::Sha2_256s
            | ParamSet::Sha2_256f
            | ParamSet::Shake256s
            | ParamSet::Shake256f => 32,
        }
    }
}

/// Resolves a parameter set name or fails with the list of accepted names.
pub fn parse_param_set(name: &str) -> Result<ParamSet, ContractError> {
    ParamSet::from_name(name).ok_or_else(|| ContractError::UnknownParamSet {
        param_set: name.to_string(),
        supported: supported_names().join(", "),
    })
}

/// Names of all supported sets, in query order.
pub fn supported_names() -> Vec<String> {
    ParamSet::ALL.iter().map(|p| p.name().to_string()).collect()
}

/// FIPS 205 SLH-DSA.Verify (Algorithm 24, the pure variant) with context `ctx`.
///
/// The signed message is M' = 0x00 || len(ctx) || ctx || msg. Returns
/// `Ok(false)` for any signature that does not verify. Errors are reserved for
/// input that cannot be a signature for this set at all: a public key or
/// signature of the wrong length, or a context longer than 255 bytes.
pub fn verify(
    param_set: ParamSet,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<bool, ContractError> {
    if pk.len() != param_set.pk_len() {
        return Err(ContractError::PublicKeyLength {
            param_set: param_set.name(),
            expected: param_set.pk_len(),
            got: pk.len(),
        });
    }
    if sig.len() != param_set.sig_len() {
        return Err(ContractError::SignatureLength {
            param_set: param_set.name(),
            expected: param_set.sig_len(),
            got: sig.len(),
        });
    }
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(ContractError::ContextTooLong { got: ctx.len() });
    }

    let valid = match param_set {
        ParamSet::Sha2_128s => verify_with::<slh_dsa::Sha2_128s>(pk, msg, ctx, sig),
        ParamSet::Sha2_128f => verify_with::<slh_dsa::Sha2_128f>(pk, msg, ctx, sig),
        ParamSet::Sha2_192s => verify_with::<slh_dsa::Sha2_192s>(pk, msg, ctx, sig),
        ParamSet::Sha2_192f => verify_with::<slh_dsa::Sha2_192f>(pk, msg, ctx, sig),
        ParamSet::Sha2_256s => verify_with::<slh_dsa::Sha2_256s>(pk, msg, ctx, sig),
        ParamSet::Sha2_256f => verify_with::<slh_dsa::Sha2_256f>(pk, msg, ctx, sig),
        ParamSet::Shake128s => verify_with::<slh_dsa::Shake128s>(pk, msg, ctx, sig),
        ParamSet::Shake128f => verify_with::<slh_dsa::Shake128f>(pk, msg, ctx, sig),
        ParamSet::Shake192s => verify_with::<slh_dsa::Shake192s>(pk, msg, ctx, sig),
        ParamSet::Shake192f => verify_with::<slh_dsa::Shake192f>(pk, msg, ctx, sig),
        ParamSet::Shake256s => verify_with::<slh_dsa::Shake256s>(pk, msg, ctx, sig),
        ParamSet::Shake256f => verify_with::<slh_dsa::Shake256f>(pk, msg, ctx, sig),
    };
    Ok(valid)
}

/// Lengths are checked by the caller, so a parse failure here cannot happen;
/// it is still treated as "not valid" rather than a panic.
fn verify_with<P: SlhParams>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::<P>::try_from(pk) else {
        return false;
    };
    let Ok(sig) = Signature::<P>::try_from(sig) else {
        return false;
    };
    vk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_match_fips_205_table_2() {
        // (name, pk bytes, sig bytes)
        let table = [
            ("sha2-128s", 32, 7_856),
            ("sha2-128f", 32, 17_088),
            ("sha2-192s", 48, 16_224),
            ("sha2-192f", 48, 35_664),
            ("sha2-256s", 64, 29_792),
            ("sha2-256f", 64, 49_856),
            ("shake-128s", 32, 7_856),
            ("shake-128f", 32, 17_088),
            ("shake-192s", 48, 16_224),
            ("shake-192f", 48, 35_664),
            ("shake-256s", 64, 29_792),
            ("shake-256f", 64, 49_856),
        ];
        for (name, pk, sig) in table {
            if let Some(p) = ParamSet::from_name(name) {
                assert_eq!(p.pk_len(), pk, "{name} pk");
                assert_eq!(p.sig_len(), sig, "{name} sig");
            }
        }
    }

    fn crate_accepts<P: SlhParams>(set: ParamSet) {
        let pk = vec![0u8; set.pk_len()];
        let sig = vec![0u8; set.sig_len()];
        assert!(
            VerifyingKey::<P>::try_from(&pk[..]).is_ok(),
            "{}",
            set.name()
        );
        assert!(
            VerifyingKey::<P>::try_from(&pk[1..]).is_err(),
            "{}",
            set.name()
        );
        assert!(Signature::<P>::try_from(&sig[..]).is_ok(), "{}", set.name());
        assert!(
            Signature::<P>::try_from(&sig[1..]).is_err(),
            "{}",
            set.name()
        );
    }

    #[test]
    fn lengths_agree_with_the_crate() {
        for set in ParamSet::ALL {
            match set {
                ParamSet::Sha2_128s => crate_accepts::<slh_dsa::Sha2_128s>(set),
                ParamSet::Sha2_128f => crate_accepts::<slh_dsa::Sha2_128f>(set),
                ParamSet::Sha2_192s => crate_accepts::<slh_dsa::Sha2_192s>(set),
                ParamSet::Sha2_192f => crate_accepts::<slh_dsa::Sha2_192f>(set),
                ParamSet::Sha2_256s => crate_accepts::<slh_dsa::Sha2_256s>(set),
                ParamSet::Sha2_256f => crate_accepts::<slh_dsa::Sha2_256f>(set),
                ParamSet::Shake128s => crate_accepts::<slh_dsa::Shake128s>(set),
                ParamSet::Shake128f => crate_accepts::<slh_dsa::Shake128f>(set),
                ParamSet::Shake192s => crate_accepts::<slh_dsa::Shake192s>(set),
                ParamSet::Shake192f => crate_accepts::<slh_dsa::Shake192f>(set),
                ParamSet::Shake256s => crate_accepts::<slh_dsa::Shake256s>(set),
                ParamSet::Shake256f => crate_accepts::<slh_dsa::Shake256f>(set),
            }
        }
    }

    #[test]
    fn garbage_of_the_right_shape_is_just_invalid() {
        for set in ParamSet::ALL {
            for fill in [0x00u8, 0xff] {
                let pk = vec![fill; set.pk_len()];
                let sig = vec![fill; set.sig_len()];
                assert_eq!(
                    verify(set, &pk, b"", b"", &sig),
                    Ok(false),
                    "{} {fill:#x}",
                    set.name()
                );
                let ctx = [fill; MAX_CONTEXT_LEN];
                assert_eq!(
                    verify(set, &pk, &[fill; 64], &ctx, &sig),
                    Ok(false),
                    "{} {fill:#x}",
                    set.name()
                );
            }
        }
    }

    #[test]
    fn length_checks_come_first() {
        let set = ParamSet::Sha2_128s;
        let pk = [0u8; 32];
        let sig = vec![0u8; set.sig_len()];
        let long_ctx = [0u8; MAX_CONTEXT_LEN + 1];
        assert!(matches!(
            verify(set, &pk[..31], b"", b"", &sig),
            Err(ContractError::PublicKeyLength { .. })
        ));
        assert!(matches!(
            verify(set, &pk, b"", b"", &sig[1..]),
            Err(ContractError::SignatureLength { .. })
        ));
        assert_eq!(
            verify(set, &pk, b"", &long_ctx, &sig),
            Err(ContractError::ContextTooLong { got: 256 })
        );
    }

    #[test]
    fn names_round_trip_and_are_exact() {
        for p in ParamSet::ALL {
            assert_eq!(ParamSet::from_name(p.name()), Some(p));
        }
        assert_eq!(ParamSet::from_name("SHA2-128s"), None);
        assert_eq!(ParamSet::from_name("sha2-128s "), None);
        assert_eq!(ParamSet::from_name("SLH-DSA-SHA2-128s"), None);
        assert_eq!(ParamSet::from_name(""), None);
    }
}
