//! Storage: two counters per parameter set, nothing else.
//!
//! Each set has one key, `stats:<name>`, holding 16 bytes: the number of
//! executed verifications and the number that were valid, both u64 big endian.
//! Reads go through the fixed list of supported sets, so no storage iteration
//! is needed.

use cosmwasm_std::{StdError, StdResult, Storage};

use crate::msg::Counters;
use crate::params::ParamSet;

const PREFIX: &[u8] = b"stats:";

fn key(param_set: ParamSet) -> Vec<u8> {
    [PREFIX, param_set.name().as_bytes()].concat()
}

pub fn load(storage: &dyn Storage, param_set: ParamSet) -> StdResult<Counters> {
    match storage.get(&key(param_set)) {
        None => Ok(Counters::default()),
        Some(raw) => {
            let raw: [u8; 16] = raw
                .as_slice()
                .try_into()
                .map_err(|_| StdError::generic_err("corrupt counters"))?;
            let mut verifications = [0u8; 8];
            let mut valid = [0u8; 8];
            verifications.copy_from_slice(&raw[..8]);
            valid.copy_from_slice(&raw[8..]);
            Ok(Counters {
                verifications: u64::from_be_bytes(verifications),
                valid: u64::from_be_bytes(valid),
            })
        }
    }
}

/// Adds one verification (and one valid, if `valid`) to the set's counters.
/// Counters saturate instead of wrapping.
pub fn record(storage: &mut dyn Storage, param_set: ParamSet, valid: bool) -> StdResult<Counters> {
    let mut c = load(storage, param_set)?;
    c.verifications = c.verifications.saturating_add(1);
    if valid {
        c.valid = c.valid.saturating_add(1);
    }
    let mut raw = [0u8; 16];
    raw[..8].copy_from_slice(&c.verifications.to_be_bytes());
    raw[8..].copy_from_slice(&c.valid.to_be_bytes());
    storage.set(&key(param_set), &raw);
    Ok(c)
}
