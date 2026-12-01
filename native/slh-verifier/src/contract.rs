use cosmwasm_std::{
    entry_point, to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response,
};
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::{
    Counters, ExecuteMsg, InfoResponse, InstantiateMsg, ParamSetStats, QueryMsg, StatsResponse,
    VerifyResponse,
};
use crate::params::{self, ParamSet};
use crate::state;

/// Preimage of [`MAGIC`].
pub const MAGIC_PREIMAGE: &str = "cutaway.slh-verifier.v1";

/// sha256("cutaway.slh-verifier.v1"). The first word of every reply, so an EVM
/// caller can tell this verifier's answer apart from any other bytes.
pub const MAGIC: [u8; 32] = [
    0x2f, 0xaf, 0x0e, 0x45, 0x6c, 0xfe, 0xa1, 0xd3, 0x13, 0xd5, 0x33, 0x83, 0x29, 0x1f, 0x07, 0x94,
    0xc9, 0x8c, 0xd4, 0x5e, 0x34, 0x78, 0x3e, 0x43, 0x6e, 0x55, 0x1d, 0xcb, 0xdb, 0x1f, 0xea, 0x98,
];

/// Length of `Response.data` for `ExecuteMsg::Verify`.
pub const REPLY_LEN: usize = 64;

/// `abi.encode(bytes32 MAGIC, bool valid)`: MAGIC, then a 32-byte word that is
/// 0 or 1.
pub fn encode_reply(valid: bool) -> [u8; REPLY_LEN] {
    let mut out = [0u8; REPLY_LEN];
    out[..32].copy_from_slice(&MAGIC);
    out[REPLY_LEN - 1] = u8::from(valid);
    out
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    _deps: DepsMut,
    _env: Env,
    info: MessageInfo,
    _msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    refuse_funds(&info)?;
    Ok(Response::new().add_attribute("action", "instantiate"))
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(
    deps: DepsMut,
    _env: Env,
    info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, ContractError> {
    refuse_funds(&info)?;
    match msg {
        ExecuteMsg::Verify {
            param_set,
            pk,
            msg,
            sig,
            context,
        } => {
            let set = params::parse_param_set(&param_set)?;
            let ctx = context.unwrap_or_default();
            let valid = params::verify(set, &pk, &msg, &ctx, &sig)?;
            state::record(deps.storage, set, valid)?;

            Ok(Response::new()
                .set_data(encode_reply(valid))
                .add_attribute("action", "verify")
                .add_attribute("param_set", set.name())
                .add_attribute("valid", if valid { "true" } else { "false" })
                .add_attribute("msg_sha256", hex::encode(Sha256::digest(msg.as_slice()))))
        }
    }
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, _env: Env, msg: QueryMsg) -> Result<Binary, ContractError> {
    let bin = match msg {
        QueryMsg::Verify {
            param_set,
            pk,
            msg,
            sig,
            context,
        } => {
            let set = params::parse_param_set(&param_set)?;
            let ctx = context.unwrap_or_default();
            let valid = params::verify(set, &pk, &msg, &ctx, &sig)?;
            to_json_binary(&VerifyResponse { valid })?
        }
        QueryMsg::Stats {} => to_json_binary(&stats(deps)?)?,
        QueryMsg::Info {} => to_json_binary(&InfoResponse {
            magic: hex::encode(MAGIC),
            supported_param_sets: params::supported_names(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        })?,
    };
    Ok(bin)
}

fn stats(deps: Deps) -> Result<StatsResponse, ContractError> {
    let mut total = Counters::default();
    let mut param_sets = Vec::with_capacity(ParamSet::ALL.len());
    for set in ParamSet::ALL {
        let c = state::load(deps.storage, set)?;
        total.verifications = total.verifications.saturating_add(c.verifications);
        total.valid = total.valid.saturating_add(c.valid);
        param_sets.push(ParamSetStats {
            param_set: set.name().to_string(),
            verifications: c.verifications,
            valid: c.valid,
        });
    }
    Ok(StatsResponse { total, param_sets })
}

/// Funds sent here could never be withdrawn (there is no owner), so refuse them.
fn refuse_funds(info: &MessageInfo) -> Result<(), ContractError> {
    if info.funds.is_empty() {
        Ok(())
    } else {
        Err(ContractError::FundsNotAccepted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_is_sha256_of_its_preimage() {
        let digest = Sha256::digest(MAGIC_PREIMAGE.as_bytes());
        assert_eq!(digest.as_slice(), &MAGIC);
    }

    #[test]
    fn reply_is_abi_encoded_bytes32_bool() {
        let yes = encode_reply(true);
        let no = encode_reply(false);
        assert_eq!(&yes[..32], &MAGIC);
        assert_eq!(&no[..32], &MAGIC);
        assert!(yes[32..63].iter().all(|b| *b == 0));
        assert!(no[32..].iter().all(|b| *b == 0));
        assert_eq!(yes[63], 1);
    }
}
