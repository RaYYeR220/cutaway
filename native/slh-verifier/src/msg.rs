use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::Binary;

// Messages reject unknown fields, so a misspelled `context` is an error
// instead of a silent "no context".

/// The contract has no configuration, owner or admin.
#[cw_serde]
#[serde(deny_unknown_fields)]
pub struct InstantiateMsg {}

#[cw_serde]
#[serde(deny_unknown_fields)]
pub enum ExecuteMsg {
    /// Verify one SLH-DSA signature and count the result.
    ///
    /// `Response.data` is always 64 bytes, `abi.encode(bytes32 MAGIC, bool valid)`.
    /// A signature that does not verify returns `valid = false`; only malformed
    /// input (unknown set, wrong key or signature length, context over 255
    /// bytes) makes the call fail.
    Verify {
        /// One of the names in `Info.supported_param_sets`, e.g. `"sha2-256s"`.
        param_set: String,
        /// Public key (PK.seed || PK.root), base64.
        pk: Binary,
        /// The message exactly as signed, base64. May be empty.
        msg: Binary,
        /// The signature, base64.
        sig: Binary,
        /// FIPS 205 context string, base64, at most 255 bytes. Omitted means empty.
        context: Option<Binary>,
    },
}

#[cw_serde]
#[serde(deny_unknown_fields)]
#[derive(QueryResponses)]
pub enum QueryMsg {
    /// Same check as `ExecuteMsg::Verify`, free and without touching the counters.
    #[returns(VerifyResponse)]
    Verify {
        param_set: String,
        pk: Binary,
        msg: Binary,
        sig: Binary,
        context: Option<Binary>,
    },
    /// Verification counters, per parameter set and in total.
    #[returns(StatsResponse)]
    Stats {},
    /// Reply magic, supported parameter sets and contract version.
    #[returns(InfoResponse)]
    Info {},
}

#[cw_serde]
pub struct VerifyResponse {
    pub valid: bool,
}

#[cw_serde]
pub struct StatsResponse {
    /// Sum over all parameter sets.
    pub total: Counters,
    /// One entry per supported parameter set, in `Info.supported_param_sets` order.
    pub param_sets: Vec<ParamSetStats>,
}

#[cw_serde]
#[derive(Default, Copy)]
pub struct Counters {
    /// Executed verifications (queries are not counted).
    pub verifications: u64,
    /// How many of them returned `valid = true`.
    pub valid: u64,
}

#[cw_serde]
pub struct ParamSetStats {
    pub param_set: String,
    pub verifications: u64,
    pub valid: u64,
}

#[cw_serde]
pub struct InfoResponse {
    /// Lowercase hex of the 32-byte MAGIC, sha256("cutaway.slh-verifier.v1").
    pub magic: String,
    pub supported_param_sets: Vec<String>,
    /// Crate version of this contract.
    pub version: String,
}
