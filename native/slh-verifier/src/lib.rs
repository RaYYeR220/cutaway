//! Cutaway SLH-DSA verifier.
//!
//! A CosmWasm contract that checks FIPS 205 SLH-DSA signatures (pure
//! SLH-DSA.Verify with an optional context string). It has no owner and no
//! configuration; it only counts how many verifications it has run.
//!
//! Solidity contracts reach it through QoreChain's cross-VM bridge. Every
//! executed verification answers with 64 bytes, `abi.encode(bytes32 MAGIC,
//! bool valid)`, so the EVM side can decode the reply without parsing JSON.

pub mod contract;
pub mod error;
pub mod msg;
pub mod params;
mod state;

pub use crate::contract::{encode_reply, MAGIC, MAGIC_PREIMAGE, REPLY_LEN};
pub use crate::error::ContractError;
pub use crate::params::{ParamSet, MAX_CONTEXT_LEN};
