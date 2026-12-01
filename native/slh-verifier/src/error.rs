use cosmwasm_std::StdError;
use thiserror::Error;

/// Errors are only for input that is malformed. A signature that simply does
/// not verify is a normal result (`valid = false`), never an error.
#[derive(Error, Debug, PartialEq)]
pub enum ContractError {
    #[error("{0}")]
    Std(#[from] StdError),

    #[error("unknown parameter set \"{param_set}\"; supported: {supported}")]
    UnknownParamSet {
        param_set: String,
        supported: String,
    },

    #[error("public key for {param_set} must be {expected} bytes, got {got}")]
    PublicKeyLength {
        param_set: &'static str,
        expected: usize,
        got: usize,
    },

    #[error("signature for {param_set} must be {expected} bytes, got {got}")]
    SignatureLength {
        param_set: &'static str,
        expected: usize,
        got: usize,
    },

    #[error("context must be at most 255 bytes, got {got}")]
    ContextTooLong { got: usize },

    #[error("this contract does not accept funds")]
    FundsNotAccepted,
}
