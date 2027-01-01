//! Bitcoin margin pledges and integer portfolio transitions for SeqDEX perpetuals.

pub mod btc_vault;
pub mod cross_pair;
pub mod oracle_f3;
pub mod waterfall;

pub use btc_vault::*;
pub use cross_pair::*;
pub use oracle_f3::*;
pub use waterfall::*;

/// Errors returned by the perpetuals builders and verifiers.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PerpError {
    /// An intermediate or result cannot be represented.
    #[error("arithmetic overflow")]
    Overflow,
    /// An input violates a protocol bound.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// Malformed registered pledge bytes.
    #[error("invalid pledge encoding")]
    Encoding,
    /// The proposed spend differs from the certified seizure.
    #[error("uncertified liquidation")]
    Uncertified,
    /// The proposed state differs from the authorized fills.
    #[error("invalid portfolio transition")]
    Transition,
    /// Fees are insufficient or exceed the available settlement balance.
    #[error("invalid settlement fee")]
    Fee,
}

const LIMIT: u64 = 10_000_000_000_000_000;
const SATS: u128 = 100_000_000;

fn price(value: u64) -> Result<(), PerpError> {
    if (1..=LIMIT).contains(&value) {
        Ok(())
    } else {
        Err(PerpError::Invalid("price"))
    }
}

fn settlement_scale(scale: u64) -> Result<u128, PerpError> {
    match scale {
        1 | 100 => Ok(scale.into()),
        _ => Err(PerpError::Invalid("settlement scale")),
    }
}

#[cfg(test)]
mod tests;
