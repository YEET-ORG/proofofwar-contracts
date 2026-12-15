//! Handlers. `Rules` (see `router`) has checked account count, signer, writability, owners, fixed programs,
//! the singleton PDAs and the argument length before a handler runs; each checks the rest.
use super::*;
use crate::economy::EconError;

mod admin;
mod battle;
mod entry;
mod payout;
mod ranking;
mod replay;
mod rollup;
mod season;

pub use admin::*;
pub use battle::*;
pub use entry::*;
pub use payout::*;
pub use ranking::*;
pub use replay::*;
pub use rollup::*;
pub use season::*;

/// Program error of a failed economy computation.
#[inline(never)]
fn econ_error(error: EconError) -> Fail {
    match error {
        EconError::Insolvent => VaultInsolvent,
        EconError::InvalidConfig | EconError::InvalidRank => InvalidAmount,
        EconError::Overflow => MathOverflow,
    }
    .into()
}
