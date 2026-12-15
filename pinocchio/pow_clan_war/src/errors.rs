//! Custom error codes (`7500..`) for `pow_clan_war`.
use pow_kit::Fail;

#[derive(Clone, Copy)]
#[repr(u32)]
pub enum WarError {
    /// Protocol is paused
    ProtocolPaused = 7500,
    /// Platform fee bps exceeds maximum (1000 = 10%)
    InvalidFeeBps = 7501,
    /// Claim or settlement window is out of allowed bounds
    InvalidWindow = 7502,
    /// Amount must be positive and within allowed bounds
    InvalidAmount = 7503,
    /// Invalid clan id (must be non-zero and distinct)
    InvalidClan = 7504,
    /// War tier is disabled
    TierDisabled = 7505,
    /// Pledge is not in the required state
    InvalidPledgeState = 7506,
    /// Pledge funding deadline has passed
    FundingDeadlinePassed = 7507,
    /// Pledge funding deadline has not yet passed
    FundingDeadlineOpen = 7508,
    /// Contribution is below the tier minimum
    BelowMinContribution = 7509,
    /// Contribution exceeds the remaining clan pot
    Overfunded = 7510,
    /// Matched pledges must share the same mint, pot amount, and fee bps
    PledgeMismatch = 7511,
    /// War escrow is not in the required state
    InvalidWarState = 7512,
    /// Settlement window has expired; war can only be refunded
    SettlementExpired = 7513,
    /// Settlement window is still open
    SettlementOpen = 7514,
    /// Claim window has not opened yet
    ClaimWindowNotOpen = 7515,
    /// Claim window has expired
    ClaimExpired = 7516,
    /// Claim window is still open
    ClaimWindowOpen = 7517,
    /// Open contribution records remain
    ContributionsOpen = 7518,
    /// Vault still holds tokens
    VaultNotEmpty = 7519,
    /// Arithmetic overflow or underflow
    MathOverflow = 7520,
    /// Unauthorized signer
    Unauthorized = 7521,
    /// Invalid authority pubkey
    InvalidAuthority = 7522,
    /// Invalid SPL token mint
    InvalidMint = 7523,
    /// Invalid vault account
    InvalidVault = 7524,
    /// Invalid treasury token account
    InvalidTreasury = 7525,
    /// Pledge funding deadline exceeds maximum allowed window (7 days)
    FundingWindowTooLong = 7526,
    /// War ledger account is missing, mismatched, or not finalized
    InvalidWarLedger = 7527,
    /// War ledger is already finalized and cannot record more attacks
    LedgerAlreadyFinalized = 7528,
    /// Delegation validator does not match config.approved_validator
    ValidatorNotApproved = 7529,
    /// War attack payload is invalid or out of sequence
    InvalidAttackData = 7530,
    /// Pledge ID must be non-zero
    InvalidPledgeId = 7531,
    /// All raid replay records must be published on L1 matching WarLedger.attacks_chain before settlement
    ReplaysNotPublished = 7532,
    /// Replay attack index or chunk index arrived out of sequence
    ReplayOutOfOrder = 7533,
    /// Replay chunk exceeds 800-byte canonical chunk limit
    ReplayChunkTooLarge = 7534,
}

pub use WarError::*;

impl From<WarError> for Fail {
    #[inline(always)]
    fn from(e: WarError) -> Self {
        Fail::custom(e as u32)
    }
}
