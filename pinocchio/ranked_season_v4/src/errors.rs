//! Error codes (6000..). The IDL lists the same codes and texts.

use super::*;

#[derive(Clone, Copy)]
#[repr(u32)]
pub enum RankedError {
    /// Unauthorized
    Unauthorized = 6000,
    /// Invalid authority
    InvalidAuthority = 6001,
    /// Invalid upgradeable program data account
    InvalidProgramData = 6002,
    /// Invalid season vault
    InvalidVault = 6003,
    /// Protocol is paused
    ProtocolPaused = 6004,
    /// Invalid season state
    InvalidSeasonState = 6005,
    /// Invalid amount
    InvalidAmount = 6006,
    /// Invalid basis points
    InvalidBasisPoints = 6007,
    /// Team fee must be between 0% and 10%
    InvalidTeamFee = 6008,
    /// Invalid season population
    InvalidPopulation = 6009,
    /// Invalid season timeline
    InvalidTimeline = 6010,
    /// Registration is closed
    RegistrationClosed = 6011,
    /// Season has reached its player cap
    SeasonFull = 6012,
    /// Invalid base snapshot
    InvalidBaseSnapshot = 6013,
    /// Season has not started
    SeasonNotStarted = 6014,
    /// Minimum player count has not been reached
    MinimumPlayersNotReached = 6015,
    /// Minimum player count was reached
    MinimumPlayersReached = 6016,
    /// Season is still active
    SeasonStillActive = 6017,
    /// Season has ended
    SeasonEnded = 6018,
    /// Season is cancelled
    SeasonCancelled = 6019,
    /// Reward has already been allocated
    RewardAlreadyAllocated = 6020,
    /// Reward pool would be exceeded
    RewardPoolExceeded = 6021,
    /// Rewards are not fully allocated
    RewardsNotFullyAllocated = 6022,
    /// The leaderboard has no eligible reward recipients
    NoRewardRecipients = 6023,
    /// Leaderboard rewards have already been finalized
    RewardsAlreadyFinalized = 6024,
    /// The supplied player is not the next canonical leaderboard recipient
    InvalidRewardRecipient = 6025,
    /// Season vault is insolvent
    VaultInsolvent = 6026,
    /// Claim window has expired
    ClaimExpired = 6027,
    /// Claim window is still open
    ClaimWindowOpen = 6028,
    /// Player is already terminal
    AlreadyTerminal = 6029,
    /// Team fee was already withdrawn
    AlreadyWithdrawn = 6030,
    /// Player is eliminated
    PlayerEliminated = 6031,
    /// An attack reservation is already active
    ReservationAlreadyActive = 6032,
    /// Ranked attack limit reached
    AttackLimitReached = 6033,
    /// A player cannot attack themselves
    CannotAttackSelf = 6034,
    /// Replay detected
    ReplayDetected = 6035,
    /// Invalid attack reservation
    InvalidReservation = 6036,
    /// Attack reservation expired
    ReservationExpired = 6037,
    /// Attack reservation is still active
    ReservationStillActive = 6038,
    /// The defender has an active post-attack shield
    DefenderShielded = 6039,
    /// This player pair is still inside its attack cooldown
    PairCooldownActive = 6040,
    /// Attestation expired
    AttestationExpired = 6041,
    /// Invalid backend battle attestation
    InvalidAttestation = 6042,
    /// Invalid battle result
    InvalidBattleResult = 6043,
    /// Matched bases are outside the allowed strength tolerance
    MatchOutsideTolerance = 6044,
    /// Account belongs to a different season
    WrongSeason = 6045,
    /// Arithmetic overflow or underflow
    MathOverflow = 6046,
    /// The delegation validator is not approved
    ValidatorNotApproved = 6047,
    /// Claim window has not opened yet
    ClaimWindowNotOpen = 6048,
    /// Nothing to claim
    NothingToClaim = 6049,
    /// Invalid treasury token account
    InvalidTreasury = 6051,
    /// Vault is not empty
    VaultNotEmpty = 6062,
    /// Wallet already entered this season
    AlreadyEntered = 6063,
    /// The defender is locked by another attacker's live reservation
    DefenderLocked = 6064,
    /// Re-buy requires an eliminated player (zero HP)
    NotEliminated = 6065,
    /// The player has used all of their re-buys
    RebuyLimitReached = 6066,
    /// A ranked player does not sort strictly after the previously ranked one
    RankOrderViolation = 6067,
    /// The player did not meet the qualifying attack count and cannot be ranked
    NotQualified = 6068,
    /// The player was already ranked or marked unqualified
    AlreadyProcessed = 6069,
    /// Too many players in one ranking batch
    BatchTooLarge = 6070,
    /// The player qualified with published replays: only the upgrade authority can disqualify them
    PlayerQualified = 6071,
    /// The batch's expected qualified count does not match the season (batches must land in order)
    RankBatchOutOfOrder = 6072,
    /// Every player must be ranked or marked unqualified before claims open
    RankingIncomplete = 6073,
    /// Replay chunks must be published in order: the next battle index, then each chunk in turn
    ReplayOutOfOrder = 6074,
    /// A replay chunk carries more than 800 bytes
    ReplayChunkTooLarge = 6075,
    /// The player's replays are not all published, or do not match the battles that were paid
    ReplaysUnpublished = 6076,
    /// The battle's defender layout hash is not the defense layout the defender committed
    DefenseLayoutMismatch = 6077,
    /// The defender's committed defense layout is not the one the attacker expected
    DefenderLayoutChanged = 6078,
    /// The defense layout voucher is missing, expired, or not the battle signer's for this wallet and layout
    InvalidDefenseVoucher = 6079,
    /// Base layout is locked once ranked gameplay starts
    DefenseLayoutLocked = 6080,
}

pub use RankedError::*;

impl From<RankedError> for Fail {
    #[inline(always)]
    fn from(error: RankedError) -> Self {
        Fail::custom(error as u32)
    }
}
