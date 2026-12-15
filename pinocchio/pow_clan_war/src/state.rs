//! Packed, fixed-size account layouts for `pow_clan_war`.
//! Every account starts with an 8-byte ASCII tag followed by its `#[repr(C, packed)]` body.
use pinocchio::{AccountView, Address};
use pow_kit::{Fail, Res};

pub const CONFIG_TAG: [u8; 8] = *b"POWWAR01";
pub const TIER_TAG: [u8; 8] = *b"POWWTR01";
pub const PLEDGE_TAG: [u8; 8] = *b"POWPLG01";
pub const CONTRIB_TAG: [u8; 8] = *b"POWCNT01";
pub const WAR_TAG: [u8; 8] = *b"POWESC01";
pub const WAR_LEDGER_TAG: [u8; 8] = *b"POWWLG01";
pub const WAR_REPLAY_LOG_TAG: [u8; 8] = *b"POWWRL01";

pub const PLEDGE_FUNDING: u8 = 0;
pub const PLEDGE_READY: u8 = 1;
pub const PLEDGE_MATCHED: u8 = 2;
pub const PLEDGE_REFUNDABLE: u8 = 3;

pub const WAR_ACTIVE: u8 = 0;
pub const WAR_CLAIMABLE: u8 = 1;
pub const WAR_REFUNDABLE: u8 = 2;

pub const OUTCOME_DRAW: u8 = 0;
pub const OUTCOME_CLAN_A: u8 = 1;
pub const OUTCOME_CLAN_B: u8 = 2;

/// Safety trait for packed accounts validated in place.
/// # Safety
/// Must be `#[repr(C, packed)]` and valid for any bit pattern stored after tag validation.
pub unsafe trait Account: Copy {
    const TAG: [u8; 8];
    const TOTAL_LEN: usize = 8 + size_of::<Self>();
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct WarConfig {
    pub admin: [u8; 32],
    pub settlement_authority: [u8; 32],
    pub fee_treasury: [u8; 32],
    pub approved_validator: [u8; 32],
    pub fee_bps: u16,
    pub claim_window_secs: u32,
    pub settlement_window_secs: u32,
    pub paused: u8,
    pub bump: u8,
    pub pending_admin: [u8; 32],
}
const _: () = assert!(size_of::<WarConfig>() == 172);
unsafe impl Account for WarConfig {
    const TAG: [u8; 8] = CONFIG_TAG;
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct WarTier {
    pub tier_id: u16,
    pub mint: [u8; 32],
    pub pot_per_clan: u64,
    pub min_contribution: u64,
    pub fee_bps: u16,
    pub enabled: u8,
    pub bump: u8,
}
const _: () = assert!(size_of::<WarTier>() == 54);
unsafe impl Account for WarTier {
    const TAG: [u8; 8] = TIER_TAG;
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct ClanPledge {
    pub pledge_id: u64,
    pub clan_id: u64,
    pub tier_id: u16,
    pub mint: [u8; 32],
    pub pot_amount: u64,
    pub min_contribution: u64,
    pub funded_amount: u64,
    pub funding_deadline: i64,
    pub war_id: u64,
    pub fee_bps: u16,
    pub contributions_open: u32,
    pub state: u8,
    pub bump: u8,
    pub vault_auth_bump: u8,
    pub creator: [u8; 32],
}
const _: () = assert!(size_of::<ClanPledge>() == 131);
unsafe impl Account for ClanPledge {
    const TAG: [u8; 8] = PLEDGE_TAG;
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct PledgeContribution {
    pub pledge_id: u64,
    pub contributor: [u8; 32],
    pub amount: u64,
    pub bump: u8,
}
const _: () = assert!(size_of::<PledgeContribution>() == 49);
unsafe impl Account for PledgeContribution {
    const TAG: [u8; 8] = CONTRIB_TAG;
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct WarEscrow {
    pub war_id: u64,
    pub pledge_a: u64,
    pub pledge_b: u64,
    pub clan_a: u64,
    pub clan_b: u64,
    pub mint: [u8; 32],
    pub pot_per_clan: u64,
    pub fee_bps: u16,
    pub matched_at: i64,
    pub claim_start: i64,
    pub claim_deadline: i64,
    pub winner_pledge: u64,
    pub claimed_total: u64,
    pub swept_total: u64,
    pub fee_paid: u64,
    pub state: u8,
    pub bump: u8,
    pub vault_auth_bump: u8,
    pub opener: [u8; 32],
}
const _: () = assert!(size_of::<WarEscrow>() == 173);
unsafe impl Account for WarEscrow {
    const TAG: [u8; 8] = WAR_TAG;
}

/// MagicBlock Ephemeral Rollup live Battle Day scorecard & attack hash-chain for a matched war.
/// Delegated to MagicBlock ER during Battle Day for gasless sub-second `RecordWarAttack` writes,
/// then committed & undelegated back to L1 for permissionless `SubmitWarResultFromLedger`.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct WarLedger {
    pub war_id: u64,
    pub clan_a: u64,
    pub clan_b: u64,
    pub settlement_authority: [u8; 32],
    pub opener: [u8; 32],
    pub war_size: u16,
    pub clan_a_stars: u16,
    pub clan_b_stars: u16,
    pub clan_a_destruction_bps: u32,
    pub clan_b_destruction_bps: u32,
    pub attacks_recorded: u32,
    pub last_attack_id: u64,
    pub attacks_chain: [u8; 32],
    pub finalized: u8,
    pub bump: u8,
    // One row per opposing base: defender id, best stars, best destruction.
    pub best: [[[u8; 11]; 50]; 2],
    pub settlement_mode: u8,
}
const _: () = assert!(size_of::<WarLedger>() == 1249);
unsafe impl Account for WarLedger {
    const TAG: [u8; 8] = WAR_LEDGER_TAG;
}

/// Solana L1 verifiable raid replay accumulator for one Clan War (`["war_replay_log", war_id]`).
/// Replay file bytes live permanently in `PublishWarReplayChunk` tx calldata (zero rent per raid);
/// this 129-byte PDA stores only the rolling SHA-256 chain proving every raid matches `WarLedger`.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct WarReplayLog {
    pub war_id: u64,
    pub opener: [u8; 32],
    pub published_chain: [u8; 32],
    pub in_progress_hash: [u8; 32],
    pub in_progress_attack_id: u64,
    pub published_count: u16,
    pub in_progress_index: u16,
    pub in_progress_chunk: u16,
    pub in_progress_count: u16,
    pub bump: u8,
}
const _: () = assert!(size_of::<WarReplayLog>() == 121);
unsafe impl Account for WarReplayLog {
    const TAG: [u8; 8] = WAR_REPLAY_LOG_TAG;
}

/// Validates owner, exact length, and 8-byte tag, returning a mutable in-place reference.
#[inline(always)]
#[allow(clippy::mut_from_ref)]
pub fn open<'a, T: Account>(program: &Address, account: &'a AccountView) -> Res<&'a mut T> {
    if !account.owned_by(program) {
        return Err(Fail::IllegalOwner);
    }
    if account.data_len() != T::TOTAL_LEN {
        return Err(Fail::InvalidAccountData);
    }
    // SAFETY: exact length and owner checked; packed struct has alignment 1.
    unsafe {
        let ptr = account.data_ptr().cast_mut();
        if ptr.cast::<[u8; 8]>().read() != T::TAG {
            return Err(Fail::InvalidAccountData);
        }
        Ok(&mut *ptr.add(8).cast::<T>())
    }
}

/// Tags a freshly allocated account and returns a mutable in-place reference.
#[inline(always)]
#[allow(clippy::mut_from_ref)]
pub fn fresh<'a, T: Account>(program: &Address, account: &'a AccountView) -> Res<&'a mut T> {
    if !account.owned_by(program) || account.data_len() != T::TOTAL_LEN {
        return Err(Fail::InvalidAccountData);
    }
    // SAFETY: freshly allocated, exact length, owned by `program`.
    unsafe {
        let ptr = account.data_ptr().cast_mut();
        ptr.cast::<[u8; 8]>().write(T::TAG);
        Ok(&mut *ptr.add(8).cast::<T>())
    }
}
