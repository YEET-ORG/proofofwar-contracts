//! Account layouts. Every account is an 8-byte tag (`sha256("account:<name>")[..8]`) and then a packed
//! struct that equals the rest of its bytes, so handlers work on the account in place.
use super::*;
use crate::economy::{bts2, EconError, EconomyConfig, RankKey, ScoreStats};
use core::mem::offset_of;

/// Type behind an account.
///
/// # Safety
/// `#[repr(C, packed)]` and `LEN` bytes; `SPEC` limits every field whose type does not allow all values.
pub unsafe trait Account: Copy {
    const TAG: [u8; 8];
    const SPEC: u64;
}
/// `len` in the low 16 bits, then 12 bits for each limited byte: offset and highest value.
const fn spec<T>(limits: &[(usize, u8)]) -> u64 {
    let (mut bits, mut i) = (size_of::<T>() as u64, 0);
    assert!(limits.len() <= 4);
    while i < limits.len() {
        let (offset, max) = limits[i];
        assert!(offset < 512 && max < 8);
        bits |= (offset as u64 | (max as u64) << 9) << (16 + 12 * i);
        i += 1;
    }
    bits
}

/// The account's struct: length, tag and limited fields are checked, the owner is not (`Rules` does).
/// Trailing bytes are ignored.
///
/// The reference aliases the account. A handler may hold references to two accounts of one type only
/// when their addresses differ, and none across a cross-program call that can write the account.
#[inline(always)]
#[allow(clippy::mut_from_ref)]
pub fn open<T: Account>(account: &AccountView) -> Res<&mut T> {
    open_opt(account).ok_or(Fail::InvalidAccountData)
}
#[inline(never)]
#[allow(clippy::mut_from_ref)]
fn open_opt<T: Account>(account: &AccountView) -> Option<&mut T> {
    // SAFETY: the bytes are the account's data; `check` accepted them as a `T` (alignment 1).
    unsafe {
        let data = account.data_ptr().cast_mut();
        check(data, account.data_len(), T::TAG, T::SPEC).then(|| &mut *data.add(8).cast())
    }
}
/// # Safety
/// `data` must be valid for reading `len` bytes.
#[inline(never)]
unsafe fn check(data: *const u8, len: usize, tag: [u8; 8], spec: u64) -> bool {
    if len < 8 + (spec & 0xffff) as usize || data.cast::<[u8; 8]>().read() != tag {
        return false;
    }
    let mut limits = spec >> 16;
    while limits != 0 {
        if *data.add(8 + (limits & 511) as usize) as u64 > limits >> 9 & 7 {
            return false;
        }
        limits >>= 12;
    }
    true
}
/// Tags a newly allocated (zeroed) account; every struct is valid when zeroed.
#[inline(always)]
#[allow(clippy::mut_from_ref)]
pub fn fresh<T: Account>(account: &AccountView) -> Res<&mut T> {
    if account.data_len() < 8 + size_of::<T>() {
        return Err(Fail::InvalidAccountData);
    }
    // SAFETY: long enough, and the tag makes it a `T`.
    unsafe {
        account
            .data_ptr()
            .cast_mut()
            .cast::<[u8; 8]>()
            .write(T::TAG)
    };
    open(account)
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct GlobalConfig {
    pub upgrade_authority: [u8; 32],
    pub season_admin: [u8; 32],
    pub treasury_authority: [u8; 32],
    pub battle_signer: [u8; 32],
    pub skr_mint: [u8; 32],
    pub paused: bool,
    pub bump: u8,
    pub approved_validator: [u8; 32],
}
impl GlobalConfig {
    /// Body size in bytes, excluding the 8-byte tag.
    pub const LEN: usize = 194;
    pub const TOTAL_LEN: usize = 8 + Self::LEN;
}
const _: () = assert!(size_of::<GlobalConfig>() == GlobalConfig::LEN);
// SAFETY: packed, and every other field accepts all values.
unsafe impl Account for GlobalConfig {
    const TAG: [u8; 8] = [149, 8, 156, 202, 160, 252, 176, 217];
    const SPEC: u64 = spec::<GlobalConfig>(&[(offset_of!(GlobalConfig, paused), 1)]);
}

/// `Option<RankKey>` that always takes its `Some` size, so every later field keeps its offset.
#[repr(C, packed)]
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct LastRanked {
    pub some: bool,
    /// Zero when `some` is false.
    pub key: RankKey,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct SeasonConfig {
    pub global: [u8; 32],
    pub season_id: u64,
    pub skr_mint: [u8; 32],
    pub team_treasury: [u8; 32],
    pub vault: [u8; 32],
    pub state: SeasonState,
    pub config_hash: [u8; 32],
    pub economy: EconomyConfig,
    pub min_players: u32,
    pub max_players: u32,
    pub registration_start: i64,
    pub registration_end: i64,
    pub gameplay_start: i64,
    pub gameplay_end: i64,
    pub player_count: u32,
    pub total_hp_created: u64,
    pub gross_pool: u64,
    pub direct_fees_paid: u64,
    pub processed_count: u32,
    pub qualified_count: u32,
    pub last_ranked: LastRanked,
    pub pool_fee: u64,
    pub surplus_paid: u64,
    pub claim_start: i64,
    pub claim_deadline: i64,
    pub claimed_total: u64,
    pub swept_total: u64,
    pub cancelled: bool,
    pub bump: u8,
    pub vault_authority_bump: u8,
    /// Ranking generation, starts at 1. A player is processed iff `processed_epoch == ranking_epoch`;
    /// `reset_ranking` bumps it, which un-processes everyone in one transaction.
    pub ranking_epoch: u8,
}
impl SeasonConfig {
    /// Body size in bytes, excluding the 8-byte tag.
    pub const LEN: usize = 489;
    pub const TOTAL_LEN: usize = 8 + Self::LEN;

    /// Emergency-cancelled from `Active` or `Ending`, with players not yet counted back from the rollup:
    /// refunds are open and their deadline has not started (see `emergency_cancel_season`).
    pub fn awaits_returns(&self) -> bool {
        self.cancelled && self.state == SeasonState::Claimable && self.claim_deadline == NO_DEADLINE
    }
}
/// `SeasonConfig.claim_deadline` while it has not started.
pub const NO_DEADLINE: i64 = i64::MAX;
const _: () = assert!(size_of::<SeasonConfig>() == SeasonConfig::LEN);
// SAFETY: packed, and every other field accepts all values.
unsafe impl Account for SeasonConfig {
    const TAG: [u8; 8] = [199, 22, 167, 203, 199, 231, 215, 137];
    const SPEC: u64 = spec::<SeasonConfig>(&[
        (offset_of!(SeasonConfig, state), 5),
        (offset_of!(SeasonConfig, last_ranked), 1),
        (offset_of!(SeasonConfig, cancelled), 1),
    ]);
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct SeasonRuntime {
    pub season: [u8; 32],
    pub season_id: u64,
    pub config_hash: [u8; 32],
    pub season_admin: [u8; 32],
    pub battle_signer: [u8; 32],
    pub gameplay_start: i64,
    pub gameplay_end: i64,
    pub paused: bool,
    pub economy: EconomyConfig,
    pub bump: u8,
}
impl SeasonRuntime {
    /// Body size in bytes, excluding the 8-byte tag.
    pub const LEN: usize = 269;
    pub const TOTAL_LEN: usize = 8 + Self::LEN;
}
const _: () = assert!(size_of::<SeasonRuntime>() == SeasonRuntime::LEN);
// SAFETY: packed, and every other field accepts all values.
unsafe impl Account for SeasonRuntime {
    const TAG: [u8; 8] = [19, 136, 212, 133, 104, 81, 195, 106];
    const SPEC: u64 = spec::<SeasonRuntime>(&[(offset_of!(SeasonRuntime, paused), 1)]);
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct PlayerSeason {
    pub season: [u8; 32],
    pub wallet: [u8; 32],
    pub current_hp: u64,
    pub loot: u64,
    pub loot_score: u64,
    pub defended: u64,
    pub life_hp_lost: u64,
    pub forgiven_lives: u8,
    pub rebuys: u8,
    pub attacks_done: u16,
    pub three_star_count: u16,
    pub destruction_sum_bps: u64,
    pub score_reached_at: i64,
    pub zero_hold_day: u32,
    pub zero_holds_in_day: u8,
    pub shield_until: i64,
    pub locked_by: [u8; 32],
    pub locked_until: i64,
    pub reservation_active: bool,
    pub reservation_id: u64,
    pub reserved_defender: [u8; 32],
    pub reservation_expires_at: i64,
    pub last_battle_id: u64,
    pub last_attestation_nonce: u64,
    pub base_strength_score: u64,
    /// The committed defense layout (spec §6.1; was `base_snapshot_hash`, same bytes at the same
    /// offset). `complete_battle` requires a battle's attestation to carry exactly this hash.
    pub defense_layout_hash: [u8; 32],
    /// Ranking epoch in which this player was processed; 0 = never. Processed iff it equals
    /// `SeasonConfig::ranking_epoch`. `rank` is only meaningful while processed in the current epoch
    /// (claim must check this).
    pub processed_epoch: u8,
    pub rank: u32,
    pub claimed: bool,
    pub expired_swept: bool,
    pub bump: u8,
    /// Reservations made, never refunded. `attacks_done` counts completed battles only; this one
    /// bounds how often a wallet can lock bases, so reserve/clear loops burn the allowance.
    pub attacks_used: u16,
    /// Running hash of every completed battle's replay hash, paid result and defender layout hash, in
    /// battle order (`replay_chain_step`). Starts at 32 zero bytes; `ReplayLog::published_chain` must
    /// equal it for the player to be ranked or to claim.
    pub battle_chain: [u8; 32],
}
impl PlayerSeason {
    /// Body size in bytes, excluding the 8-byte tag.
    pub const LEN: usize = 326;
    pub const TOTAL_LEN: usize = 8 + Self::LEN;

    /// Whether this player may leave the ER before `gameplay_end`: eliminated (0 HP), not locked by an
    /// attacker (`locked_until` already past, matching `rebuy`'s inclusive lock) and holding no
    /// reservation. Anyone else would escape defence while keeping a ladder score.
    pub fn may_leave_er_mid_season(&self, now: i64) -> bool {
        self.current_hp == 0 && self.locked_until < now && !self.reservation_active
    }

    pub fn clear_reservation(&mut self) {
        self.reservation_active = false;
        self.reservation_id = 0;
        self.reserved_defender = [0; 32];
        self.reservation_expires_at = 0;
    }

    /// Frees this base if `attacker` holds its lock.
    pub fn release_lock(&mut self, attacker: &[u8; 32]) {
        if same(&self.locked_by, attacker) {
            self.locked_by = [0; 32];
            self.locked_until = 0;
        }
    }

    /// Claimed or swept.
    pub fn is_terminal(&self) -> bool {
        self.claimed | self.expired_swept
    }

    /// Ranking key for this player under `cfg`; `bts2` is the 2x-scaled score.
    pub fn rank_key(&self, cfg: &EconomyConfig) -> Result<RankKey, EconError> {
        Ok(RankKey {
            bts2: bts2(
                cfg,
                &ScoreStats {
                    loot_score: self.loot_score,
                    defended: self.defended,
                    life_hp_lost: self.life_hp_lost,
                    forgiven_lives: self.forgiven_lives,
                },
            )?,
            loot_score: self.loot_score,
            three_star_count: self.three_star_count,
            destruction_sum_bps: self.destruction_sum_bps,
            attacks_done: self.attacks_done,
            score_reached_at: self.score_reached_at,
            wallet: self.wallet,
        })
    }
}
const _: () = assert!(size_of::<PlayerSeason>() == PlayerSeason::LEN);
// SAFETY: packed, and every other field accepts all values.
unsafe impl Account for PlayerSeason {
    const TAG: [u8; 8] = [68, 57, 25, 225, 213, 231, 102, 249];
    const SPEC: u64 = spec::<PlayerSeason>(&[
        (offset_of!(PlayerSeason, reservation_active), 1),
        (offset_of!(PlayerSeason, claimed), 1),
        (offset_of!(PlayerSeason, expired_swept), 1),
    ]);
}

/// Base-layer publication state for one player's replays (seeds `["replay_log", season, wallet]`).
/// Created by `enter_season`, advanced by `publish_replay_chunk`, closed to the player by `claim` or
/// `sweep_expired_player`. Never delegated: `PlayerSeason` lives on the rollup during the season, so
/// publication cannot be recorded there.
#[repr(C, packed)]
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct ReplayLog {
    pub season: [u8; 32],
    pub wallet: [u8; 32],
    /// Bound by the PDA check through `season`; used in the replay-hash context (`h_0`).
    pub season_id: u64,
    /// Same fold as `PlayerSeason::battle_chain`, over the published records.
    pub published_chain: [u8; 32],
    /// Records fully published. The next record to publish is battle index `published_count`.
    pub published_count: u16,
    /// Battle index of the record being published (meaningful while `in_progress_chunk != 0`).
    pub in_progress_battle: u16,
    /// Next chunk index expected for the in-progress record; 0 = nothing in progress.
    pub in_progress_chunk: u16,
    /// Chunk count declared by the in-progress record's first chunk.
    pub in_progress_count: u16,
    /// `h_i` after the last accepted chunk of the in-progress record.
    pub in_progress_hash: [u8; 32],
    pub bump: u8,
}
impl ReplayLog {
    /// Body size in bytes, excluding the 8-byte tag.
    pub const LEN: usize = 145;
    pub const TOTAL_LEN: usize = 8 + Self::LEN;

    /// Forgets the record being published.
    pub fn clear_progress(&mut self) {
        self.in_progress_battle = 0;
        self.in_progress_chunk = 0;
        self.in_progress_count = 0;
        self.in_progress_hash = [0; 32];
    }

    /// Every completed battle has been published, unaltered, with its paid result, in order.
    pub fn matches(&self, player: &PlayerSeason) -> bool {
        self.published_count == player.attacks_done
            && same(&self.published_chain, &player.battle_chain)
    }
}
const _: () = assert!(size_of::<ReplayLog>() == ReplayLog::LEN);
// SAFETY: packed, and every field accepts all values.
unsafe impl Account for ReplayLog {
    const TAG: [u8; 8] = [147, 108, 147, 111, 132, 96, 147, 1];
    const SPEC: u64 = spec::<ReplayLog>(&[]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> EconomyConfig {
        let mut c = EconomyConfig::spec_default(1_000_000);
        c.claim_window_secs = 123_456;
        c.max_rebuys = 2;
        c
    }

    fn key() -> RankKey {
        RankKey {
            bts2: -987_654_321_012,
            loot_score: 41,
            three_star_count: 7,
            destruction_sum_bps: 55_555,
            attacks_done: 9,
            score_reached_at: 1_700_000_321,
            wallet: [0x5A; 32],
        }
    }

    fn season() -> SeasonConfig {
        SeasonConfig {
            global: [1; 32],
            season_id: 2,
            skr_mint: [3; 32],
            team_treasury: [4; 32],
            vault: [5; 32],
            state: SeasonState::Ending,
            config_hash: [6; 32],
            economy: cfg(),
            min_players: 7,
            max_players: 8,
            registration_start: 9,
            registration_end: 10,
            gameplay_start: 11,
            gameplay_end: 12,
            player_count: 13,
            total_hp_created: 14,
            gross_pool: 15,
            direct_fees_paid: 16,
            processed_count: 19,
            qualified_count: 20,
            last_ranked: LastRanked {
                some: true,
                key: key(),
            },
            pool_fee: 21,
            surplus_paid: 22,
            claim_start: 23,
            claim_deadline: 24,
            claimed_total: 25,
            swept_total: 26,
            cancelled: true,
            bump: 27,
            vault_authority_bump: 28,
            ranking_epoch: 29,
        }
    }

    fn player() -> PlayerSeason {
        PlayerSeason {
            season: [1; 32],
            wallet: [2; 32],
            current_hp: 3,
            loot: 4,
            loot_score: 5,
            defended: 6,
            life_hp_lost: 7,
            forgiven_lives: 8,
            rebuys: 9,
            attacks_done: 10,
            three_star_count: 11,
            destruction_sum_bps: 12,
            score_reached_at: 13,
            zero_hold_day: 14,
            zero_holds_in_day: 15,
            shield_until: 16,
            locked_by: [17; 32],
            locked_until: 18,
            reservation_active: true,
            reservation_id: 19,
            reserved_defender: [20; 32],
            reservation_expires_at: 21,
            last_battle_id: 22,
            last_attestation_nonce: 23,
            base_strength_score: 24,
            defense_layout_hash: [25; 32],
            processed_epoch: 3,
            rank: 26,
            claimed: true,
            expired_swept: true,
            bump: 27,
            attacks_used: 28,
            battle_chain: [29; 32],
        }
    }

    /// The account bytes of `value`.
    fn bytes<T: Account>(value: &T) -> Vec<u8> {
        let body = unsafe {
            core::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>())
        };
        [&T::TAG[..], body].concat()
    }
    fn accepts<T: Account>(data: &[u8]) -> bool {
        unsafe { check(data.as_ptr(), data.len(), T::TAG, T::SPEC) }
    }

    #[test]
    fn layouts_are_borsh() {
        // Little-endian fields in declaration order, no padding.
        let b = bytes(&season());
        assert_eq!(b.len(), SeasonConfig::TOTAL_LEN);
        assert_eq!(b[8..40], [1; 32]);
        assert_eq!(b[40..48], 2u64.to_le_bytes());
        assert_eq!(b[8 + 136], SeasonState::Ending as u8);
        let last = 8 + 136 + 1 + 32 + 115 + 4 * 2 + 8 * 4 + 4 + 8 * 3 + 4 * 2;
        assert_eq!(b[last], 1);
        assert_eq!(b[last + 1..last + 17], (-987_654_321_012i128).to_le_bytes());
        assert_eq!(b[last + 77 - 32..last + 77], [0x5A; 32]);
        assert_eq!(b[b.len() - 4..], [1, 27, 28, 29]);
        let b = bytes(&player());
        assert_eq!(b.len(), PlayerSeason::TOTAL_LEN);
        assert_eq!(b[72..80], 3u64.to_le_bytes());
        assert_eq!(b[b.len() - 34..b.len() - 32], 28u16.to_le_bytes());
        assert_eq!(b[b.len() - 35], 27);
    }

    #[test]
    fn limited_fields_are_checked() {
        let b = bytes(&season());
        assert!(accepts::<SeasonConfig>(&b));
        let state = 8 + offset_of!(SeasonConfig, state);
        for value in 0..=255 {
            let mut b = b.clone();
            b[state] = value;
            assert_eq!(accepts::<SeasonConfig>(&b), value <= 5);
            for offset in [
                offset_of!(SeasonConfig, last_ranked),
                offset_of!(SeasonConfig, cancelled),
            ] {
                let mut b = bytes(&season());
                b[8 + offset] = value;
                assert_eq!(accepts::<SeasonConfig>(&b), value <= 1);
            }
            for offset in [
                offset_of!(PlayerSeason, reservation_active),
                offset_of!(PlayerSeason, claimed),
                offset_of!(PlayerSeason, expired_swept),
            ] {
                let mut b = bytes(&player());
                b[8 + offset] = value;
                assert_eq!(accepts::<PlayerSeason>(&b), value <= 1);
            }
        }
    }

    #[test]
    fn wrong_tag_and_short_accounts_are_rejected() {
        let b = bytes(&player());
        assert!(accepts::<PlayerSeason>(&b));
        assert!(accepts::<PlayerSeason>(&[&b[..], &[9]].concat()));
        assert!(!accepts::<PlayerSeason>(&b[..b.len() - 1]));
        assert!(!accepts::<SeasonConfig>(&b));
        assert!(!accepts::<PlayerSeason>(&[]));
        for i in 0..8 {
            let mut bad = b.clone();
            bad[i] ^= 1;
            assert!(!accepts::<PlayerSeason>(&bad));
        }
    }

    #[test]
    fn discriminators_are_sha256_account_name() {
        let d = |n: &str| -> [u8; 8] { sha(&[b"account:", n.as_bytes()])[..8].try_into().unwrap() };
        assert_eq!(GlobalConfig::TAG, d("GlobalConfig"));
        assert_eq!(SeasonConfig::TAG, d("SeasonConfig"));
        assert_eq!(SeasonRuntime::TAG, d("SeasonRuntime"));
        assert_eq!(PlayerSeason::TAG, d("PlayerSeason"));
        assert_eq!(ReplayLog::TAG, d("ReplayLog"));
    }

    #[test]
    fn player_rank_key_matches_bts2() {
        let c = cfg();
        let mut p = player();
        p.life_hp_lost = 3_000_000;
        p.forgiven_lives = 1;
        let k = p.rank_key(&c).unwrap();
        let expect = bts2(
            &c,
            &ScoreStats {
                loot_score: p.loot_score,
                defended: p.defended,
                life_hp_lost: p.life_hp_lost,
                forgiven_lives: p.forgiven_lives,
            },
        )
        .unwrap();
        assert_eq!({ k.bts2 }, expect);
        assert_eq!({ k.loot_score }, { p.loot_score });
        assert_eq!({ k.three_star_count }, { p.three_star_count });
        assert_eq!({ k.destruction_sum_bps }, { p.destruction_sum_bps });
        assert_eq!({ k.attacks_done }, { p.attacks_done });
        assert_eq!({ k.score_reached_at }, { p.score_reached_at });
        assert_eq!({ k.wallet }, { p.wallet });
    }
}
