//! Pure money and score arithmetic for ranked season v4.
//!
//! Single source of truth for every v4 amount: prices, battle outcomes, attack
//! allowance, BTS, ranking order, winner count, prize brackets and the pool
//! split. No pinocchio types, no floats. All arithmetic is checked. The
//! TypeScript mirror (`ServerBun/src/ranked/v4-economy.ts`) is tested against
//! the same `fixtures/economy-vectors.json`.
//!
//! Money convention: `base_unit` is the raw SKR worth one dollar ("1u"). Every
//! configured amount is a count of quarter units `q = base_unit / 4`, so raw
//! amounts are exact multiples of `q` and nothing rounds inside a season.

use core::cmp::Ordering;

const SECS_PER_DAY: u64 = 86_400;
const BPS: u64 = 10_000;
/// Highest allowed `pool_fee_bps` (50 %): at least half of the pool always goes to the winners.
pub const MAX_POOL_FEE_BPS: u16 = 5_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EconError {
    /// Bad configuration value or argument outside the supported domain
    /// (including `stars > 3` and a re-buy ordinal other than 1 or 2).
    InvalidConfig,
    Overflow,
    /// `rank` is 0, above `winners`, or `winners` is 0.
    InvalidRank,
    /// The vault holds less than the season owes its players (`settle`).
    Insolvent,
}

/// Season economy parameters, stored as these bytes inside `SeasonConfig` and
/// folded into `config_hash`. Amounts ending in `_q` are quarter units;
/// arrays indexed by stars use index 0..=3.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EconomyConfig {
    pub base_unit: u64,
    pub entry_hp_q: u32,
    pub entry_pool_q: u32,
    pub rebuy_hp_q: [u32; 2],
    pub rebuy_pool_q: [u32; 2],
    pub rebuy_fee_q: [u32; 2],
    pub max_rebuys: u8,
    pub loot_q: [u32; 4],
    pub defended_q: [u32; 4],
    pub shield_secs: [u32; 4],
    pub rebuy_shield_secs: u32,
    pub attacks_per_day: u8,
    pub bonus_attacks_per_rebuy: u8,
    pub season_days: u8,
    pub forgiveness_q: u32,
    pub max_zero_star_holds_per_day: u8,
    pub qualify_attacks: u16,
    pub pool_fee_bps: u16,
    pub winners_bps: u16,
    pub one_star_shield_min_destruction_bps: u16,
    pub one_star_shield_min_army_bps: u16,
    pub claim_window_secs: u32,
}

impl EconomyConfig {
    /// The spec defaults (plan "Global Constraints") for a given `base_unit`.
    pub fn spec_default(base_unit: u64) -> Self {
        Self {
            base_unit,
            entry_hp_q: 40,
            entry_pool_q: 40,
            rebuy_hp_q: [40, 40],
            rebuy_pool_q: [80, 160],
            rebuy_fee_q: [40, 120],
            max_rebuys: 2,
            loot_q: [0, 1, 2, 4],
            defended_q: [4, 3, 2, 0],
            shield_secs: [0, 10_800, 21_600, 43_200],
            rebuy_shield_secs: 21_600,
            attacks_per_day: 3,
            bonus_attacks_per_rebuy: 3,
            season_days: 14,
            forgiveness_q: 20,
            max_zero_star_holds_per_day: 2,
            qualify_attacks: 20,
            pool_fee_bps: 2_500,
            winners_bps: 1_000,
            one_star_shield_min_destruction_bps: 3_000,
            one_star_shield_min_army_bps: 3_300,
            claim_window_secs: 604_800,
        }
    }

    pub fn validate(&self) -> Result<(), EconError> {
        if self.base_unit == 0
            || !self.base_unit.is_multiple_of(4)
            || self.claim_window_secs < 86_400
            || self.max_rebuys > 2
            || self.pool_fee_bps > MAX_POOL_FEE_BPS
            || self.winners_bps == 0
            || self.winners_bps > 10_000
            || self.entry_hp_q == 0
            || self.season_days == 0
            || self.attacks_per_day == 0
            || self.rebuy_hp_q[0] == 0
            || self.rebuy_hp_q[1] == 0
        {
            return Err(EconError::InvalidConfig);
        }
        Ok(())
    }

    /// `q * base_unit / 4`, checked.
    pub fn raw(&self, q: u32) -> Result<u64, EconError> {
        self.raw_wide(q as u64)
    }

    pub fn entry_price(&self) -> Result<u64, EconError> {
        let q = (self.entry_hp_q as u64) + (self.entry_pool_q as u64);
        self.raw_wide(q)
    }

    /// Total price of the `nth` re-buy (1 or 2): HP + pool + treasury fee.
    pub fn rebuy_price(&self, nth: u8) -> Result<u64, EconError> {
        if nth != 1 && nth != 2 {
            return Err(EconError::InvalidConfig);
        }
        let k = (nth - 1) as usize;
        let q = (self.rebuy_hp_q[k] as u64)
            + (self.rebuy_pool_q[k] as u64)
            + (self.rebuy_fee_q[k] as u64);
        self.raw_wide(q)
    }

    fn raw_wide(&self, q: u64) -> Result<u64, EconError> {
        mul(q, self.base_unit / 4)
    }
}

/// Checked product by division: a 128-bit multiplication would add a library routine to the program.
#[inline(never)]
fn mul(a: u64, b: u64) -> Result<u64, EconError> {
    if b != 0 && a > u64::MAX / b {
        return Err(EconError::Overflow);
    }
    Ok(a.wrapping_mul(b))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BattleOutcome {
    pub actual_loot: u64,
    pub target_loot: u64,
    pub defended_credit: u64,
    pub shield_secs: u32,
    pub eliminated: bool,
}

/// Result of one finished battle for the attacker and the defender.
pub fn battle_outcome(
    cfg: &EconomyConfig,
    stars: u8,
    destruction_bps: u16,
    army_deployed_bps: u16,
    defender_hp: u64,
    zero_holds_credited_today: u8,
) -> Result<BattleOutcome, EconError> {
    if stars > 3 {
        return Err(EconError::InvalidConfig);
    }
    let s = stars as usize;
    let target_loot = cfg.raw(cfg.loot_q[s])?;
    let actual_loot = target_loot.min(defender_hp);
    let eliminated = defender_hp > 0 && actual_loot == defender_hp;
    let defended_credit =
        if stars == 0 && zero_holds_credited_today >= cfg.max_zero_star_holds_per_day {
            0
        } else {
            cfg.raw(cfg.defended_q[s])?
        };
    let shield_secs = match stars {
        3 | 2 => cfg.shield_secs[s],
        1 if destruction_bps >= cfg.one_star_shield_min_destruction_bps
            && army_deployed_bps >= cfg.one_star_shield_min_army_bps =>
        {
            cfg.shield_secs[1]
        }
        _ => 0,
    };
    Ok(BattleOutcome {
        actual_loot,
        target_loot,
        defended_credit,
        shield_secs,
        eliminated,
    })
}

/// Whole days since gameplay start; 0 before the start.
pub fn day_index(now: i64, gameplay_start: i64) -> u32 {
    if now < gameplay_start {
        return 0;
    }
    // The difference of two i64 always fits a u64 when it is not negative.
    let days = (now as u64).wrapping_sub(gameplay_start as u64) / SECS_PER_DAY;
    days.min(u32::MAX as u64) as u32
}

/// Total attacks a player may have used by `now` (unused daily attacks carry over).
pub fn attacks_allowed(cfg: &EconomyConfig, now: i64, gameplay_start: i64, rebuys: u8) -> u16 {
    let day = day_index(now, gameplay_start) as u64;
    let per_day = cfg.attacks_per_day as u64;
    let cap = per_day * cfg.season_days as u64;
    let base = (per_day * (day + 1)).min(cap);
    let total = base + (cfg.bonus_attacks_per_rebuy as u64) * (rebuys as u64);
    total.min(u16::MAX as u64) as u16
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScoreStats {
    pub loot_score: u64,
    pub defended: u64,
    pub life_hp_lost: u64,
    pub forgiven_lives: u8,
}

/// `2 * BTS` in raw units: `2*loot_score + defended - 2*(life_hp_lost + forgiven*forgiveness)`.
pub fn bts2(cfg: &EconomyConfig, s: &ScoreStats) -> Result<i128, EconError> {
    let forgiven = mul(s.forgiven_lives as u64, cfg.raw(cfg.forgiveness_q)?)?;
    // Four u64 terms: far inside i128, so nothing here can wrap.
    let half = (s.loot_score as i128)
        .wrapping_sub(s.life_hp_lost as i128)
        .wrapping_sub(forgiven as i128);
    Ok(half.wrapping_add(half).wrapping_add(s.defended as i128))
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RankKey {
    pub bts2: i128,
    pub loot_score: u64,
    pub three_star_count: u16,
    pub destruction_sum_bps: u64,
    pub attacks_done: u16,
    pub score_reached_at: i64,
    pub wallet: [u8; 32],
}

/// `sum * n` as (high, low 32 bits): the product of a u64 and a u16 needs 80 bits.
fn wide(sum: u64, n: u64) -> (u64, u64) {
    let low = (sum & u32::MAX as u64) * n;
    ((sum >> 32) * n + (low >> 32), low & u32::MAX as u64)
}

/// Destruction sum and attack count; no attacks count as an average of 0.
fn destruction(k: &RankKey) -> (u64, u64) {
    match k.attacks_done {
        0 => (0, 1),
        n => (k.destruction_sum_bps, n as u64),
    }
}

/// Compares average destruction (`sum / attacks`, 0 when no attacks) without division.
fn avg_destruction_cmp(a: &RankKey, b: &RankKey) -> Ordering {
    let ((sum_a, n_a), (sum_b, n_b)) = (destruction(a), destruction(b));
    wide(sum_a, n_b).cmp(&wide(sum_b, n_a))
}

/// True when `a` ranks strictly ahead of `b`: bts2 desc, loot_score desc,
/// three_star_count desc, average destruction desc, score_reached_at asc,
/// wallet bytes asc. Equal keys are not before each other.
pub fn ranks_strictly_before(a: &RankKey, b: &RankKey) -> bool {
    let (bts2_a, bts2_b) = (a.bts2, b.bts2);
    let (loot_a, loot_b) = (a.loot_score, b.loot_score);
    let (stars_a, stars_b) = (a.three_star_count, b.three_star_count);
    let (time_a, time_b) = (a.score_reached_at, b.score_reached_at);
    let order = bts2_b
        .cmp(&bts2_a)
        .then(loot_b.cmp(&loot_a))
        .then(stars_b.cmp(&stars_a))
        .then(avg_destruction_cmp(b, a))
        .then(time_a.cmp(&time_b))
        .then_with(|| a.wallet.cmp(&b.wallet));
    order == Ordering::Less
}

/// Number of prize winners: `min(qualified, max(1, entrants * winners_bps / 10_000))`, 0 if nobody qualified.
pub fn winners(cfg: &EconomyConfig, entrants: u32, qualified: u32) -> u32 {
    if qualified == 0 {
        return 0;
    }
    let by_share = ((entrants as u64) * (cfg.winners_bps as u64) / BPS).max(1);
    by_share.min(qualified as u64) as u32
}

const W_RANK_1: u64 = 1_000;
const W_RANK_2: u64 = 600;
const W_RANK_3: u64 = 400;
/// Bands for ranks >= 4: (upper bracket percentile, weight).
const BANDS: [(u64, u64); 4] = [(10, 150), (25, 110), (50, 82), (100, 65)];

/// Weight of 1-based `rank` among `winners` (hundredths of a percent); 0 if out of range.
pub fn bracket_weight(rank: u32, winners: u32) -> u32 {
    if rank == 0 || rank > winners {
        return 0;
    }
    match rank {
        1 => W_RANK_1 as u32,
        2 => W_RANK_2 as u32,
        3 => W_RANK_3 as u32,
        _ => {
            // b = ceil(rank * 100 / winners)
            let b = ((rank as u64) * 100).div_ceil(winners as u64);
            for (limit, weight) in BANDS {
                if b <= limit {
                    return weight as u32;
                }
            }
            BANDS[3].1 as u32
        }
    }
}

/// Count of ranks in `4..=winners` falling into each of the four bands.
/// `ceil(r*100/M) <= T` iff `r <= floor(T*M/100)`, so each band ends at
/// `floor(T*M/100)`; counts come from the band ends alone, no loop.
fn band_counts(winners: u32) -> [u64; 4] {
    let m = winners as u64;
    let mut counts = [0u64; 4];
    let mut prev_end: u64 = 3; // ranks 1..=3 have their own weights
    for (idx, (limit, _)) in BANDS.iter().enumerate() {
        let end = (limit * m / 100).min(m).max(prev_end);
        counts[idx] = end - prev_end;
        prev_end = end;
    }
    counts
}

/// Sum of all weights for `winners` prize places, in closed form.
pub fn total_weight(winners: u32) -> u64 {
    let m = winners as u64;
    let mut total = 0u64;
    if m >= 1 {
        total += W_RANK_1;
    }
    if m >= 2 {
        total += W_RANK_2;
    }
    if m >= 3 {
        total += W_RANK_3;
    }
    if m < 4 {
        return total;
    }
    for (idx, count) in band_counts(winners).iter().enumerate() {
        // count <= 2^32 and weight <= 150, so the product and the running sum
        // (<= 1000+600+400+150*2^32) stay far below u64::MAX; saturating is never hit.
        total = total.saturating_add(count.saturating_mul(BANDS[idx].1));
    }
    total
}

fn share(pool_net: u64, weight: u64, total: u64) -> u64 {
    // `pool_net = whole * total + rest`. `weight <= total`, so the first product is at most `pool_net`;
    // `rest < total < 2^40` and `weight <= 1000`, so the second stays below 2^50.
    let (whole, rest) = (pool_net / total, pool_net % total);
    (whole.wrapping_mul(weight)).wrapping_add(rest.wrapping_mul(weight) / total)
}

/// Prize for 1-based `rank`: `floor(pool_net * w / total_weight)`; rank 1 gets
/// `pool_net` minus every other rank's prize, so the pool is paid exactly.
pub fn prize_for_rank(pool_net: u64, rank: u32, winners: u32) -> Result<u64, EconError> {
    if winners == 0 || rank == 0 || rank > winners {
        return Err(EconError::InvalidRank);
    }
    let total = total_weight(winners);
    if rank >= 2 {
        return Ok(share(pool_net, bracket_weight(rank, winners) as u64, total));
    }
    // Rank 1: every rank-2+ prize is the same within a band, so sum per band.
    let m = winners as u64;
    let mut others = 0u64;
    if m >= 2 {
        others = others
            .checked_add(share(pool_net, W_RANK_2, total))
            .ok_or(EconError::Overflow)?;
    }
    if m >= 3 {
        others = others
            .checked_add(share(pool_net, W_RANK_3, total))
            .ok_or(EconError::Overflow)?;
    }
    if m >= 4 {
        for (idx, count) in band_counts(winners).iter().enumerate() {
            let band = mul(*count, share(pool_net, BANDS[idx].1, total))?;
            others = others.checked_add(band).ok_or(EconError::Overflow)?;
        }
    }
    pool_net.checked_sub(others).ok_or(EconError::Overflow)
}

/// `floor(value * bps / 10_000)` for `bps <= 10_000` (so the result never exceeds `value`).
pub fn bps_of(value: u64, bps: u64) -> u64 {
    let (whole, rest) = (value / BPS, value % BPS);
    (whole.wrapping_mul(bps)).wrapping_add(rest.wrapping_mul(bps) / BPS)
}

/// Splits the gross pool into `(treasury fee, winners' net)`; fee = floor(gross * bps / 10_000).
pub fn split_pool(cfg: &EconomyConfig, gross_pool: u64) -> Result<(u64, u64), EconError> {
    if cfg.pool_fee_bps as u64 > BPS {
        return Err(EconError::Overflow);
    }
    let fee = bps_of(gross_pool, cfg.pool_fee_bps as u64);
    let net = gross_pool.checked_sub(fee).ok_or(EconError::Overflow)?;
    Ok((fee, net))
}

/// A season's books at `mark_claimable`.
///
/// Players are owed every unit of HP ever created (current HP plus loot, which battles only move
/// between players) and, when anyone wins, the net pool. Whatever else the vault holds belongs to
/// the team: the pool fee, the net pool when nobody qualified, and any surplus (tokens sent to the
/// vault directly). If the vault is short of `owed + pool_fee (+ pool_net when M = 0)`, the team
/// takes the loss: players are paid first.
///
/// `team_amount = pool_fee + surplus + (winners == 0 ? pool_net : 0) - shortfall`, and at most one of
/// `surplus` / `shortfall` is non-zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settlement {
    pub pool_fee: u64,
    pub pool_net: u64,
    pub winners: u32,
    pub owed: u64,
    pub team_amount: u64,
    pub surplus: u64,
    pub shortfall: u64,
}

/// Closes the books; `Insolvent` when `vault_balance < owed`.
pub fn settle(
    cfg: &EconomyConfig,
    gross_pool: u64,
    total_hp_created: u64,
    entrants: u32,
    qualified: u32,
    vault_balance: u64,
) -> Result<Settlement, EconError> {
    let (pool_fee, pool_net) = split_pool(cfg, gross_pool)?;
    let winners = winners(cfg, entrants, qualified);
    let pool_owed = if winners > 0 { pool_net } else { 0 };
    let owed = total_hp_created
        .checked_add(pool_owed)
        .ok_or(EconError::Overflow)?;
    let team_amount = vault_balance
        .checked_sub(owed)
        .ok_or(EconError::Insolvent)?;
    // What the team is entitled to before any surplus: the fee, plus the pool nobody won.
    let entitled = pool_fee
        .checked_add(pool_net - pool_owed)
        .ok_or(EconError::Overflow)?;
    Ok(Settlement {
        pool_fee,
        pool_net,
        winners,
        owed,
        team_amount,
        surplus: team_amount.saturating_sub(entitled),
        shortfall: entitled.saturating_sub(team_amount),
    })
}

/// What one player's claim (or sweep) pays. A cancelled season refunds the entry price only,
/// including for emergency cancellation. Rebuy fees and consumed lives are separate. Otherwise `current_hp + loot`, plus the bracket
/// prize when `rank` is `Some(1..=winners)`. Pass `rank = None` unless the player was processed in
/// the season's current ranking epoch: a rank left over from a reset epoch must not pay.
#[allow(clippy::too_many_arguments)]
pub fn player_payout(
    cfg: &EconomyConfig,
    cancelled: bool,
    gross_pool: u64,
    entrants: u32,
    qualified: u32,
    current_hp: u64,
    loot: u64,
    rank: Option<u32>,
) -> Result<u64, EconError> {
    if cancelled {
        return cfg.entry_price();
    }
    let mut amount = current_hp.checked_add(loot).ok_or(EconError::Overflow)?;
    let m = winners(cfg, entrants, qualified);
    if let Some(r) = rank {
        if r >= 1 && r <= m {
            let (_, pool_net) = split_pool(cfg, gross_pool)?;
            amount = amount
                .checked_add(prize_for_rank(pool_net, r, m)?)
                .ok_or(EconError::Overflow)?;
        }
    }
    Ok(amount)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../fixtures/economy-vectors.json")).unwrap()
    }
    fn u(v: &Value) -> u64 {
        v.as_str()
            .expect("raw amount must be a string")
            .parse()
            .unwrap()
    }
    fn i(v: &Value) -> i128 {
        v.as_str().expect("i128 must be a string").parse().unwrap()
    }
    fn cfg() -> EconomyConfig {
        EconomyConfig::spec_default(1_000_000)
    }
    fn rank_key(v: &Value) -> RankKey {
        let hex = v["wallet_hex"].as_str().unwrap();
        let mut wallet = [0u8; 32];
        for n in 0..32 {
            wallet[n] = u8::from_str_radix(&hex[n * 2..n * 2 + 2], 16).unwrap();
        }
        RankKey {
            bts2: i(&v["bts2"]),
            loot_score: u(&v["loot_score"]),
            three_star_count: v["three_star_count"].as_u64().unwrap() as u16,
            destruction_sum_bps: v["destruction_sum_bps"].as_u64().unwrap(),
            attacks_done: v["attacks_done"].as_u64().unwrap() as u16,
            score_reached_at: v["score_reached_at"].as_i64().unwrap(),
            wallet,
        }
    }

    #[test]
    fn vectors_battles() {
        let v = vectors();
        for e in v["battles"].as_array().unwrap() {
            let name = e["name"].as_str().unwrap();
            let o = battle_outcome(
                &cfg(),
                e["stars"].as_u64().unwrap() as u8,
                e["destruction_bps"].as_u64().unwrap() as u16,
                e["army_bps"].as_u64().unwrap() as u16,
                u(&e["defender_hp"]),
                e["zero_holds"].as_u64().unwrap() as u8,
            )
            .unwrap();
            let x = &e["expect"];
            assert_eq!(o.actual_loot, u(&x["actual_loot"]), "{name}: actual_loot");
            assert_eq!(o.target_loot, u(&x["target_loot"]), "{name}: target_loot");
            assert_eq!(
                o.defended_credit,
                u(&x["defended_credit"]),
                "{name}: defended"
            );
            assert_eq!(
                o.shield_secs as u64,
                x["shield_secs"].as_u64().unwrap(),
                "{name}: shield"
            );
            assert_eq!(
                o.eliminated,
                x["eliminated"].as_bool().unwrap(),
                "{name}: eliminated"
            );
        }
    }

    #[test]
    fn vectors_allowance() {
        let v = vectors();
        for e in v["allowance"].as_array().unwrap() {
            let got = attacks_allowed(
                &cfg(),
                e["now"].as_i64().unwrap(),
                e["gameplay_start"].as_i64().unwrap(),
                e["rebuys"].as_u64().unwrap() as u8,
            );
            assert_eq!(got as u64, e["expect"].as_u64().unwrap(), "{}", e["name"]);
        }
    }

    #[test]
    fn vectors_bts2() {
        let v = vectors();
        for e in v["bts2"].as_array().unwrap() {
            let s = ScoreStats {
                loot_score: u(&e["loot_score"]),
                defended: u(&e["defended"]),
                life_hp_lost: u(&e["life_hp_lost"]),
                forgiven_lives: e["forgiven_lives"].as_u64().unwrap() as u8,
            };
            assert_eq!(bts2(&cfg(), &s).unwrap(), i(&e["expect"]), "{}", e["name"]);
        }
    }

    #[test]
    fn vectors_ranking_order() {
        let v = vectors();
        for e in v["ranking_order"].as_array().unwrap() {
            let (a, b) = (rank_key(&e["a"]), rank_key(&e["b"]));
            assert_eq!(
                ranks_strictly_before(&a, &b),
                e["expect"].as_bool().unwrap(),
                "{}",
                e["name"]
            );
        }
        // an equal pair is false in both directions
        let eq = v["ranking_order"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "equal keys a,b")
            .unwrap();
        let (a, b) = (rank_key(&eq["a"]), rank_key(&eq["b"]));
        assert!(!ranks_strictly_before(&a, &b));
        assert!(!ranks_strictly_before(&b, &a));
    }

    #[test]
    fn vectors_winners() {
        let v = vectors();
        for e in v["winners"].as_array().unwrap() {
            let got = winners(
                &cfg(),
                e["entrants"].as_u64().unwrap() as u32,
                e["qualified"].as_u64().unwrap() as u32,
            );
            assert_eq!(got as u64, e["expect"].as_u64().unwrap(), "{e}");
        }
    }

    #[test]
    fn vectors_brackets() {
        let v = vectors();
        for e in v["brackets"]["total_weight"].as_array().unwrap() {
            let m = e["winners"].as_u64().unwrap() as u32;
            assert_eq!(
                total_weight(m),
                e["expect"].as_u64().unwrap(),
                "total_weight({m})"
            );
        }
        for e in v["brackets"]["bracket_weight"].as_array().unwrap() {
            let (r, m) = (
                e["rank"].as_u64().unwrap() as u32,
                e["winners"].as_u64().unwrap() as u32,
            );
            assert_eq!(
                bracket_weight(r, m) as u64,
                e["expect"].as_u64().unwrap(),
                "bracket_weight({r},{m})"
            );
        }
    }

    #[test]
    fn vectors_prizes() {
        let v = vectors();
        let p = &v["prizes"];
        let (pool, m) = (u(&p["pool_net"]), p["winners"].as_u64().unwrap() as u32);
        for e in p["entries"].as_array().unwrap() {
            let r = e["rank"].as_u64().unwrap() as u32;
            assert_eq!(
                prize_for_rank(pool, r, m).unwrap(),
                u(&e["expect"]),
                "rank {r}"
            );
        }
        let lo = p["sum_over_ranks"][0].as_u64().unwrap() as u32;
        let hi = p["sum_over_ranks"][1].as_u64().unwrap() as u32;
        let sum: u64 = (lo..=hi).map(|r| prize_for_rank(pool, r, m).unwrap()).sum();
        assert_eq!(sum, pool);
    }

    #[test]
    fn vectors_simdata() {
        let v = vectors();
        let c = cfg();
        for e in v["simdata"].as_array().unwrap() {
            let (n, r1, r2) = (
                e["N"].as_u64().unwrap(),
                e["rebuys_1"].as_u64().unwrap(),
                e["rebuys_2"].as_u64().unwrap(),
            );
            let first = r1 + r2;
            let gross = n * c.raw(c.entry_pool_q).unwrap()
                + first * c.raw(c.rebuy_pool_q[0]).unwrap()
                + r2 * c.raw(c.rebuy_pool_q[1]).unwrap();
            let direct =
                first * c.raw(c.rebuy_fee_q[0]).unwrap() + r2 * c.raw(c.rebuy_fee_q[1]).unwrap();
            assert_eq!(gross, u(&e["gross_prize_pool"]), "gross N={n}");
            assert_eq!(direct, u(&e["direct_rebuy_fees"]), "direct fees N={n}");
            let (fee, net) = split_pool(&c, gross).unwrap();
            assert_eq!(fee, u(&e["pool_fee"]), "fee N={n}");
            assert_eq!(net, u(&e["pool_net"]), "net N={n}");
        }
    }

    #[test]
    fn validate_rejects_base_unit_not_divisible_by_4() {
        assert_eq!(
            EconomyConfig::spec_default(1_000_001).validate(),
            Err(EconError::InvalidConfig)
        );
        assert_eq!(
            EconomyConfig::spec_default(0).validate(),
            Err(EconError::InvalidConfig)
        );
        assert_eq!(cfg().validate(), Ok(()));
        let mut c = cfg();
        c.max_rebuys = 3;
        assert_eq!(c.validate(), Err(EconError::InvalidConfig));
        let mut c = cfg();
        c.pool_fee_bps = 10_001;
        assert_eq!(c.validate(), Err(EconError::InvalidConfig));
        let mut c = cfg();
        c.winners_bps = 0;
        assert_eq!(c.validate(), Err(EconError::InvalidConfig));
        let mut c = cfg();
        c.entry_hp_q = 0;
        assert_eq!(c.validate(), Err(EconError::InvalidConfig));
    }

    #[test]
    fn validate_caps_pool_fee_at_5000_bps() {
        let mut c = cfg();
        c.pool_fee_bps = 5_000;
        assert_eq!(c.validate(), Ok(()));
        c.pool_fee_bps = 5_001;
        assert_eq!(c.validate(), Err(EconError::InvalidConfig));
        c.pool_fee_bps = 0;
        assert_eq!(c.validate(), Ok(()));
    }

    #[test]
    fn claim_window_has_a_minimum() {
        let mut c = EconomyConfig::spec_default(1_000_000);
        c.claim_window_secs = 86_399;
        assert!(c.validate().is_err());
        c.claim_window_secs = 86_400;
        assert!(c.validate().is_ok());
    }

    #[test]
    fn validate_rejects_zero_days_attacks_rebuy_hp() {
        let mut c = cfg();
        c.season_days = 0;
        assert_eq!(c.validate(), Err(EconError::InvalidConfig));
        let mut c = cfg();
        c.attacks_per_day = 0;
        assert_eq!(c.validate(), Err(EconError::InvalidConfig));
        for k in 0..2 {
            let mut c = cfg();
            c.rebuy_hp_q[k] = 0;
            assert_eq!(c.validate(), Err(EconError::InvalidConfig));
        }
    }

    #[test]
    fn prices_and_edges() {
        let c = cfg();
        assert_eq!(c.entry_price().unwrap(), 20_000_000);
        assert_eq!(c.rebuy_price(1).unwrap(), 40_000_000);
        assert_eq!(c.rebuy_price(2).unwrap(), 80_000_000);
        assert_eq!(c.rebuy_price(0), Err(EconError::InvalidConfig));
        assert_eq!(c.rebuy_price(3), Err(EconError::InvalidConfig));
        assert_eq!(split_pool(&c, 1001).unwrap(), (250, 751));
        assert_eq!(prize_for_rank(1000, 0, 10), Err(EconError::InvalidRank));
        assert_eq!(prize_for_rank(1000, 11, 10), Err(EconError::InvalidRank));
        assert_eq!(prize_for_rank(1000, 1, 0), Err(EconError::InvalidRank));
        assert_eq!(
            battle_outcome(&c, 4, 0, 0, 0, 0),
            Err(EconError::InvalidConfig)
        );
    }

    #[test]
    fn prize_sum_equals_pool_for_m_1_to_1200() {
        // awkward pools so floors leave dust that rank 1 must absorb
        for pool in [10_515_000_000u64, 1_029_435_000_000, 999_999_937, 1] {
            for m in 1u32..=1200 {
                let sum: u64 = (1..=m).map(|r| prize_for_rank(pool, r, m).unwrap()).sum();
                assert_eq!(sum, pool, "pool {pool} M {m}");
            }
        }
    }

    #[test]
    fn total_weight_matches_per_rank_sum() {
        for m in 0u32..=1200 {
            let sum: u64 = (1..=m).map(|r| bracket_weight(r, m) as u64).sum();
            assert_eq!(total_weight(m), sum, "M {m}");
        }
    }

    // ---- settlement (mark_claimable / claim) ----

    const U: u64 = 1_000_000;

    #[test]
    fn settle_pays_fee_to_team_and_owes_hp_plus_pool_net() {
        // 10 entrants, 3 qualified (M = 1), HP 100u, pool 100u, vault 200u.
        let s = settle(&cfg(), 100 * U, 100 * U, 10, 3, 200 * U).unwrap();
        assert_eq!((s.pool_fee, s.pool_net, s.winners), (25 * U, 75 * U, 1));
        assert_eq!(s.owed, 175 * U);
        assert_eq!(s.team_amount, 25 * U);
        assert_eq!((s.surplus, s.shortfall), (0, 0));
    }

    #[test]
    fn settle_surplus_and_shortfall() {
        let s = settle(&cfg(), 100 * U, 100 * U, 10, 3, 200 * U + 7).unwrap();
        assert_eq!((s.team_amount, s.surplus, s.shortfall), (25 * U + 7, 7, 0));
        let s = settle(&cfg(), 100 * U, 100 * U, 10, 3, 200 * U - 1).unwrap();
        assert_eq!((s.team_amount, s.surplus, s.shortfall), (25 * U - 1, 0, 1));
        let s = settle(&cfg(), 100 * U, 100 * U, 10, 3, 175 * U).unwrap();
        assert_eq!((s.team_amount, s.surplus, s.shortfall), (0, 0, 25 * U));
        assert_eq!(
            settle(&cfg(), 100 * U, 100 * U, 10, 3, 175 * U - 1),
            Err(EconError::Insolvent)
        );
    }

    #[test]
    fn settle_without_winners_sends_pool_net_to_team() {
        let s = settle(&cfg(), 100 * U, 100 * U, 10, 0, 200 * U + 3).unwrap();
        assert_eq!(s.winners, 0);
        assert_eq!(s.owed, 100 * U, "only HP is owed");
        assert_eq!(s.team_amount, 100 * U + 3, "fee + pool_net + surplus");
        assert_eq!((s.surplus, s.shortfall), (3, 0));
        assert_eq!(
            settle(&cfg(), 100 * U, 100 * U, 10, 0, 100 * U - 1),
            Err(EconError::Insolvent)
        );
        let s = settle(&cfg(), 100 * U, 100 * U, 10, 0, 150 * U).unwrap();
        assert_eq!((s.team_amount, s.surplus, s.shortfall), (50 * U, 0, 50 * U));
    }

    #[test]
    fn payout_hp_loot_prize_and_refund() {
        let c = cfg();
        // Cancelled: the entry price whatever the counters say.
        assert_eq!(
            player_payout(&c, true, 0, 0, 0, 7, 9, Some(1)).unwrap(),
            20 * U
        );
        // M = 1: rank 1 takes the whole net pool; rank 2 nothing extra; no rank nothing extra.
        assert_eq!(
            player_payout(&c, false, 100 * U, 10, 3, 4 * U, 12 * U, Some(1)).unwrap(),
            91 * U
        );
        assert_eq!(
            player_payout(&c, false, 100 * U, 10, 3, 4 * U, 0, Some(2)).unwrap(),
            4 * U
        );
        assert_eq!(
            player_payout(&c, false, 100 * U, 10, 3, 10 * U, 0, None).unwrap(),
            10 * U
        );
        // Rank 0 (never ranked) and no qualifiers pay no prize.
        assert_eq!(
            player_payout(&c, false, 100 * U, 10, 3, U, 0, Some(0)).unwrap(),
            U
        );
        assert_eq!(
            player_payout(&c, false, 100 * U, 10, 0, U, 0, Some(1)).unwrap(),
            U
        );
    }

    #[test]
    fn payouts_sum_to_owed() {
        let c = cfg();
        for (entrants, qualified) in [(50u32, 30u32), (200, 7), (1_000, 1_000), (3, 1)] {
            let gross = 10 * U * entrants as u64 + 12_345;
            let s = settle(&c, gross, 0, entrants, qualified, u64::MAX / 2).unwrap();
            let paid: u64 = (1..=qualified)
                .map(|r| {
                    player_payout(&c, false, gross, entrants, qualified, 0, 0, Some(r)).unwrap()
                })
                .sum();
            assert_eq!(
                paid, s.pool_net,
                "entrants {entrants} qualified {qualified}"
            );
        }
    }
}
