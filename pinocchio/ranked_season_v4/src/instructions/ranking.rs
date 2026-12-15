//! Season-end ranking: the season admin submits every player; the contract verifies order and
//! completeness.
use super::*;

/// Maximum (player_season, replay_log) pairs per `rank_players` batch.
const MAX_RANK_BATCH: usize = 6;
/// Maximum (player_season, replay_log) pairs per `mark_unqualified` batch.
const MAX_UNQUALIFIED_BATCH: usize = 8;

/// Season-end ranking, step 1 of settlement. Qualifiers are submitted in rank order; the contract
/// checks every player sorts strictly after the previous one (across batches too, via
/// `season.last_ranked`), so a batch cannot reorder or double-rank anyone, and `mark_claimable`
/// requires every player processed. It cannot see a qualifier left out *between* two ranked players
/// (a strictly ordered A, C batch that skips B is legal), and B could then never be ranked; so
/// submission is season-admin only, and settlement depends on the admin to submit the full order
/// (`reset_ranking` recovers a bad one).
///
/// A qualifier is ranked only when every battle it was paid for is published, unaltered and in order:
/// `replay_log.published_count == attacks_done && published_chain == battle_chain`
/// (`ReplaysUnpublished` otherwise; such a player can only be marked unqualified).
///
/// Accounts: global, season (w), season_admin (signer), then 1..=6 pairs of
/// (`PlayerSeason` (w), its `ReplayLog`) in rank order.
/// Data: season_id (u64 LE), expected_qualified_count (u32 LE) which must equal
/// `season.qualified_count`, so a batch cannot land out of order (RankBatchOutOfOrder).
///
/// A delegated `PlayerSeason` is owned by the delegation program and fails the ownership check.
pub fn rank_players(accounts: &[AccountView], data: &[u8]) -> Res {
    let expected = data.get(8..12).ok_or(Fail::InvalidInstructionData)?;
    process(accounts, data, MAX_RANK_BATCH, Some(expected))
}

/// Season-end ranking, step 1 of settlement for players who cannot be ranked. Any order, and it may
/// interleave with `rank_players`.
///
/// - Below the qualifying attack count: permissionless, the contract checks the count.
/// - At or above it, but with replays unpublished or not matching `battle_chain` (the players
///   `rank_players` refuses with `ReplaysUnpublished`): season admin only (ruling J), so nobody can
///   disqualify a player in the first moment of Ending, before their last record or the server's
///   backfill lands. Without this path ranking could never complete for such a player.
/// - A qualifier whose replays match can win, so disqualifying one (integrity review) takes
///   `global.upgrade_authority`; anyone else gets `PlayerQualified`. The season admin key lives on the
///   game server, and this decision moves prize money: marking every rival, or every qualifier, would hand
///   the pool to one player or to the team treasury.
///
/// In an emergency-cancelled season that still waits for players to come back from the rollup
/// (`SeasonConfig::awaits_returns`) this is the roll call instead, and permissionless: each account counted
/// here is on the base layer for good, and the last one starts the refund deadline. Attacks and replays do
/// not matter then (a claimed refund has already closed its `ReplayLog`).
///
/// Accounts: global, season (w), caller (signer), then 1..=8 pairs of (`PlayerSeason` (w), its
/// `ReplayLog`).
/// Data: season_id (u64 LE).
pub fn mark_unqualified(accounts: &[AccountView], data: &[u8]) -> Res {
    process(accounts, data, MAX_UNQUALIFIED_BATCH, None)
}

/// `[global, season (w), caller]`, and whether the caller is the season admin / the upgrade authority.
#[inline(always)]
fn settling<'a>(
    accounts: &'a [AccountView],
    data: &[u8],
) -> Res<(&'a mut SeasonConfig, bool, bool)> {
    let [global, season_account, caller, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let global = open::<GlobalConfig>(global)?;
    Ok((
        season(season_account, data)?,
        same(key(caller), &global.season_admin),
        same(key(caller), &global.upgrade_authority),
    ))
}

/// Both batch instructions; `expected` is the qualified count `rank_players` was built on.
#[inline(never)]
fn process(accounts: &[AccountView], data: &[u8], max: usize, expected: Option<&[u8]>) -> Res {
    let Some((head, pairs)) = accounts.split_first_chunk::<3>() else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    // At least one pair, and never half a pair.
    let (pairs, half) = pairs.as_chunks::<2>();
    if pairs.is_empty() || !half.is_empty() {
        return Err(Fail::NotEnoughAccountKeys);
    }
    if pairs.len() > max {
        return Err(BatchTooLarge.into());
    }
    let (season, is_admin, is_owner) = settling(head, data)?;
    let season_account = &head[1];
    if expected.is_some() && !is_admin {
        return Err(Fail::InvalidAccountData);
    }
    let roll_call = expected.is_none() && season.awaits_returns();
    if season.state != SeasonState::Ending && !roll_call {
        return Err(InvalidSeasonState.into());
    }
    if expected.is_some_and(|count| count != season.qualified_count.to_le_bytes()) {
        return Err(RankBatchOutOfOrder.into());
    }

    for [player_account, log_account] in pairs {
        if !player_account.is_writable() {
            return Err(Fail::InvalidAccountData);
        }
        owned(player_account)?;
        // One account at a time: a duplicate in the batch then sees `processed_epoch` set.
        let player = open::<PlayerSeason>(player_account)?;
        if !same(&player.season, key(season_account)) {
            return Err(WrongSeason.into());
        }
        check_player(player_account, player, season_id(data)?)?;
        if player.processed_epoch == season.ranking_epoch {
            return Err(AlreadyProcessed.into());
        }
        let qualified = !roll_call && player.attacks_done >= season.economy.qualify_attacks;
        if expected.is_some() && !qualified {
            return Err(NotQualified.into());
        }
        let published =
            !roll_call && replay_log(log_account, season_account, &player.wallet)?.matches(player);
        // Defence in depth: a rank left from a reset epoch must never read as current (claim pays it).
        let mut rank = 0;
        if expected.is_some() {
            if !published {
                return Err(ReplaysUnpublished.into());
            }
            let key = player.rank_key(&season.economy).map_err(econ_error)?;
            if season.last_ranked.some
                && !crate::economy::ranks_strictly_before(&season.last_ranked.key, &key)
            {
                return Err(RankOrderViolation.into());
            }
            season.last_ranked = LastRanked { some: true, key };
            let Some(count) = season.qualified_count.checked_add(1) else {
                return Err(MathOverflow.into());
            };
            season.qualified_count = count;
            rank = count;
        } else if qualified && !is_owner {
            if published {
                return Err(PlayerQualified.into());
            }
            if !is_admin {
                return Err(Unauthorized.into());
            }
        }
        if season.processed_count >= season.player_count {
            return Err(MathOverflow.into());
        }
        // Below `player_count`, so this cannot overflow.
        season.processed_count = season.processed_count.wrapping_add(1);
        player.processed_epoch = season.ranking_epoch;
        player.rank = rank;
    }
    if roll_call && season.processed_count == season.player_count {
        season.claim_deadline = claim_deadline(season, now()?)?;
    }
    Ok(())
}

/// Recovery from a mis-sorted ranking, one transaction: bumps `ranking_epoch`, which makes every
/// player unprocessed again (processed iff `processed_epoch == ranking_epoch`), and clears
/// `processed_count`, `qualified_count` and `last_ranked`. Season-admin only, `Ending` only.
///
/// A player's `rank` is only meaningful while processed in the current epoch; claim must check that.
///
/// Accounts: global, season (w), season_admin (signer). Data: season_id (u64 LE).
pub fn reset_ranking(accounts: &[AccountView], data: &[u8]) -> Res {
    let (season, is_admin, _) = settling(accounts, data)?;
    if !is_admin {
        return Err(Fail::InvalidAccountData);
    }
    if season.state != SeasonState::Ending {
        return Err(InvalidSeasonState.into());
    }
    let Some(epoch) = season.ranking_epoch.checked_add(1) else {
        return Err(MathOverflow.into());
    };
    season.ranking_epoch = epoch;
    season.processed_count = 0;
    season.qualified_count = 0;
    // SAFETY: `LastRanked` is packed and valid (no key) when zeroed.
    unsafe { (&raw mut season.last_ranked).write_bytes(0, 1) };
    Ok(())
}
