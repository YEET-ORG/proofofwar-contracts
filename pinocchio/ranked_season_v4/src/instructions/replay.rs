//! Verifiable replays: published records fold into `ReplayLog.published_chain`.
use super::*;

/// Publishes one chunk of a ranked replay record and, on a record's last chunk, folds the record
/// into `ReplayLog.published_chain` (docs/ranked/replay-record-format.md §4-§5, rulings A, C, I).
///
/// The record bytes live only in this transaction's data; nothing but the running hash is stored.
/// `PlayerSeason` is never read here (it is delegated during the season): records must arrive in
/// battle order (`battle_index == published_count`) and chunks in chunk order, and whether the
/// published chain equals `battle_chain` is decided by `rank_players` and `claim`.
///
/// Authorized publishers only (ruling I): the player's wallet, a live session key of the player, or
/// `global.season_admin` (the server's backfill crank) within the limits of `check_backfill` (ruling T).
/// A permissionless publisher could fold a garbage record into the chain, which can never be undone, and
/// so lock the player out of ranking and claiming.
///
/// Accounts: global, replay_log (w, `["replay_log", season, wallet]`), session_token (optional; the
/// program id means None), payer (signer), and for the season admin also season, player_season.
///
/// Data (hand-encoded, little-endian):
///   season_id u64 | battle_index u16 | chunk_index u16 | chunk_count u16
///   | battle_id u64                                          (only when chunk_index == 0)
///   | stars u8 | destruction_bps u16 | army_deployed_bps u16 | actual_loot u64
///   | defender_layout_hash [32]                              (these 45 bytes only when
///                                                             chunk_index == chunk_count - 1)
///   | chunk bytes                                            (the rest of the data, at most 800)
///
/// `battle_id` is the attestation's battle id and enters `h_0`; a wrong one only produces a hash
/// that fails the chain comparison later. The same holds for the result block: it must be the
/// result `complete_battle` paid and the defender layout it checked, or the chains never match.
/// Every chunk but the last is exactly 800 bytes. A chunk 0 restarts the record being published
/// (recovery from an abandoned publication).
///
/// Publishing more records than the player has battles (`published_count > attacks_done`) is not
/// prevented here (PlayerSeason is not readable); such a log simply never matches, and the publisher
/// recovers with `rewind_replay_log` and republishes (ruling K).
pub fn publish_replay_chunk(accounts: &[AccountView], data: &[u8]) -> Res {
    let log = publisher_log(accounts)?;
    let Some((head, rest)) = data.split_first_chunk::<14>() else {
        return Err(Fail::InvalidInstructionData);
    };
    let battle_index = pow_kit::u16_at(head, 8);
    let chunk_index = pow_kit::u16_at(head, 10);
    let chunk_count = pow_kit::u16_at(head, 12);
    if chunk_count == 0 {
        return Err(Fail::InvalidInstructionData);
    }
    if chunk_index >= chunk_count {
        return Err(ReplayOutOfOrder.into());
    }
    // Below `chunk_count`, so this cannot overflow.
    let next_chunk = chunk_index.wrapping_add(1);
    let is_last = next_chunk == chunk_count;
    let id_len = if chunk_index == 0 { 8 } else { 0 };
    let result_len = if is_last { 45 } else { 0 };
    let Some((battle_id, rest)) = rest.split_at_checked(id_len) else {
        return Err(Fail::InvalidInstructionData);
    };
    let Some((result, chunk)) = rest.split_at_checked(result_len) else {
        return Err(Fail::InvalidInstructionData);
    };

    if pow_kit::u64_at(head, 0) != log.season_id {
        return Err(WrongSeason.into());
    }
    if chunk.len() > REPLAY_CHUNK_MAX {
        return Err(ReplayChunkTooLarge.into());
    }
    // Canonical chunking: every chunk but the last is full, so the bytes rebuild one way only.
    if !is_last && chunk.len() != REPLAY_CHUNK_MAX {
        return Err(Fail::InvalidInstructionData);
    }
    if battle_index != log.published_count {
        return Err(ReplayOutOfOrder.into());
    }

    let previous = if chunk_index == 0 {
        log.in_progress_battle = battle_index;
        log.in_progress_count = chunk_count;
        replay_h0(&ID, log.season_id, &log.wallet, battle_id)
    } else {
        if log.in_progress_chunk != chunk_index
            || log.in_progress_battle != battle_index
            || log.in_progress_count != chunk_count
        {
            return Err(ReplayOutOfOrder.into());
        }
        log.in_progress_hash
    };
    let hash = replay_chunk_step(&previous, chunk);
    if !is_last {
        log.in_progress_chunk = next_chunk;
        log.in_progress_hash = hash;
        return Ok(());
    }

    let replay_hash = replay_finish(&hash, chunk_count);
    log.published_chain =
        replay_chain_step(&log.published_chain, &replay_hash, &[result, &[], &[]]);
    let Some(count) = battle_index.checked_add(1) else {
        return Err(MathOverflow.into());
    };
    log.published_count = count;
    log.clear_progress();

    emit(ReplayPublished {
        season_id: log.season_id,
        wallet: log.wallet,
        battle_index,
        replay_hash,
        published_chain: log.published_chain,
    })
}

/// Resets a player's `ReplayLog` to its fresh state (ruling K): `published_chain` = zeros,
/// `published_count` = 0 and no record in progress, so every record can be published again from
/// battle 0. This is the recovery from a misfold (a record published with the wrong bytes, battle id or
/// result) and from publishing more records than the player has battles; without it a single bad
/// publication would lock the player out of ranking and claiming for good.
///
/// Same callers as `publish_replay_chunk`. The player (wallet or session key) may rewind until it claims
/// or is swept: both close the `ReplayLog`, after which it no longer passes the ownership check; its
/// `PlayerSeason` is not read (it may be delegated). The season admin is limited by `check_backfill`.
///
/// Accounts: global, replay_log (w), session_token (optional; the program id means None), payer
/// (signer), and for the season admin also season, player_season.
/// Data: season_id (u64 LE), which must equal `replay_log.season_id`.
pub fn rewind_replay_log(accounts: &[AccountView], data: &[u8]) -> Res {
    let log = publisher_log(accounts)?;
    if season_id(data)? != log.season_id.to_le_bytes() {
        return Err(WrongSeason.into());
    }
    emit(ReplayLogRewound {
        season_id: log.season_id,
        wallet: log.wallet,
        previous_count: log.published_count,
        previous_chain: log.published_chain,
    })?;
    log.published_chain = [0; 32];
    log.published_count = 0;
    log.clear_progress();
    Ok(())
}

/// The log of both instructions above: `[global, replay_log (w), session_token (optional), payer
/// (signer)]`. The payer may act for the log's wallet: the wallet itself, a live session key of it, or
/// `global.season_admin` (ruling I) when `check_backfill` allows it.
#[inline(always)]
fn publisher_log(accounts: &[AccountView]) -> Res<&mut ReplayLog> {
    check_publisher(accounts)?;
    open(&accounts[1])
}
#[inline(never)]
fn check_publisher(accounts: &[AccountView]) -> Res {
    let [global, log_account, session_token, payer, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let global = open::<GlobalConfig>(global)?;
    let log = open::<ReplayLog>(log_account)?;
    check_replay_log_address(log_account, log)?;
    let player = check_session(session_token, payer, &log.wallet);
    if player.is_err() && same(key(payer), &global.season_admin) {
        return check_backfill(accounts, log);
    }
    player
}
/// What the season admin may write (ruling T): the log of a player who still needs replays, while the
/// season is Ending. It can never break a log that already matches, so it can neither disqualify a
/// player who published everything nor block a claim; from Claimable on only the player writes.
///
/// Accounts 4 and 5: season, player_season. The player must be back on the base layer: a delegated
/// account is owned by the delegation program and its base copy is stale.
#[inline(never)]
fn check_backfill(accounts: &[AccountView], log: &ReplayLog) -> Res {
    let [_, _, _, _, season_account, player_account, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    owned(season_account)?;
    owned(player_account)?;
    let season = open::<SeasonConfig>(season_account)?;
    let player = open::<PlayerSeason>(player_account)?;
    if !same(key(season_account), &log.season) || !same(&player.wallet, &log.wallet) {
        return Err(WrongSeason.into());
    }
    check_player(player_account, player, &log.season_id.to_le_bytes())?;
    if season.state != SeasonState::Ending {
        return Err(InvalidSeasonState.into());
    }
    if log.matches(player) {
        return Err(Unauthorized.into());
    }
    Ok(())
}
