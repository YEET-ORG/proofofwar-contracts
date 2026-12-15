//! Closing a season's books and paying it out.
use super::*;
use crate::economy::{player_payout, settle};

/// Ending -> Claimable, step 2 of settlement. Permissionless: any signer, since every amount is
/// computed on-chain and the team share can only go to `season.team_treasury`.
///
/// Requires every player to be processed in the current ranking epoch (`processed_count ==
/// player_count`). Closes the books with `economy::settle`: players are owed all HP ever created plus,
/// when anyone won, the net pool; the rest of the vault (pool fee, the unwon pool when nobody
/// qualified, and any surplus) goes to the team treasury here, exactly once, because the state leaves
/// `Ending`. `VaultInsolvent` if the vault cannot cover what players are owed; a shortfall smaller
/// than the team's share only reduces the team's transfer.
///
/// Refused while the protocol is paused (`ProtocolPaused`), so nobody can open competitive claims and pay the team
/// while the operator pauses an `Ending` season to refund it (`emergency_cancel_season` needs that pause). Claims and
/// refunds that are already open do not read the pause.
///
/// Accounts: global, caller (signer), season (w), season_vault (w), vault_authority, skr_mint,
/// team_treasury (w), token_program. Data: season_id (u64 LE).
pub fn mark_claimable(accounts: &[AccountView], data: &[u8]) -> Res {
    let [global, _, season_account, vault, vault_authority, mint, treasury, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    if open::<GlobalConfig>(global)?.paused {
        return Err(ProtocolPaused.into());
    }
    let season = season(season_account, data)?;
    check_vault(season, mint, vault, vault_authority)?;
    check_treasury(season, treasury, mint)?;

    // A cancelled season goes straight to Claimable and never passes through Ending.
    if season.state != SeasonState::Ending || season.cancelled {
        return Err(InvalidSeasonState.into());
    }
    if season.processed_count != season.player_count {
        return Err(RankingIncomplete.into());
    }

    let books = settle(
        &season.economy,
        season.gross_pool,
        season.total_hp_created,
        season.player_count,
        season.qualified_count,
        token_amount(vault)?,
    )
    .map_err(econ_error)?;
    season.pool_fee = books.pool_fee;
    season.surplus_paid = books.surplus;
    open_claims(season, now()?)?;
    pay_from_vault(
        season,
        &[vault, mint, treasury, vault_authority],
        books.team_amount,
    )?;

    emit(SeasonClaimableV4 {
        season_id: season.season_id,
        claim_start: season.claim_start,
        claim_deadline: season.claim_deadline,
        pool_fee: books.pool_fee,
        pool_net: books.pool_net,
        winners: books.winners,
        surplus_paid: books.surplus,
        shortfall: books.shortfall,
        team_amount: books.team_amount,
    })
}

/// The season's team treasury, still an account of the season's mint.
#[inline(never)]
fn check_treasury(season: &SeasonConfig, treasury: &AccountView, mint: &AccountView) -> Res {
    if !same(&season.team_treasury, key(treasury)) {
        return Err(InvalidTreasury.into());
    }
    check_token(treasury, mint, None)
}

/// A player takes their season payout from the vault during the claim window.
///
/// Settled season: `current_hp + loot`, plus the bracket prize when the player holds rank `1..=M` in
/// the season's current ranking epoch (a rank left from an epoch that `reset_ranking` discarded never
/// pays). Cancelled season: a refund of `economy.entry_price()`. Terminal: a player claims or is swept
/// at most once. If the vault holds less than the payout the claim fails with `VaultInsolvent` and
/// the player stays non-final (never a silent partial payout); a top-up makes it retryable.
///
/// Replays: a player is paid only when every battle they were paid for is published, unaltered and in
/// order (`ReplayLog` matches `battle_chain`, `ReplaysUnpublished` otherwise). A player with no battles
/// passes trivially (both chains are still zero). The claim closes the `ReplayLog` and refunds its rent
/// to the player.
///
/// Accounts: season (w), player_season (w), player (signer, w: receives the ReplayLog rent), skr_mint,
/// season_vault (w), vault_authority, player_token (w, SKR account owned by the player), token_program,
/// replay_log (w).
/// Data: season_id (u64 LE).
pub fn claim(accounts: &[AccountView], data: &[u8]) -> Res {
    payout(accounts, data, false)
}

/// After the claim deadline, anyone may move an unclaimed player's payout (the same amount `claim`
/// would have paid) to the team treasury. Terminal like `claim`: a player is swept at most once and a
/// claimed player cannot be swept.
///
/// The player's `ReplayLog` is closed and its rent goes to the player's wallet (not the caller).
///
/// Accounts: season (w), player_season (w), caller (signer), skr_mint, season_vault (w),
/// vault_authority, team_treasury (w, must equal `season.team_treasury`), token_program,
/// replay_log (w), wallet (w, must equal `player_season.wallet`; receives the ReplayLog rent).
/// Data: season_id (u64 LE).
pub fn sweep_expired_player(accounts: &[AccountView], data: &[u8]) -> Res {
    payout(accounts, data, true)
}

#[inline(never)]
fn payout(accounts: &[AccountView], data: &[u8], sweep: bool) -> Res {
    let [season_account, player_account, signer, mint, vault, vault_authority, destination, _, log_account, rest @ ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let wallet = match (sweep, rest) {
        (true, [wallet, ..]) => wallet,
        _ => signer,
    };
    let season = season(season_account, data)?;
    check_vault(season, mint, vault, vault_authority)?;
    let player = open::<PlayerSeason>(player_account)?;
    if !same(&player.season, key(season_account)) {
        return Err(WrongSeason.into());
    }
    check_player(player_account, player, season_id(data)?)?;

    if season.state != SeasonState::Claimable {
        return Err(InvalidSeasonState.into());
    }
    if player.is_terminal() {
        return Err(AlreadyTerminal.into());
    }
    // `rank` is only meaningful for a player processed in the current ranking epoch.
    let rank = (player.processed_epoch == season.ranking_epoch).then_some(player.rank);
    let amount = player_payout(
        &season.economy,
        season.cancelled,
        season.gross_pool,
        season.player_count,
        season.qualified_count,
        player.current_hp,
        player.loot,
        rank,
    )
    .map_err(econ_error)?;
    // Never pay short: a vault that cannot cover this payout refuses the claim and leaves the player
    // non-final, so the vault can be topped up and the claim retried.
    if token_amount(vault)? < amount {
        return Err(VaultInsolvent.into());
    }

    authorized(wallet, &player.wallet)?;
    if sweep {
        check_treasury(season, destination, mint)?;
    } else {
        check_token(destination, mint, Some(key(wallet)))?;
    }
    let published = replay_log(log_account, season_account, &player.wallet)?.matches(player);
    let now = now()?;
    if sweep {
        if now <= season.claim_deadline {
            return Err(ClaimWindowOpen.into());
        }
        player.expired_swept = true;
        add!(season.swept_total, amount)?;
    } else {
        // Cancellation refunds the entry independently of any competitive result.
        if !season.cancelled && !published {
            return Err(ReplaysUnpublished.into());
        }
        if now < season.claim_start {
            return Err(ClaimWindowNotOpen.into());
        }
        if now > season.claim_deadline {
            return Err(ClaimExpired.into());
        }
        player.claimed = true;
        add!(season.claimed_total, amount)?;
    }
    pay_from_vault(season, &[vault, mint, destination, vault_authority], amount)?;
    close(log_account, wallet)?;

    let (season_id, wallet) = (season.season_id, player.wallet);
    if sweep {
        emit(PlayerSwept {
            season_id,
            wallet,
            amount,
        })
    } else {
        emit(PlayerClaimed {
            season_id,
            wallet,
            amount,
        })
    }
}

/// Claimable -> Closed once the claim window has expired. Season-admin only.
///
/// Sweeps any remaining SKR balance in `season_vault` to `season.team_treasury`, closes both the
/// SPL `season_vault` and `season_runtime` (returning their rent to `season_admin`), and moves the
/// season to `SeasonState::Closed`. Once closed, `claim` and `sweep_expired_player` are permanently
/// rejected, and every player's `PlayerSeason` (plus any unclosed `ReplayLog`) can be closed via
/// `close_player_season` to return its rent to the player's wallet.
///
/// Accounts: global, season_admin (signer, w), season (w), season_runtime (w), season_vault (w),
/// vault_authority, skr_mint, team_treasury (w), token_program. Data: season_id (u64 LE).
pub fn close_season(accounts: &[AccountView], data: &[u8]) -> Res {
    let [global, admin, season_account, runtime_account, vault, vault_authority, mint, treasury, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let global = open::<GlobalConfig>(global)?;
    authorized(admin, &global.season_admin)?;
    let season = season(season_account, data)?;
    match season.state {
        SeasonState::Draft => {}
        SeasonState::Claimable => {
            if now()? <= season.claim_deadline {
                return Err(ClaimWindowOpen.into());
            }
        }
        _ => return Err(InvalidSeasonState.into()),
    }
    let runtime = open::<SeasonRuntime>(runtime_account)?;
    authorized(season_account, &runtime.season)?;
    check_vault(season, mint, vault, vault_authority)?;
    check_treasury(season, treasury, mint)?;

    let dust_swept = token_amount(vault)?;
    pay_from_vault(season, &[vault, mint, treasury, vault_authority], dust_swept)?;
    close_vault(season, &[vault, admin, vault_authority])?;
    let season_id = season.season_id;
    season.state = SeasonState::Closed;
    close(runtime_account, admin)?;

    emit(SeasonClosed {
        season_id,
        dust_swept,
    })
}

/// Closes a `PlayerSeason` (and its `ReplayLog`, if still open) once the season is `Closed`,
/// returning all rent lamports directly to `player.wallet`. Permissionless: any signer may crank it.
///
/// Accounts: season, player_season (w), wallet (w, must equal `player_season.wallet`),
/// caller (signer), replay_log (w). Data: season_id (u64 LE).
pub fn close_player_season(accounts: &[AccountView], data: &[u8]) -> Res {
    let [season_account, player_account, wallet, _, log_account, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let season = season(season_account, data)?;
    if season.state != SeasonState::Closed {
        return Err(InvalidSeasonState.into());
    }
    let player = open::<PlayerSeason>(player_account)?;
    if !same(&player.season, key(season_account)) {
        return Err(WrongSeason.into());
    }
    check_player(player_account, player, season_id(data)?)?;
    let player_wallet = player.wallet;
    authorized(wallet, &player_wallet)?;
    check_pda(
        &PROGRAM,
        log_account,
        &[REPLAY_LOG_SEED, key(season_account), &player_wallet],
    )?;
    if log_account.owned_by(&PROGRAM) {
        replay_log(log_account, season_account, &player_wallet)?;
        close(log_account, wallet)?;
    }
    close(player_account, wallet)
}
