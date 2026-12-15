//! Season lifecycle up to the end of gameplay: Draft -> Registration -> Active -> Ending, or cancelled.
use super::*;

/// Accounts: global, season_admin (signer, w), season (w), season_runtime (w), team_treasury,
/// vault_authority, skr_mint, season_vault (w), token_program, system_program.
/// Data: season_id (u64 LE) then `CreateSeasonArgsV4`.
pub fn create_season(accounts: &[AccountView], data: &[u8]) -> Res {
    let [global, admin, season_account, runtime_account, treasury, vault_authority, mint, vault, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let id = season_id(data)?;
    let arg_bytes = data.get(8..).ok_or(Fail::InvalidInstructionData)?;
    let args: &CreateSeasonArgsV4 = args(arg_bytes)?;

    // Authorize before allocating anything.
    let global = open::<GlobalConfig>(global)?;
    if !same(key(admin), &global.season_admin) {
        return Err(Unauthorized.into());
    }
    authorized(mint, &global.skr_mint)?;
    if global.paused {
        return Err(ProtocolPaused.into());
    }
    check_season_args(args)?;

    // The treasury must be the token account named in the args, holding the SKR mint.
    if !same(key(treasury), &args.team_treasury)
        || !treasury.owned_by(&SPL_TOKEN)
        || check_token(treasury, mint, None).is_err()
    {
        return Err(InvalidTreasury.into());
    }
    // Refuse to re-create (and overwrite) an existing season or runtime.
    if !pow_kit::empty(season_account) || !pow_kit::empty(runtime_account) {
        return Err(InvalidSeasonState.into());
    }

    let season_bump = create(
        admin,
        season_account,
        SeasonConfig::TOTAL_LEN,
        &[SEASON_SEED, id, &[]],
    )?;
    let runtime_bump = create(
        admin,
        runtime_account,
        SeasonRuntime::TOTAL_LEN,
        &[RUNTIME_SEED, id, &[]],
    )?;
    let vault_authority_bump =
        pow_kit::bump(&PROGRAM, vault_authority, &[VAULT_AUTHORITY_SEED, id])?;
    create_for(admin, vault, 165, &SPL_TOKEN, &[SEASON_VAULT_SEED, id, &[]])?;
    // InitializeAccount3 { owner }
    let mut initialize = [18; 33];
    initialize[1..].copy_from_slice(key(vault_authority));
    invoke(&SPL_TOKEN, &[vault, mint], 0b01, 0, &initialize, &[])?;

    let config_hash = sha(&[arg_bytes, id]);
    let season_id = pow_kit::u64_at(id, 0);
    // Every other field starts at zero (`SeasonState::Draft` too).
    let season = fresh::<SeasonConfig>(season_account)?;
    season.global = GLOBAL;
    season.season_id = season_id;
    season.skr_mint = global.skr_mint;
    season.team_treasury = args.team_treasury;
    season.vault = *key(vault);
    season.config_hash = config_hash;
    season.economy = args.economy;
    season.min_players = args.min_players;
    season.max_players = args.max_players;
    season.registration_start = args.registration_start;
    season.registration_end = args.registration_end;
    season.gameplay_start = args.gameplay_start;
    season.gameplay_end = args.gameplay_end;
    season.bump = season_bump;
    season.vault_authority_bump = vault_authority_bump;
    season.ranking_epoch = 1;
    let runtime = fresh::<SeasonRuntime>(runtime_account)?;
    runtime.season = *key(season_account);
    runtime.season_id = season_id;
    runtime.config_hash = config_hash;
    runtime.bump = runtime_bump;
    sync_runtime(runtime, season, global);
    Ok(())
}

/// Copies what the rollup needs of the season and the global config.
#[inline(never)]
fn sync_runtime(runtime: &mut SeasonRuntime, season: &SeasonConfig, global: &GlobalConfig) {
    runtime.season_admin = global.season_admin;
    runtime.battle_signer = global.battle_signer;
    runtime.gameplay_start = season.gameplay_start;
    runtime.gameplay_end = season.gameplay_end;
    runtime.economy = season.economy;
}

/// The economy, the population bounds and the timeline.
#[inline(always)]
fn check_season_args(args: &CreateSeasonArgsV4) -> Res {
    if args.economy.validate().is_err() {
        return Err(InvalidAmount.into());
    }
    if args.min_players == 0 || args.max_players < args.min_players {
        return Err(InvalidPopulation.into());
    }
    // Every price must be representable, so an overflowing base_unit fails at create time.
    if args.economy.entry_price().is_err()
        || args.economy.rebuy_price(1).is_err()
        || args.economy.rebuy_price(2).is_err()
    {
        return Err(InvalidAmount.into());
    }
    if is_zero(&args.team_treasury) {
        return Err(InvalidAuthority.into());
    }
    if args.registration_start >= args.registration_end
        || args.registration_end > args.gameplay_start
        || args.gameplay_start >= args.gameplay_end
    {
        return Err(InvalidTimeline.into());
    }
    Ok(())
}

/// `[global, season (w), season_runtime (w), signer]` of the three steps below.
struct Step<'a> {
    global: &'a GlobalConfig,
    season: &'a mut SeasonConfig,
    runtime: &'a mut SeasonRuntime,
    signer: &'a AccountView,
}
#[inline(always)]
fn step<'a>(accounts: &'a [AccountView], data: &[u8]) -> Res<Step<'a>> {
    let [global, season_account, runtime, signer, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let global = open::<GlobalConfig>(global)?;
    let season = season(season_account, data)?;
    let runtime = open::<SeasonRuntime>(runtime)?;
    authorized(season_account, &runtime.season)?;
    Ok(Step {
        global,
        season,
        runtime,
        signer,
    })
}

/// Draft -> Registration. Accounts: global, season (w), season_runtime (w), season_admin (signer).
/// Data: season_id (u64 LE).
pub fn open_registration(accounts: &[AccountView], data: &[u8]) -> Res {
    let Step {
        global,
        season,
        signer,
        ..
    } = step(accounts, data)?;
    authorized(signer, &global.season_admin)?;
    if global.paused {
        return Err(ProtocolPaused.into());
    }
    if season.state != SeasonState::Draft {
        return Err(InvalidSeasonState.into());
    }
    if now()? > season.registration_end {
        return Err(RegistrationClosed.into());
    }
    season.state = SeasonState::Registration;
    Ok(())
}

/// Registration -> Active once `gameplay_start` has passed and `min_players` entered. Permissionless:
/// any signer, since the contract checks the time and the head count and copies everything else from
/// the global config and the season.
///
/// Accounts: global, season (w), season_runtime (w), caller (signer). Data: season_id (u64 LE).
pub fn start_season(accounts: &[AccountView], data: &[u8]) -> Res {
    let Step {
        global,
        season,
        runtime,
        ..
    } = step(accounts, data)?;
    if global.paused {
        return Err(ProtocolPaused.into());
    }
    if season.state != SeasonState::Registration {
        return Err(InvalidSeasonState.into());
    }
    if now()? < season.gameplay_start {
        return Err(SeasonNotStarted.into());
    }
    if season.player_count < season.min_players {
        return Err(MinimumPlayersNotReached.into());
    }
    season.state = SeasonState::Active;
    runtime.paused = false;
    sync_runtime(runtime, season, global);
    Ok(())
}

/// Registration closed below `min_players`: the season is cancelled and every entry refundable.
/// Permissionless once `registration_end` has passed so entrants can always recover refunds.
///
/// Accounts: global, season (w), season_runtime (w), caller (signer). Data: season_id (u64 LE).
pub fn cancel_underfunded_season(accounts: &[AccountView], data: &[u8]) -> Res {
    let Step { season, .. } = step(accounts, data)?;
    if season.state != SeasonState::Registration {
        return Err(InvalidSeasonState.into());
    }
    let now = now()?;
    if now <= season.registration_end || season.player_count >= season.min_players {
        return Err(MinimumPlayersReached.into());
    }
    season.cancelled = true;
    open_claims(season, now)
}

/// Active -> Ending once gameplay is over. Any signer may call it. After this nothing can change a
/// player's score (battles require `Active`), so ranking can start against a frozen field.
/// With no entrants there is nothing to rank: the season is cancelled and every entry becomes
/// claimable, exactly as `cancel_underfunded_season` does.
///
/// Accounts: global, season (w), caller (signer). Data: season_id (u64 LE).
pub fn begin_ending(accounts: &[AccountView], data: &[u8]) -> Res {
    let [_, season_account, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let season = season(season_account, data)?;
    if season.state != SeasonState::Active {
        return Err(InvalidSeasonState.into());
    }
    let now = now()?;
    // Strictly after: at exactly `gameplay_end` a final battle may still be accepted.
    if now <= season.gameplay_end {
        return Err(SeasonStillActive.into());
    }
    if season.player_count == 0 {
        season.cancelled = true;
        return open_claims(season, now);
    }
    season.state = SeasonState::Ending;
    Ok(())
}

/// Opens the claim window now. In a cancelled season a claim is a refund of the whole entry.
#[inline(never)]
pub fn open_claims(season: &mut SeasonConfig, now: i64) -> Res {
    season.claim_deadline = claim_deadline(season, now)?;
    season.claim_start = now;
    season.state = SeasonState::Claimable;
    Ok(())
}

/// The end of a claim window that starts now: at least a day.
#[inline(never)]
pub fn claim_deadline(season: &SeasonConfig, now: i64) -> Res<i64> {
    now.checked_add(i64::from(season.economy.claim_window_secs.max(86_400)))
        .ok_or(MathOverflow.into())
}

/// Rotates `season.team_treasury` on any non-closed season so a frozen, closed, or rotated
/// treasury token account can never trap team fees, expired sweeps, or vault dust.
///
/// Authorized: `global.upgrade_authority` or `global.treasury_authority`. Not `global.season_admin`: that
/// key lives on the game server, and whoever names the treasury receives every fee, sweep and unwon pool.
/// Accounts (5): global, season (w), authority (signer), new_treasury (SPL token account of skr_mint),
/// skr_mint. Data (8): season_id (u64 LE).
pub fn set_season_treasury(accounts: &[AccountView], data: &[u8]) -> Res {
    let [global, season_account, authority, new_treasury, mint, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let global = open::<GlobalConfig>(global)?;
    let ok = same(key(authority), &global.upgrade_authority)
        || same(key(authority), &global.treasury_authority);
    if !ok {
        return Err(Unauthorized.into());
    }
    let season = season(season_account, data)?;
    if season.state == SeasonState::Closed {
        return Err(InvalidSeasonState.into());
    }
    authorized(mint, &season.skr_mint)?;
    if check_token(new_treasury, mint, None).is_err() {
        return Err(InvalidTreasury.into());
    }
    season.team_treasury = *key(new_treasury);
    Ok(())
}

/// Emergency abort escape hatch: cancels a season and opens 100% entry refunds (`Claimable` with
/// `cancelled = true`), ensuring player funds and remaining vault balances can never be trapped.
///
/// - Allowed in `Registration` anytime (even if `player_count >= min_players`, e.g. pre-start exploit).
/// - Allowed in `Active` or `Ending` ONLY while `global.paused == true` and `season_runtime` is back
///   on Solana L1 (enforced by `SEASON_STEP`'s `.program(&[0, 1, 2])`).
///
/// A player can only claim from the base layer, and this instruction cannot see who is still on the rollup.
/// So a season that was `Active` opens refunds at once but without a deadline (`NO_DEADLINE`): nobody can be
/// swept and the season cannot close until `mark_unqualified` has counted every player back, which starts the
/// claim window. Delegation needs `Active`, so nobody can leave again. Players already ranked or marked in
/// `Ending` were on the base layer then and stay counted.
///
/// Authorized: `global.upgrade_authority` or `global.season_admin`.
/// Accounts (4): global, season (w), season_runtime (w), authority (signer). Data (8): season_id (u64 LE).
pub fn emergency_cancel_season(accounts: &[AccountView], data: &[u8]) -> Res {
    let Step {
        global,
        season,
        runtime,
        signer,
    } = step(accounts, data)?;
    let ok = same(key(signer), &global.upgrade_authority)
        || same(key(signer), &global.season_admin);
    if !ok {
        return Err(Unauthorized.into());
    }
    // No player has been delegated before `Active`.
    let all_home = season.state == SeasonState::Registration
        || season.processed_count == season.player_count;
    match season.state {
        SeasonState::Registration => {}
        SeasonState::Active | SeasonState::Ending => {
            if !global.paused {
                return Err(InvalidSeasonState.into());
            }
        }
        SeasonState::Draft | SeasonState::Claimable | SeasonState::Closed => {
            return Err(InvalidSeasonState.into());
        }
    }
    season.cancelled = true;
    runtime.paused = true;
    open_claims(season, now()?)?;
    if !all_home {
        season.claim_deadline = NO_DEADLINE;
    }
    Ok(())
}
