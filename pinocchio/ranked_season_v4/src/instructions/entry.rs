//! Player payments into the vault: entering a season and buying back in.
use super::*;

/// Accounts: global, season (w), player (signer, w, pays rent), player_season (w), skr_mint,
/// player_token (w), season_vault (w), vault_authority, system_program, token_program,
/// instructions_sysvar, replay_log (w, `["replay_log", season, player]`, created here).
/// Data: season_id (u64 LE) then `EntryTicket`. The instruction immediately before this one must be an
/// ed25519 verification by `global.battle_signer` over `ENTRY_DOMAIN || program id || ticket`.
pub fn enter_season(accounts: &[AccountView], data: &[u8]) -> Res {
    let [global, season_account, player, player_account, mint, player_token, vault, vault_authority, _, _, instructions, log_account, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let id = season_id(data)?;
    let ticket_bytes = data.get(8..).ok_or(Fail::InvalidInstructionData)?;
    let ticket: &EntryTicket = args(ticket_bytes)?;
    let global = open::<GlobalConfig>(global)?;
    let season = season(season_account, data)?;
    check_token(player_token, mint, Some(key(player)))?;
    authorized(vault, &season.vault)?;
    check_vault(season, mint, vault, vault_authority)?;

    let now = now()?;
    if global.paused {
        return Err(ProtocolPaused.into());
    }
    if season.state != SeasonState::Registration {
        return Err(InvalidSeasonState.into());
    }
    if now < season.registration_start || now > season.registration_end {
        return Err(RegistrationClosed.into());
    }
    if season.player_count >= season.max_players {
        return Err(SeasonFull.into());
    }

    // The server vouches for the wallet, season and base snapshot; the player cannot choose their
    // own strength score.
    if ticket.season_id != season.season_id || !same(&ticket.wallet, key(player)) {
        return Err(InvalidAttestation.into());
    }
    if now > ticket.expires_at {
        return Err(AttestationExpired.into());
    }
    check_attestation(
        instructions,
        &global.battle_signer,
        ENTRY_DOMAIN,
        ticket_bytes,
    )?;
    if ticket.base_strength_score == 0 || is_zero(&ticket.defense_layout_hash) {
        return Err(InvalidBaseSnapshot.into());
    }

    let economy = &season.economy;
    let hp = economy.raw(economy.entry_hp_q).map_err(econ_error)?;
    let pool = economy.raw(economy.entry_pool_q).map_err(econ_error)?;
    let price = economy.entry_price().map_err(econ_error)?;

    // One entry per wallet: an existing account must never be overwritten.
    if !pow_kit::empty(player_account) || !pow_kit::empty(log_account) {
        return Err(AlreadyEntered.into());
    }
    let player_bump = create(
        player,
        player_account,
        PlayerSeason::TOTAL_LEN,
        &[PLAYER_SEED, id, key(player)],
    )?;
    let log_bump = create(
        player,
        log_account,
        ReplayLog::TOTAL_LEN,
        &[REPLAY_LOG_SEED, key(season_account), key(player)],
    )?;
    token_transfer(&[player_token, mint, vault, player], price, &[])?;

    let Some(count) = season.player_count.checked_add(1) else {
        return Err(MathOverflow.into());
    };
    season.player_count = count;
    add!(season.gross_pool, pool)?;
    add!(season.total_hp_created, hp)?;

    // Every other field starts at zero.
    let state = fresh::<PlayerSeason>(player_account)?;
    state.season = *key(season_account);
    state.wallet = *key(player);
    state.current_hp = hp;
    state.score_reached_at = now;
    state.base_strength_score = ticket.base_strength_score;
    state.defense_layout_hash = ticket.defense_layout_hash;
    state.bump = player_bump;
    let log = fresh::<ReplayLog>(log_account)?;
    log.season = *key(season_account);
    log.wallet = *key(player);
    log.season_id = season.season_id;
    log.bump = log_bump;
    Ok(())
}

/// Vengeance re-buy. Runs on the base layer: the player's `PlayerSeason` must be owned by this program,
/// i.e. undelegated from the Ephemeral Rollup (a delegated account is owned by the delegation program).
///
/// Accounts: global, season (w), player_season (w), player (signer, w), player_token (w), season_vault
/// (w), team_treasury (w), skr_mint, token_program.
/// Data: season_id (u64 LE).
///
/// Pays `rebuy_hp + rebuy_pool` into the vault and `rebuy_fee` to the team treasury, both as
/// TransferChecked signed by the player, then restores HP and grants the re-buy perks.
pub fn rebuy(accounts: &[AccountView], data: &[u8]) -> Res {
    let [global, season_account, player_account, player, player_token, vault, treasury, mint, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let global = open::<GlobalConfig>(global)?;
    let season = season(season_account, data)?;
    authorized(mint, &season.skr_mint)?;
    authorized(vault, &season.vault)?;
    if !same(&season.team_treasury, key(treasury)) {
        return Err(InvalidTreasury.into());
    }
    check_token(player_token, mint, Some(key(player)))?;
    check_token(vault, mint, None)?;
    check_token(treasury, mint, None)?;

    let state = open::<PlayerSeason>(player_account)?;
    check_player(player_account, state, season_id(data)?)?;
    authorized(season_account, &state.season)?;
    authorized(player, &state.wallet)?;

    let now = now()?;
    if global.paused {
        return Err(ProtocolPaused.into());
    }
    if season.state != SeasonState::Active {
        return Err(InvalidSeasonState.into());
    }
    if now >= season.gameplay_end {
        return Err(SeasonEnded.into());
    }
    if state.is_terminal() {
        return Err(AlreadyTerminal.into());
    }
    if state.current_hp != 0 {
        return Err(NotEliminated.into());
    }
    let economy = &season.economy;
    // `max_rebuys` is at most 2, so `k` below is 0 or 1.
    let k = state.rebuys as usize;
    if state.rebuys >= economy.max_rebuys || k > 1 {
        return Err(RebuyLimitReached.into());
    }
    // Locked through `locked_until` inclusive, as in `reserve_attack`.
    if state.locked_until >= now {
        return Err(DefenderLocked.into());
    }

    let hp = economy.raw(economy.rebuy_hp_q[k]).map_err(econ_error)?;
    let pool = economy.raw(economy.rebuy_pool_q[k]).map_err(econ_error)?;
    let fee = economy.raw(economy.rebuy_fee_q[k]).map_err(econ_error)?;
    let (Some(to_vault), Some(forgiven), Some(shield)) = (
        hp.checked_add(pool),
        state.forgiven_lives.checked_add(1),
        now.checked_add(economy.rebuy_shield_secs as i64),
    ) else {
        return Err(MathOverflow.into());
    };
    token_transfer(&[player_token, mint, vault, player], to_vault, &[])?;
    token_transfer(&[player_token, mint, treasury, player], fee, &[])?;

    let nth = k as u8 + 1;
    state.current_hp = hp;
    state.rebuys = nth;
    state.forgiven_lives = forgiven;
    state.life_hp_lost = 0;
    if shield > state.shield_until {
        state.shield_until = shield;
    }
    add!(season.gross_pool, pool)?;
    add!(season.total_hp_created, hp)?;
    add!(season.direct_fees_paid, fee)?;

    emit(Rebought {
        wallet: state.wallet,
        nth,
        hp,
        pool,
        fee,
    })
}
