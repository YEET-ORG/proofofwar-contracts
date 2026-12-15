//! Attacks. These run on the Ephemeral Rollup, where `SeasonConfig` is not reachable: `SeasonRuntime`
//! carries what they need of it.
use super::*;
use crate::economy::{attacks_allowed, battle_outcome, day_index};

/// Reserves an attack on `defender` and locks that base for `RESERVATION_SECONDS`.
///
/// Accounts: season_runtime, player_season (w, the attacker), defender (w, its combat lock is set),
/// session_token (optional; the program id means None), signer (w, signer).
///
/// Data: `reservation_id: u64`, `defender: Pubkey` (the defender's wallet),
/// `expected_defender_layout_hash: [u8; 32]` (the layout the attacker was offered; spec §6.3).
///
/// A defender who recommitted between the offer and this reservation fails it with
/// `DefenderLayoutChanged` before anything is written, so no attack is spent.
///
/// An eliminated attacker (HP 0) may still reserve (Q1). The server enforces once-per-pair.
pub fn reserve_attack(accounts: &[AccountView], data: &[u8]) -> Res {
    let [runtime, player_account, defender_account, session_token, signer, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let Ok(data) = <&[u8; 72]>::try_from(data) else {
        return Err(Fail::InvalidInstructionData);
    };
    let reservation_id = pow_kit::u64_at(data, 0);
    let defender_wallet = pow_kit::key_at(data, 8);
    let expected_layout = pow_kit::key_at(data, 40);

    let runtime = open::<SeasonRuntime>(runtime)?;
    different(player_account, defender_account)?;
    let player = open::<PlayerSeason>(player_account)?;
    let defender = open::<PlayerSeason>(defender_account)?;
    same_season(runtime, player)?;
    same_season(runtime, defender)?;
    check_session(session_token, signer, &player.wallet)?;

    let now = now()?;
    if runtime.paused {
        return Err(ProtocolPaused.into());
    }
    if now < runtime.gameplay_start {
        return Err(SeasonNotStarted.into());
    }
    if now > runtime.gameplay_end {
        return Err(SeasonEnded.into());
    }
    // Defence in depth: this runs where SeasonConfig (and the ranking epoch) is not reachable, so any
    // player ever processed (`processed_epoch != 0`) is rejected. Processed players are undelegated anyway.
    if player.processed_epoch != 0
        || defender.processed_epoch != 0
        || player.is_terminal()
        || defender.is_terminal()
    {
        return Err(AlreadyTerminal.into());
    }
    // Q1: the attacker's own HP is deliberately not checked. Only the target must be alive.
    if defender.current_hp == 0 {
        return Err(PlayerEliminated.into());
    }
    if player.reservation_active {
        return Err(ReservationAlreadyActive.into());
    }
    // `attacks_used` counts reservations and is never refunded, so clear/re-reserve loops spend
    // the allowance instead of holding a base for free.
    let used = player.attacks_used;
    if used >= attacks_allowed(&runtime.economy, now, runtime.gameplay_start, player.rebuys) {
        return Err(AttackLimitReached.into());
    }
    if !same(defender_wallet, &defender.wallet) {
        return Err(InvalidReservation.into());
    }
    // The battle will be settled against the defender's committed layout (complete_battle), so it
    // must still be the one the attacker was shown.
    if !same(expected_layout, &defender.defense_layout_hash) {
        return Err(DefenderLayoutChanged.into());
    }
    if same(&player.wallet, &defender.wallet) {
        return Err(CannotAttackSelf.into());
    }
    if now < defender.shield_until {
        return Err(DefenderShielded.into());
    }
    // Locked through `locked_until` inclusive, whoever holds the lock.
    if defender.locked_until >= now {
        return Err(DefenderLocked.into());
    }
    check_close_match(player.base_strength_score, defender.base_strength_score)?;
    if reservation_id <= player.last_battle_id {
        return Err(ReplayDetected.into());
    }

    let Some(expires_at) = now.checked_add(RESERVATION_SECONDS) else {
        return Err(MathOverflow.into());
    };
    // Below the allowance, so this cannot overflow.
    player.attacks_used = used.wrapping_add(1);
    player.reservation_active = true;
    player.reservation_id = reservation_id;
    player.reserved_defender = *defender_wallet;
    player.reservation_expires_at = expires_at;
    defender.locked_by = player.wallet;
    defender.locked_until = expires_at;
    Ok(())
}

#[inline(never)]
fn different(a: &AccountView, b: &AccountView) -> Res {
    if same(key(a), key(b)) {
        return Err(CannotAttackSelf.into());
    }
    Ok(())
}
#[inline(never)]
pub fn same_season(runtime: &SeasonRuntime, player: &PlayerSeason) -> Res {
    if !same(&runtime.season, &player.season) {
        return Err(WrongSeason.into());
    }
    Ok(())
}

/// Settles one battle between two player PDAs (spec section 5). No tokens move: value only shifts
/// from the defender's `current_hp` to the attacker's `loot`.
///
/// Every check runs before any mutation, in this order: account constraints, session auth, the
/// attestation fields, the ed25519 signature.
///
/// Accounts: season_runtime (battles never write it), attacker (w), defender (w), session_token
/// (optional; the program id means None), signer (w, signer), instructions sysvar.
///
/// Data: `BattleAttestation`.
pub fn complete_battle(accounts: &[AccountView], data: &[u8]) -> Res {
    let [runtime, attacker_account, defender_account, session_token, signer, instructions, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let attestation: &BattleAttestation = args(data)?;
    let runtime = open::<SeasonRuntime>(runtime)?;
    different(attacker_account, defender_account)?;
    let attacker = open::<PlayerSeason>(attacker_account)?;
    let defender = open::<PlayerSeason>(defender_account)?;
    same_season(runtime, attacker)?;
    same_season(runtime, defender)?;
    // Defence in depth, as in `reserve_attack`.
    if attacker.processed_epoch != 0 || defender.processed_epoch != 0 {
        return Err(AlreadyTerminal.into());
    }
    check_session(session_token, signer, &attacker.wallet)?;

    let now = now()?;
    if runtime.paused {
        return Err(ProtocolPaused.into());
    }
    if now > runtime.gameplay_end {
        return Err(SeasonEnded.into());
    }
    if !same(&attestation.attacker, &attacker.wallet)
        || !same(&attestation.defender, &defender.wallet)
        || !same(&attestation.session_signer, key(signer))
    {
        return Err(InvalidAttestation.into());
    }
    if attestation.season_id != runtime.season_id {
        return Err(WrongSeason.into());
    }
    if !same(&attestation.config_hash, &runtime.config_hash) {
        return Err(InvalidAttestation.into());
    }
    if !attacker.reservation_active
        || attacker.reservation_id != attestation.reservation_id
        || !same(&attacker.reserved_defender, &defender.wallet)
    {
        return Err(InvalidReservation.into());
    }
    if now > attacker.reservation_expires_at {
        return Err(ReservationExpired.into());
    }
    if attestation.expires_at < now {
        return Err(AttestationExpired.into());
    }
    let stars = attestation.stars;
    if stars > 3
        || attestation.destruction_bps > BPS_DENOMINATOR
        || attestation.army_deployed_bps > BPS_DENOMINATOR
    {
        return Err(InvalidBattleResult.into());
    }
    if attestation.battle_id <= attacker.last_battle_id
        || attestation.nonce <= attacker.last_attestation_nonce
    {
        return Err(ReplayDetected.into());
    }
    // The battle was fought on the layout the defender committed (spec §6.3). A zero hash means no
    // layout was ever committed, so nothing can be settled against it.
    if !same(
        &attestation.defender_layout_hash,
        &defender.defense_layout_hash,
    ) || is_zero(&attestation.defender_layout_hash)
    {
        return Err(DefenseLayoutMismatch.into());
    }
    let completed_at = attestation.completed_at;
    let lifetime = attestation.expires_at.checked_sub(completed_at);
    if is_zero(&attestation.army_hash)
        || is_zero(&attestation.replay_hash)
        || attestation.started_at > completed_at
        || completed_at > now.saturating_add(MAX_CLOCK_SKEW_SECONDS)
        || !lifetime.is_some_and(|l| (0..=MAX_ATTESTATION_LIFETIME_SECONDS).contains(&l))
    {
        return Err(InvalidAttestation.into());
    }
    check_close_match(attacker.base_strength_score, defender.base_strength_score)?;
    check_attestation(instructions, &runtime.battle_signer, BATTLE_DOMAIN, data)?;

    // The defender's zero-star-hold counter covers one day window; a new day starts it again.
    let day = day_index(completed_at, runtime.gameplay_start);
    // Only forward: an older-dated attestation must not reset the counter backwards.
    if day > defender.zero_hold_day {
        defender.zero_hold_day = day;
        defender.zero_holds_in_day = 0;
    }
    let Ok(outcome) = battle_outcome(
        &runtime.economy,
        stars,
        attestation.destruction_bps,
        attestation.army_deployed_bps,
        defender.current_hp,
        defender.zero_holds_in_day,
    ) else {
        return Err(InvalidBattleResult.into());
    };

    // Defender: loses HP, earns defended credit, may be shielded, and is released from the lock.
    let (Some(hp), Some(shield_end), Some(attacks_done)) = (
        defender.current_hp.checked_sub(outcome.actual_loot),
        completed_at.checked_add(outcome.shield_secs as i64),
        attacker.attacks_done.checked_add(1),
    ) else {
        return Err(MathOverflow.into());
    };
    defender.current_hp = hp;
    add!(defender.life_hp_lost, outcome.actual_loot)?;
    add!(defender.defended, outcome.defended_credit)?;
    if stars == 0 && outcome.defended_credit > 0 {
        let Some(holds) = defender.zero_holds_in_day.checked_add(1) else {
            return Err(MathOverflow.into());
        };
        defender.zero_holds_in_day = holds;
    }
    if outcome.shield_secs > 0 && shield_end > defender.shield_until {
        defender.shield_until = shield_end;
    }
    defender.release_lock(&attacker.wallet);

    // Attacker: cash is what was actually taken, the score counts the full target.
    add!(attacker.loot, outcome.actual_loot)?;
    add!(attacker.loot_score, outcome.target_loot)?;
    add!(
        attacker.destruction_sum_bps,
        attestation.destruction_bps as u64
    )?;
    attacker.attacks_done = attacks_done;
    if stars == 3 {
        let Some(count) = attacker.three_star_count.checked_add(1) else {
            return Err(MathOverflow.into());
        };
        attacker.three_star_count = count;
    }
    // The tie-break time is when the score was reached, so only a battle that raised it moves it.
    if outcome.target_loot > 0 {
        attacker.score_reached_at = completed_at;
    }
    // Fold this battle's replay, the result it was paid on and the defender layout checked above into
    // the attacker's chain (ruling A, spec §6.3). The first part is stars and both bps, in wire order.
    let result_at = core::mem::offset_of!(BattleAttestation, stars);
    attacker.battle_chain = replay_chain_step(
        &attacker.battle_chain,
        &attestation.replay_hash,
        &[
            data.get(result_at..result_at + 5)
                .ok_or(Fail::InvalidInstructionData)?,
            &outcome.actual_loot.to_le_bytes(),
            &attestation.defender_layout_hash,
        ],
    );
    attacker.last_battle_id = attestation.battle_id;
    attacker.last_attestation_nonce = attestation.nonce;
    attacker.clear_reservation();

    emit(BattleCompletedV4 {
        season_id: runtime.season_id,
        battle_id: attestation.battle_id,
        attacker: attacker.wallet,
        defender: defender.wallet,
        stars,
        destruction_bps: attestation.destruction_bps,
        army_deployed_bps: attestation.army_deployed_bps,
        actual_loot: outcome.actual_loot,
        target_loot: outcome.target_loot,
        defended_credit: outcome.defended_credit,
        shield_until: defender.shield_until,
        eliminated: outcome.eliminated,
        replay_hash: attestation.replay_hash,
        defender_layout_hash: attestation.defender_layout_hash,
    })
}

/// Clears an attacker's expired reservation and releases the defender lock if this attacker holds it.
///
/// Accounts: season_runtime, player_season (w, the attacker), defender, session_token (optional; the
/// program id means None), signer (w, signer).
///
/// When the defender is not writable or not owned by this program (undelegated, so read-only on the
/// ER; its lock, if any, has expired with the reservation) only the attacker side is cleared.
pub fn clear_expired_reservation(accounts: &[AccountView], _data: &[u8]) -> Res {
    let [runtime, player_account, defender_account, session_token, signer, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let runtime = open::<SeasonRuntime>(runtime)?;
    different(player_account, defender_account)?;
    let player = open::<PlayerSeason>(player_account)?;
    same_season(runtime, player)?;
    check_session(session_token, signer, &player.wallet)?;

    let now = now()?;
    if !player.reservation_active {
        return Err(InvalidReservation.into());
    }
    if defender_account.is_writable() && defender_account.owned_by(&PROGRAM) {
        let defender = open::<PlayerSeason>(defender_account)?;
        same_season(runtime, defender)?;
        if !same(&player.reserved_defender, &defender.wallet) {
            return Err(InvalidReservation.into());
        }
        // The lock is only ours to release; another attacker may have taken the base since.
        defender.release_lock(&player.wallet);
    }
    if now <= player.reservation_expires_at {
        return Err(ReservationStillActive.into());
    }
    player.clear_reservation();
    Ok(())
}

/// Commits the player's ranked defense layout hash (spec §6.3). An ER handler: during the season the
/// PlayerSeason is delegated to the rollup. The owner checks also let it run on the base layer for an
/// undelegated PlayerSeason; that is harmless, as vouchers and server commits are only issued for
/// delegated players.
///
/// Accounts: season_runtime, player_season (w), session_token (optional; the program id means None),
/// signer (w, signer), instructions sysvar.
///
/// Data: `layout_hash: [u8; 32]`.
///
/// Authorized either way:
///   (a) the player's wallet or a live session key for it signs, and the instruction directly before
///       this one is the battle signer's ed25519 voucher over `DEFENSE_DOMAIN || program id ||
///       season_id || wallet || layout_hash || expires_at`, unexpired (`expires_at >= now`);
///   (b) the runtime's battle signer signs itself (the crank recommitting a stale or unset defense),
///       with no voucher and no session token.
/// Both are refused while paused, after `gameplay_end`, once the player is terminal, for a zero hash,
/// and while the base is locked (`locked_until >= now`, inclusive as in reserve/complete), so a battle
/// in flight is always settled against the layout it was reserved on.
pub fn set_defense_layout(accounts: &[AccountView], data: &[u8]) -> Res {
    let [runtime, player_account, session_token, signer, instructions, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let layout_hash = arg32(data)?;
    let runtime = open::<SeasonRuntime>(runtime)?;
    let player = open::<PlayerSeason>(player_account)?;
    same_season(runtime, player)?;

    // Path (b): the battle signer itself, which never acts through a session token. Anyone else is
    // path (a): the wallet or its session key, and must bring the battle signer's voucher below.
    let by_server = same(key(signer), &runtime.battle_signer);
    if by_server {
        if !same(key(session_token), &ID) {
            return Err(Unauthorized.into());
        }
    } else {
        check_session(session_token, signer, &player.wallet)?;
    }

    let now = now()?;
    if runtime.paused {
        return Err(ProtocolPaused.into());
    }
    if now > runtime.gameplay_end {
        return Err(SeasonEnded.into());
    }
    // Player-initiated layout changes close once gameplay starts (hard-locked after Prep window).
    // The server crank (`by_server`) may still flush a pre-gameplay pending choice or repair a stale snapshot.
    if !by_server && now >= runtime.gameplay_start {
        return Err(DefenseLayoutLocked.into());
    }
    // Defence in depth, as in reserve_attack: processed players are undelegated anyway.
    if player.processed_epoch != 0 || player.is_terminal() {
        return Err(AlreadyTerminal.into());
    }
    // Zero means "no layout committed" (complete_battle refuses it), so it can never be set.
    if is_zero(layout_hash) {
        return Err(InvalidBaseSnapshot.into());
    }
    // Locked through `locked_until` inclusive: an attacker holds a reservation on this layout.
    if player.locked_until >= now {
        return Err(DefenderLocked.into());
    }
    // The voucher's expiry is read from the voucher itself, as its last 8 bytes; the battle signer must
    // have signed exactly this season, wallet and hash before them.
    if !by_server {
        let id = runtime.season_id.to_le_bytes();
        let voucher = [DEFENSE_DOMAIN, &ID, &id, &player.wallet, layout_hash];
        let valid = signed_message(instructions, &runtime.battle_signer)
            .and_then(|message| message.split_last_chunk::<8>())
            .is_some_and(|(signed, expires_at)| {
                equals(signed, &voucher) && i64::from_le_bytes(*expires_at) >= now
            });
        if !valid {
            return Err(InvalidDefenseVoucher.into());
        }
    }
    player.defense_layout_hash = *layout_hash;

    emit(DefenseLayoutSet {
        season_id: runtime.season_id,
        wallet: player.wallet,
        layout_hash: *layout_hash,
        by_server,
    })
}
