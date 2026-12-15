//! Moving accounts to the Ephemeral Rollup and back. Instruction encodings follow
//! `ephemeral-rollups-pinocchio` 0.16, whose own helpers are several times larger.
use super::*;

/// `Delegate { commit_frequency_ms: u32::MAX, seeds, validator: Some(..) }` up to the season id, the
/// second seed: an 8-byte discriminator, the frequency, the seed count and length-prefixed seeds.
const DELEGATE_PLAYER: &[u8] =
    b"\0\0\0\0\0\0\0\0\xff\xff\xff\xff\x03\0\0\0\x06\0\0\0player\x08\0\0\0";
const DELEGATE_RUNTIME: &[u8] =
    b"\0\0\0\0\0\0\0\0\xff\xff\xff\xff\x02\0\0\0\x07\0\0\0runtime\x08\0\0\0";

/// Delegates an entrant's `PlayerSeason`. `payer` signs and funds the delegation buffers. It is either
/// the player or `global.season_admin`, so the server crank can delegate every entrant after
/// `start_season` without a player signature. The PDA seeds use the wallet stored in the account.
///
/// Accounts: payer (signer, w), global, season, buffer (w), delegation_record (w),
/// delegation_metadata (w), player_season (w), owner_program, delegation_program, system_program,
/// validator (must be `global.approved_validator`). Data: season_id (u64 LE).
pub fn delegate_player(accounts: &[AccountView], data: &[u8]) -> Res {
    delegate(accounts, data, true)
}

/// Delegates the `SeasonRuntime`; season admin only. Accounts and data as `delegate_player`, with the
/// season admin as payer and season_runtime in place of player_season.
pub fn delegate_season_runtime(accounts: &[AccountView], data: &[u8]) -> Res {
    delegate(accounts, data, false)
}

#[inline(never)]
fn delegate(accounts: &[AccountView], data: &[u8], player: bool) -> Res {
    let [payer, global, season_account, buffer, record, metadata, target, owner_program, delegation_program, system, rest @ ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    if !same(key(owner_program), &ID) || !same(key(delegation_program), DELEGATION.as_array()) {
        return Err(Fail::IncorrectProgramId);
    }
    let global = open::<GlobalConfig>(global)?;
    let season = season(season_account, data)?;
    // Undelegated, so still owned by this program; a delegated account fails here.
    if !target.owned_by(&PROGRAM) {
        return Err(Unauthorized.into());
    }
    let id = season_id(data)?;
    let is_admin = same(key(payer), &global.season_admin);
    // The account is emptied below, so its wallet is copied out first.
    let mut wallet = [0; 32];
    let target_season = if player {
        let state = open::<PlayerSeason>(target)?;
        wallet = state.wallet;
        if !is_admin && !same(key(payer), &wallet) {
            return Err(Unauthorized.into());
        }
        &state.season
    } else {
        if !is_admin {
            return Err(Fail::InvalidAccountData);
        }
        &open::<SeasonRuntime>(target)?.season
    };
    if !same(target_season, key(season_account)) {
        return Err(WrongSeason.into());
    }
    if global.paused {
        return Err(ProtocolPaused.into());
    }
    if season.state != SeasonState::Active {
        return Err(InvalidSeasonState.into());
    }
    let validator = match rest.first() {
        Some(validator) if same(key(validator), &global.approved_validator) => validator,
        _ => return Err(ValidatorNotApproved.into()),
    };
    let (name, wallet, head): (&[u8], &[u8], _) = if player {
        (PLAYER_SEED, &wallet, DELEGATE_PLAYER)
    } else {
        (RUNTIME_SEED, &[], DELEGATE_RUNTIME)
    };
    let bump = [pow_kit::bump(&PROGRAM, target, &[name, id, wallet])?];
    let seeds = [name, id, wallet, &bump];

    // Park the contents in the buffer PDA, where the delegation program reads them.
    let len = target.data_len();
    let buffer_seeds = [b"buffer".as_slice(), key(target)];
    let buffer_bump = [pow_kit::bump(&PROGRAM, buffer, &buffer_seeds)?];
    claim_space(
        buffer,
        len,
        &PROGRAM,
        &[buffer_seeds[0], buffer_seeds[1], &buffer_bump],
    )?;
    if buffer.data_len() != len {
        return Err(Fail::AccountDataTooSmall);
    }
    let (mut target_view, mut buffer_view, mut payer_view) = (*target, *buffer, *payer);
    // SAFETY: both hold `len` bytes and differ (one is empty before `claim_space`, one is not). No
    // reference into `target` is used from here on. It is program-owned, and zeroed before it changes
    // owner, as the runtime requires.
    unsafe {
        let from = target_view.data_mut_ptr();
        core::ptr::copy_nonoverlapping(from, buffer_view.data_mut_ptr(), len);
        from.write_bytes(0, len);
        target_view.assign(&SYSTEM);
    }
    assign(target, &DELEGATION, &seeds)?;

    let mut call = [0; 128];
    let (length_prefix, some): (&[u8], &[u8]) = (&[32, 0, 0, 0], &[1]);
    let prefix = if player { length_prefix } else { &[] };
    let parts = [head, id, prefix, wallet, some, key(validator)];
    fill(&mut call, &parts)?;
    let call_len = parts.iter().map(|part| part.len()).sum();
    invoke(
        &DELEGATION,
        &[
            payer,
            target,
            owner_program,
            buffer,
            record,
            metadata,
            system,
        ],
        0b0111011,
        0b0000011,
        call.get(..call_len).ok_or(Fail::InvalidAccountData)?,
        &seeds,
    )?;
    // Close the buffer.
    let Some(total) = payer.lamports().checked_add(buffer.lamports()) else {
        return Err(Fail::ArithmeticOverflow);
    };
    payer_view.set_lamports(total);
    // SAFETY: program-owned, and nothing refers to its data.
    unsafe { buffer_view.close_unchecked() };
    Ok(())
}

const COMMIT: u8 = 1;
const COMMIT_AND_UNDELEGATE: u8 = 2;

/// Schedules a commit of `account` with the rollup's magic program.
#[inline(never)]
fn schedule(kind: u8, payer: &AccountView, magic: &[AccountView], account: &AccountView) -> Res {
    let [program, context, ..] = magic else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    if !same(key(program), MAGIC.as_array()) || !same(key(context), MAGIC_CONTEXT.as_array()) {
        return Err(Fail::IncorrectProgramId);
    }
    invoke(
        &MAGIC,
        &[payer, context, account],
        0b111,
        0b001,
        &[kind, 0, 0, 0],
        &[],
    )
}

/// Commits a delegated player to the base layer without undelegating it.
///
/// Accounts: payer (signer, w), season_runtime, player_season (w), magic_program, magic_context (w).
pub fn checkpoint_player(accounts: &[AccountView], _data: &[u8]) -> Res {
    let [payer, runtime, player_account, magic @ ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    season_player(runtime, player_account)?;
    schedule(COMMIT, payer, magic, player_account)
}

/// A player at its canonical address in the runtime's season.
#[inline(never)]
fn season_player(runtime: &AccountView, player_account: &AccountView) -> Res {
    let runtime = open::<SeasonRuntime>(runtime)?;
    let player = open::<PlayerSeason>(player_account)?;
    check_player(player_account, player, &runtime.season_id.to_le_bytes())?;
    if !same(&runtime.season, &player.season) {
        return Err(Fail::InvalidAccountData);
    }
    Ok(())
}

/// The player's own way off the rollup.
///
/// Accounts: player_season (w), session_token (optional; the program id means None), signer (w,
/// signer), magic_program, magic_context (w), season_runtime (supplies `gameplay_end`).
pub fn commit_and_undelegate_player(accounts: &[AccountView], _data: &[u8]) -> Res {
    let [player_account, session_token, signer, magic @ ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let [_, _, runtime, ..] = magic else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let player = open::<PlayerSeason>(player_account)?;
    let runtime = open::<SeasonRuntime>(runtime)?;
    same_season(runtime, player)?;
    check_session(session_token, signer, &player.wallet)?;
    let now = now()?;
    // Mid-season: any active reservation must be completed or cleared via `clear_expired_reservation`
    // (which also releases the defender's lock). Once `gameplay_end` passes, no battle can land,
    // so auto-clear dead reservations instead of stalling undelegation.
    if player.reservation_active {
        if now <= runtime.gameplay_end {
            return Err(ReservationAlreadyActive.into());
        }
        player.clear_reservation();
    }
    check_may_leave(runtime, player, now)?;
    schedule(COMMIT_AND_UNDELEGATE, signer, magic, player_account)
}

/// Leaving the ER makes a player unattackable, so during gameplay only an eliminated, unlocked player
/// may leave (to re-buy on the base layer). Everyone may leave once gameplay is over.
#[inline(never)]
fn check_may_leave(runtime: &SeasonRuntime, player: &PlayerSeason, now: i64) -> Res {
    if now <= runtime.gameplay_end && !player.may_leave_er_mid_season(now) {
        return Err(SeasonStillActive.into());
    }
    Ok(())
}

/// The season admin's way to bring a player back: anyone after gameplay (for settlement), and the same
/// mid-season exceptions as the player's own call.
///
/// Accounts: season_admin (signer, w), season_runtime, player_season (w), magic_program, magic_context
/// (w). Data: season_id (u64 LE).
pub fn commit_and_undelegate_player_admin(accounts: &[AccountView], _data: &[u8]) -> Res {
    let [admin, runtime_account, player_account, magic @ ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    // The runtime's address holds the season id of the arguments, so it is the id checked here.
    season_player(runtime_account, player_account)?;
    let runtime = open::<SeasonRuntime>(runtime_account)?;
    authorized(admin, &runtime.season_admin)?;
    let player = open::<PlayerSeason>(player_account)?;
    let now = now()?;
    // Emergency pause bypass: when `runtime.paused` is true, no ER battles can land, so the season
    // admin can pull every player back to L1 immediately (e.g. for `emergency_cancel_season` refunds).
    if !runtime.paused {
        check_may_leave(runtime, player, now)?;
    }
    if player.reservation_active {
        if !runtime.paused && now <= runtime.gameplay_end && now <= player.reservation_expires_at {
            return Err(ReservationStillActive.into());
        }
        // A reservation does not consume an attack (`attacks_done` moves on completion): no refund.
        player.clear_reservation();
    }
    schedule(COMMIT_AND_UNDELEGATE, admin, magic, player_account)
}

/// Accounts: season_runtime (w), season_admin (signer, w), magic_program, magic_context (w).
pub fn commit_and_undelegate_runtime(accounts: &[AccountView], _data: &[u8]) -> Res {
    let [runtime_account, admin, magic @ ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    authorized(admin, &open::<SeasonRuntime>(runtime_account)?.season_admin)?;
    schedule(COMMIT_AND_UNDELEGATE, admin, magic, runtime_account)
}

/// Most seeds a PDA can have, its bump included.
const MAX_SEEDS: usize = 16;

/// The delegation program's callback into this program when an account is undelegated: recreates the
/// account at its address and restores the committed contents.
///
/// Accounts: base_account (w, the PDA being returned), buffer (signer, the canonical undelegation
/// buffer), payer (w), system_program.
/// Data: `account_seeds: Vec<Vec<u8>>`, the original PDA seeds without bump.
pub fn process_undelegation(accounts: &[AccountView], data: &[u8]) -> Res {
    let [base, buffer, payer, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let mut seeds: [&[u8]; MAX_SEEDS] = [&[]; MAX_SEEDS];
    let count = parse_seeds(data, &mut seeds).ok_or(Fail::InvalidInstructionData)?;

    // Only the delegation program can drive this. All three checks matter (the buffer's signature is in
    // the rules): the buffer holds the contents that are about to be written straight into `base`, so
    // anyone who could supply their own could overwrite any PDA of this program with arbitrary bytes.
    if !buffer.owned_by(&DELEGATION) {
        return Err(Fail::InvalidAccountOwner);
    }
    check_pda(&DELEGATION, buffer, &[b"undelegate-buffer", key(base)])?;
    // Only the seeds that describe `base` may sign for it.
    let Some((unsigned, rest)) = seeds.split_at_mut_checked(count) else {
        return Err(Fail::InvalidSeeds);
    };
    let bump = [pow_kit::bump(&PROGRAM, base, unsigned)?];
    let Some(last) = rest.first_mut() else {
        return Err(Fail::InvalidSeeds);
    };
    *last = &bump;
    let len = buffer.data_len();
    allocate(
        payer,
        base,
        len,
        &PROGRAM,
        seeds.get(..count + 1).ok_or(Fail::InvalidSeeds)?,
    )?;
    if base.data_len() != len {
        return Err(Fail::AccountDataTooSmall);
    }
    let mut base = *base;
    // SAFETY: both hold `len` bytes and differ: their owners do.
    unsafe { core::ptr::copy_nonoverlapping(buffer.data_ptr(), base.data_mut_ptr(), len) };
    Ok(())
}

/// Borsh `Vec<Vec<u8>>` that ends with the data; `None` when malformed or too long for a PDA.
#[inline(always)]
fn parse_seeds<'a>(mut data: &'a [u8], out: &mut [&'a [u8]; MAX_SEEDS]) -> Option<usize> {
    let count = take_u32(&mut data)?;
    for slot in out.get_mut(..count)? {
        let len = take_u32(&mut data)?;
        (*slot, data) = data.split_at_checked(len)?;
    }
    data.is_empty().then_some(count)
}
#[inline(never)]
fn take_u32(data: &mut &[u8]) -> Option<usize> {
    let (head, tail) = data.split_first_chunk::<4>()?;
    *data = tail;
    Some(u32::from_le_bytes(*head) as usize)
}
