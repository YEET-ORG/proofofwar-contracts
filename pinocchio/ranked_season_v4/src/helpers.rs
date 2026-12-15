//! Checks and cross-program calls shared by the handlers. Each exists once and is kept out of line on
//! purpose: program rent is paid per byte.
use super::*;

/// `sha256(seeds || program || this)` is a program-derived address.
pub const PDA_MARKER: &[u8] = b"ProgramDerivedAddress";
const TOKEN_ACCOUNT_LEN: usize = 165;

// ─── instruction data ─────────────────────────────────────────────────────────

/// A packed struct that equals its wire bytes.
///
/// # Safety
/// `#[repr(C, packed)]`, and every bit pattern is a valid value.
pub unsafe trait Args: Copy {}
unsafe impl Args for InitializeGlobalArgs {}
unsafe impl Args for CreateSeasonArgsV4 {}
unsafe impl Args for EntryTicket {}
unsafe impl Args for BattleAttestation {}

#[inline(always)]
pub fn args<T: Args>(data: &[u8]) -> Res<&T> {
    if data.len() != size_of::<T>() {
        return Err(Fail::InvalidInstructionData);
    }
    // SAFETY: exact length, alignment 1, and `Args` allows any bytes.
    Ok(unsafe { &*data.as_ptr().cast() })
}
/// The season id that starts most arguments, as bytes (it is also a PDA seed).
#[inline(always)]
pub fn season_id(data: &[u8]) -> Res<&[u8]> {
    data.get(..8).ok_or(Fail::InvalidInstructionData)
}
#[inline(always)]
pub fn arg32(data: &[u8]) -> Res<&[u8; 32]> {
    data.try_into().map_err(|_| Fail::InvalidInstructionData)
}

// ─── accounts ─────────────────────────────────────────────────────────────────

/// The season of this `GlobalConfig` whose id starts `data`.
#[inline(always)]
pub fn season<'a>(account: &'a AccountView, data: &[u8]) -> Res<&'a mut SeasonConfig> {
    season_opt(account, data).ok_or(Fail::InvalidAccountData)
}
#[inline(never)]
fn season_opt<'a>(account: &'a AccountView, data: &[u8]) -> Option<&'a mut SeasonConfig> {
    let season = open::<SeasonConfig>(account).ok()?;
    if data.get(..8) != Some(&season.season_id.to_le_bytes()) || !same(&season.global, &GLOBAL) {
        return None;
    }
    Some(season)
}
/// Canonical address of a `PlayerSeason`.
#[inline(never)]
pub fn check_player(account: &AccountView, player: &PlayerSeason, season_id: &[u8]) -> Res {
    check_pda(&PROGRAM, account, &[PLAYER_SEED, season_id, &player.wallet])
}
/// The `ReplayLog` of `wallet` in `season`: owner, type, identity and address.
#[inline(always)]
pub fn replay_log<'a>(
    account: &'a AccountView,
    season: &AccountView,
    wallet: &[u8; 32],
) -> Res<&'a mut ReplayLog> {
    check_replay_log(account, season, wallet)?;
    open(account)
}
#[inline(never)]
fn check_replay_log(account: &AccountView, season: &AccountView, wallet: &[u8; 32]) -> Res {
    owned(account)?;
    let log = open::<ReplayLog>(account)?;
    if !same(&log.season, key(season)) || !same(&log.wallet, wallet) {
        return Err(WrongSeason.into());
    }
    check_replay_log_address(account, log)
}
#[inline(never)]
pub fn check_replay_log_address(account: &AccountView, log: &ReplayLog) -> Res {
    check_bump(
        account,
        &[REPLAY_LOG_SEED, &log.season, &log.wallet, &[log.bump]],
    )
}
/// Checks a PDA with the canonical bump that was stored when it was created (no bump search).
#[inline(never)]
pub fn check_bump(account: &AccountView, seeds: &[&[u8]; 4]) -> Res {
    let [a, b, c, d] = *seeds;
    if !same(key(account), &sha(&[a, b, c, d, &ID, PDA_MARKER])) {
        return Err(Fail::InvalidSeeds);
    }
    Ok(())
}
#[inline(never)]
pub fn owned(account: &AccountView) -> Res {
    if !account.owned_by(&PROGRAM) {
        return Err(Fail::IncorrectProgramId);
    }
    Ok(())
}
/// `authority` must be `expected`, as Anchor's `has_one` reports it.
#[inline(never)]
pub fn authorized(authority: &AccountView, expected: &[u8; 32]) -> Res {
    if !same(key(authority), expected) {
        return Err(Fail::InvalidAccountData);
    }
    Ok(())
}
/// Adds to a counter field.
///
/// # Safety
/// `field` must be valid for reads and writes (any alignment).
#[inline(never)]
pub unsafe fn add_to(field: *mut u64, amount: u64) -> Res {
    let Some(sum) = field.read_unaligned().checked_add(amount) else {
        return Err(MathOverflow.into());
    };
    field.write_unaligned(sum);
    Ok(())
}
/// `add!(account.field, amount)?`: checked add to a `u64` field of a packed struct.
macro_rules! add {
    ($base:ident . $field:ident, $amount:expr) => {{
        let amount: u64 = $amount;
        // SAFETY: the pointer is a live field of `$base`, which is borrowed mutably here.
        unsafe { add_to(&raw mut $base.$field, amount) }
    }};
}
pub(crate) use add;

// ─── creating and closing accounts ────────────────────────────────────────────

/// Creates the canonical PDA of `seeds`, owned by this program; returns its bump.
#[inline(never)]
pub fn create(
    payer: &AccountView,
    target: &AccountView,
    space: usize,
    seeds: &[&[u8]; 3],
) -> Res<u8> {
    create_for(payer, target, space, &PROGRAM, seeds)
}
/// Unused seeds are empty: they do not change the address.
#[inline(never)]
pub fn create_for(
    payer: &AccountView,
    target: &AccountView,
    space: usize,
    owner: &Address,
    seeds: &[&[u8]; 3],
) -> Res<u8> {
    let [a, b, c] = *seeds;
    let bump = pow_kit::bump(&PROGRAM, target, seeds)?;
    allocate(payer, target, space, owner, &[a, b, c, &[bump]])?;
    Ok(bump)
}
/// Funds `target` to rent exemption, sizes it and hands it to `owner`. Lamports already there count,
/// so nobody can block a creation by sending some first.
#[inline(never)]
pub fn allocate(
    payer: &AccountView,
    target: &AccountView,
    space: usize,
    owner: &Address,
    seeds: &[&[u8]],
) -> Res {
    let rent = pow_kit::rent(space)?;
    let held = target.lamports();
    if rent > held {
        transfer(payer, target, rent - held)?;
    }
    claim_space(target, space, owner, seeds)
}
/// System `Allocate`, then `Assign`.
#[inline(never)]
pub fn claim_space(target: &AccountView, space: usize, owner: &Address, seeds: &[&[u8]]) -> Res {
    let mut data = [0; 12];
    data[0] = 8;
    data[4..].copy_from_slice(&(space as u64).to_le_bytes());
    invoke(&SYSTEM, &[target], 1, 1, &data, seeds)?;
    assign(target, owner, seeds)
}
#[inline(never)]
pub fn assign(target: &AccountView, owner: &Address, seeds: &[&[u8]]) -> Res {
    let mut data = [0; 36];
    data[0] = 1;
    data[4..].copy_from_slice(owner.as_array());
    invoke(&SYSTEM, &[target], 1, 1, &data, seeds)
}
/// Moves all lamports to `destination` and leaves an empty system account.
#[inline(never)]
pub fn close(account: &AccountView, destination: &AccountView) -> Res {
    if same(key(account), key(destination)) {
        return Err(Fail::InvalidAccountData);
    }
    let (mut account, mut destination) = (*account, *destination);
    let Some(total) = destination.lamports().checked_add(account.lamports()) else {
        return Err(Fail::ArithmeticOverflow);
    };
    destination.set_lamports(total);
    // SAFETY: the account is program-owned (callers check), and no reference into it is used again.
    unsafe { account.close_unchecked() };
    Ok(())
}

// ─── SPL Token ────────────────────────────────────────────────────────────────

/// Mint, owner (when given) and initialization of a token account.
#[inline(never)]
pub fn check_token(account: &AccountView, mint: &AccountView, owner: Option<&[u8; 32]>) -> Res {
    // SAFETY: not written while borrowed.
    let data = unsafe { account.borrow_unchecked() };
    if let Ok(data) = <&[u8; TOKEN_ACCOUNT_LEN]>::try_from(data) {
        let token = pow_kit::key_at(data, 32);
        if same(pow_kit::key_at(data, 0), key(mint))
            && owner.is_none_or(|owner| same(token, owner))
            && data[108] != 0
        {
            return Ok(());
        }
    }
    Err(Fail::InvalidAccountData)
}
/// Balance of a token account that passed `check_token`.
#[inline(always)]
pub fn token_amount(account: &AccountView) -> Res<u64> {
    // SAFETY: not written while borrowed.
    let data = unsafe { account.borrow_unchecked() };
    match data.get(64..72) {
        Some(amount) => Ok(pow_kit::u64_at(amount, 0)),
        None => Err(Fail::InvalidAccountData),
    }
}
/// An SPL mint: the right length for one (a token account is token-program-owned too).
#[inline(never)]
pub fn is_mint(account: &AccountView) -> bool {
    account.data_len() == 82
}
/// `TransferChecked` with `[from, mint, to, authority]`: the token program checks the mint again.
#[inline(never)]
pub fn token_transfer(accounts: &[&AccountView; 4], amount: u64, seeds: &[&[u8]]) -> Res {
    let mint = accounts[1];
    if !is_mint(mint) {
        return Err(Fail::InvalidAccountData);
    }
    let mut data = [12; 10];
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    // SAFETY: a mint is 82 bytes; the decimals are byte 44.
    data[9] = unsafe { *mint.data_ptr().add(44) };
    invoke(&SPL_TOKEN, accounts, 0b0101, 0b1000, &data, seeds)
}
/// The accounts every vault payout uses: the season's mint, its vault (an SKR account of the vault
/// authority) and the vault authority itself.
#[inline(never)]
pub fn check_vault(
    season: &SeasonConfig,
    mint: &AccountView,
    vault: &AccountView,
    authority: &AccountView,
) -> Res {
    if !same(&season.skr_mint, key(mint)) {
        return Err(Fail::InvalidAccountData);
    }
    if !same(&season.vault, key(vault)) {
        return Err(InvalidVault.into());
    }
    let id = season.season_id.to_le_bytes();
    let bump = [season.vault_authority_bump];
    check_bump(authority, &[VAULT_AUTHORITY_SEED, &id, &bump, &[]])?;
    check_token(vault, mint, Some(key(authority)))
}
/// Pays `[vault, mint, destination, vault_authority]` from the season vault; nothing for zero.
#[inline(never)]
pub fn pay_from_vault(season: &SeasonConfig, accounts: &[&AccountView; 4], amount: u64) -> Res {
    if amount == 0 {
        return Ok(());
    }
    let id = season.season_id.to_le_bytes();
    let bump = [season.vault_authority_bump];
    token_transfer(accounts, amount, &[VAULT_AUTHORITY_SEED, &id, &bump])
}
/// SPL Token `CloseAccount` (tag 9) on `[vault (w), destination (w), vault_authority (signer)]`.
#[inline(never)]
pub fn close_vault(season: &SeasonConfig, accounts: &[&AccountView; 3]) -> Res {
    let id = season.season_id.to_le_bytes();
    let bump = [season.vault_authority_bump];
    invoke(
        &SPL_TOKEN,
        accounts,
        0b011,
        0b100,
        &[9],
        &[VAULT_AUTHORITY_SEED, &id, &bump],
    )
}

// ─── session keys ─────────────────────────────────────────────────────────────

/// `sha256("account:SessionToken")[..8]`
pub const SESSION_TOKEN_TAG: [u8; 8] = [233, 4, 115, 14, 46, 21, 1, 15];

/// `signer` acts for `wallet`: it is the wallet itself (`token` is this program's id, Anchor's "no
/// account"), or a live session key of it. Session tokens are **V1** (seed `session_token`, valid while
/// `now < valid_until`): `tag || authority || target_program || session_signer || valid_until`.
#[inline(never)]
pub fn check_session(token: &AccountView, signer: &AccountView, wallet: &[u8; 32]) -> Res {
    if session_ok(token, signer, wallet) {
        Ok(())
    } else {
        Err(Unauthorized.into())
    }
}
#[inline(always)]
fn session_ok(token: &AccountView, signer: &AccountView, wallet: &[u8; 32]) -> bool {
    if same(key(token), &ID) {
        return same(wallet, key(signer));
    }
    if !token.owned_by(&SESSION_KEYS) {
        return false;
    }
    // SAFETY: not written while borrowed.
    let data = unsafe { token.borrow_unchecked() };
    let Some(data) = data.first_chunk::<112>() else {
        return false;
    };
    let (body, valid_until) = data.split_at(104);
    // The address binds the same three keys, so this only rejects a token stored inconsistently.
    equals(body, &[&SESSION_TOKEN_TAG, wallet, &ID, key(signer)])
        && check_pda(
            &SESSION_KEYS,
            token,
            &[b"session_token", &ID, key(signer), wallet],
        )
        .is_ok()
        && now().is_ok_and(|now| now < pow_kit::i64_at(valid_until, 0))
}

// ─── ed25519 vouchers ─────────────────────────────────────────────────────────

/// Whether `data` is exactly the concatenation of `parts`.
#[inline(never)]
pub fn equals(mut data: &[u8], parts: &[&[u8]]) -> bool {
    for part in parts {
        match data.split_at_checked(part.len()) {
            Some((head, tail)) if head == *part => data = tail,
            _ => return false,
        }
    }
    data.is_empty()
}
#[inline(always)]
fn u16_in(data: &[u8], offset: usize) -> Option<usize> {
    let bytes = data.get(offset..)?.first_chunk::<2>()?;
    Some(u16::from_le_bytes(*bytes) as usize)
}
#[inline(always)]
fn slice_in(data: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    data.get(offset..)?.get(..len)
}
/// Program id and data of instruction `index` in the instructions sysvar (all little-endian):
/// ```text
///   [0..2]                u16  instruction count
///   [2 + i*2 .. 4 + i*2]  u16  byte offset of instruction i
///   at each offset: u16 account count, count * (u8 flags + address), program id, u16 data length, data
/// ```
pub(crate) fn sysvar_instruction_at(data: &[u8], index: usize) -> Option<(&[u8], &[u8])> {
    if index >= u16_in(data, 0)? {
        return None;
    }
    let offset = u16_in(data, 2 + index * 2)?;
    // Both values fit 16 bits, so this cannot overflow.
    let program_at = offset + 2 + u16_in(data, offset)? * 33;
    let program = slice_in(data, program_at, 32)?;
    let len = u16_in(data, program_at + 32)?;
    Some((program, slice_in(data, program_at + 34, len)?))
}
/// The message `signer` signed in the ed25519 instruction directly before the current one: exactly one
/// signature, every offset pointing into that instruction's own data. The precompile has already
/// checked the signature, or the transaction would not be executing.
#[inline(never)]
pub fn signed_message<'a>(instructions: &'a AccountView, signer: &[u8; 32]) -> Option<&'a [u8]> {
    // Load-bearing: any other account could hold a made-up "ed25519 instruction".
    if !same(key(instructions), INSTRUCTIONS_SYSVAR.as_array()) {
        return None;
    }
    // SAFETY: nothing writes the sysvar.
    let sysvar = unsafe { instructions.borrow_unchecked() };
    // The trailing u16 is the index of the current instruction.
    let current = u16_in(sysvar, sysvar.len().checked_sub(2)?)?;
    let (program, data) = sysvar_instruction_at(sysvar, current.checked_sub(1)?)?;
    if !equals(program, &[ED25519.as_array()]) {
        return None;
    }
    let offsets = data.first_chunk::<16>()?;
    let at = |index: usize| pow_kit::u16_at(offsets, index);
    // One signature; signature, key and message all in this instruction.
    if at(0) != 1 || at(4) != u16::MAX || at(8) != u16::MAX || at(14) != u16::MAX {
        return None;
    }
    slice_in(data, at(2) as usize, 64)?;
    if !equals(slice_in(data, at(6) as usize, 32)?, &[signer]) {
        return None;
    }
    slice_in(data, at(10) as usize, at(12) as usize)
}
/// `signer` signed exactly `domain || program id || payload` (see `signed_message`). The program id
/// keeps a message signed for one deployment from replaying on another.
#[inline(never)]
pub fn check_attestation(
    instructions: &AccountView,
    signer: &[u8; 32],
    domain: &[u8],
    payload: &[u8],
) -> Res {
    match signed_message(instructions, signer) {
        Some(message) if equals(message, &[domain, &ID, payload]) => Ok(()),
        _ => Err(InvalidAttestation.into()),
    }
}

// ─── replay hashing (docs/ranked/replay-record-format.md §4-§5) ─────────────────

/// Domain tag of the chunked replay hash.
pub const REPLAY_DOMAIN: &[u8] = b"YEET_REPLAY_V2";
/// Largest replay chunk: a record is split into 800-byte chunks, the last one may be shorter
/// (ruling L: leaves room for a session-key signer, its token and two compute-budget instructions).
pub const REPLAY_CHUNK_MAX: usize = 800;

/// `h_0 = sha256("YEET_REPLAY_V2" || program_id || season_id u64 LE || wallet || battle_id u64 LE)`.
#[inline(always)]
pub fn replay_h0(
    program_id: &[u8; 32],
    season_id: u64,
    wallet: &[u8; 32],
    battle: &[u8],
) -> [u8; 32] {
    sha(&[
        REPLAY_DOMAIN,
        program_id,
        &season_id.to_le_bytes(),
        wallet,
        battle,
    ])
}
/// `h_i = sha256(h_{i-1} || chunk_i)`.
#[inline(always)]
pub fn replay_chunk_step(h: &[u8; 32], chunk: &[u8]) -> [u8; 32] {
    sha(&[h, chunk])
}
/// `replay_hash = sha256(h_n || n u16 LE)`.
#[inline(always)]
pub fn replay_finish(h: &[u8; 32], chunk_count: u16) -> [u8; 32] {
    sha(&[h, &chunk_count.to_le_bytes()])
}
/// One battle folded into a per-player chain (ruling A, extended by spec §6.3):
/// `sha256(chain || replay_hash || result)`, where `result` is `stars u8 || destruction_bps u16 LE ||
/// army_deployed_bps u16 LE || actual_loot u64 LE || defender_layout_hash [32]`. The layout hash is the
/// defender's committed defense layout that `complete_battle` checked the attestation against.
#[inline(always)]
pub fn replay_chain_step(
    chain: &[u8; 32],
    replay_hash: &[u8; 32],
    result: &[&[u8]; 3],
) -> [u8; 32] {
    let [a, b, c] = *result;
    sha(&[chain, replay_hash, a, b, c])
}

/// Whether two base strengths are within the matchmaking tolerance of the weaker one.
#[inline(never)]
pub fn check_close_match(a: u64, b: u64) -> Res {
    let smaller = a.min(b);
    if smaller == 0 {
        return Err(InvalidBaseSnapshot.into());
    }
    if a.abs_diff(b) > economy::bps_of(smaller, MATCHMAKING_TOLERANCE_BPS) {
        return Err(MatchOutsideTolerance.into());
    }
    Ok(())
}
