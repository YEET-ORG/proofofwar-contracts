//! MagicBlock Ephemeral Rollup (ER) live Battle Day war ledger for `pow_clan_war`.
//!
//! All real USDC/SKR custody stays strictly on Solana L1 (`WarEscrow` + SPL vaults).
//! Only the compact `WarLedger` PDA (`["war_ledger", war_id]`) is delegated to MagicBlock ER
//! during Battle Day so every war attack writes gaslessly & sub-second with a rolling SHA-256
//! replay hash-chain, then commits & undelegates back to L1 for permissionless settlement.
use crate::errors::*;
use crate::helpers::*;
use crate::state::*;
use pinocchio::{AccountView, Address};
use pow_kit::{
    bump, check_pda, empty, exact, fill, invoke, key, same, sha, signed, u16_at, u32_at, u64_at,
    Fail, Res,
};

/// MagicBlock Delegation Program's undelegation callback discriminator (`EXTERNAL_UNDELEGATE_DISCRIMINATOR`).
pub const EXTERNAL_UNDELEGATE_DISCRIMINATOR: [u8; 8] = [196, 28, 41, 206, 48, 37, 51, 167];

/// Borsh header for `Delegate { commit_frequency_ms: u32::MAX, seeds: [b"war_ledger", war_id_le], validator: Some(..) }`.
const DELEGATE_WAR_LEDGER: &[u8] =
    b"\0\0\0\0\0\0\0\0\xff\xff\xff\xff\x02\0\0\0\x0a\0\0\0war_ledger\x08\0\0\0";

const COMMIT: u8 = 1;
const COMMIT_AND_UNDELEGATE: u8 = 2;
const MAX_SEEDS: usize = 16;

/// Creates the L1 `WarLedger` PDA (`["war_ledger", war_id]`) for an `Active` `WarEscrow`.
/// Accounts: config(r), settlement_authority(ws), war(r), war_ledger(w), system(r).
/// Data: war_id(8) | war_size(2) | sorted roster A then B (war_size u64 ids each).
pub fn init_war_ledger(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    if args.len() < 10 { return Err(Fail::InvalidInstructionData); }
    let [config_acc, authority, war_acc, ledger_acc, sys, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(authority)?;
    if !authority.is_writable() || !ledger_acc.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_system(sys)?;
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;
    if !same(key(authority), &cfg.settlement_authority) && !same(key(authority), &cfg.admin) {
        return Err(Unauthorized.into());
    }

    let war_id = u64_at(args, 0);
    let war_size = u16_at(args, 8);
    if cfg.paused != 0 { return Err(ProtocolPaused.into()); }
    if war_size == 0 || war_size > MAX_WAR_SIZE || args.len() != 10 + 16 * usize::from(war_size) {
        return Err(InvalidAmount.into());
    }
    let war_bytes = war_id.to_le_bytes();
    check_pda(program, war_acc, &[WAR_SEED, &war_bytes])?;
    let w = open::<WarEscrow>(program, war_acc)?;
    if w.state != WAR_ACTIVE || !matches!(w.winner_pledge, crate::LEDGER_TIEBREAK | crate::LEDGER_STARS) {
        return Err(InvalidWarState.into());
    }
    if !empty(ledger_acc) {
        return Err(Fail::AccountAlreadyInitialized);
    }

    let b = create_pda_for(
        program,
        authority,
        ledger_acc,
        WarLedger::TOTAL_LEN,
        program,
        &[WAR_LEDGER_SEED, &war_bytes],
    )?;
    let l = fresh::<WarLedger>(program, ledger_acc)?;
    l.war_id = war_id;
    l.clan_a = w.clan_a;
    l.clan_b = w.clan_b;
    l.settlement_authority = cfg.settlement_authority;
    l.opener = *key(authority);
    l.war_size = war_size;
    l.settlement_mode = w.winner_pledge as u8;
    // Each side scores against the opposing roster. Strictly sorted sides
    // make duplicates and overlap easy to reject in linear time.
    let n = usize::from(war_size);
    let mut a_index = 0usize;
    for side in 0..2 {
        let mut prev = 0;
        for i in 0..n {
            let id = u64_at(args, 10 + 8 * (side * n + i));
            if id <= prev { return Err(InvalidAttackData.into()); }
            prev = id;
            if side == 1 {
                while a_index < n && u64_at(args, 10 + 8 * a_index) < id {
                    a_index += 1;
                }
                if a_index < n && u64_at(args, 10 + 8 * a_index) == id {
                    return Err(InvalidAttackData.into());
                }
            }
            l.best[1 - side][i][..8].copy_from_slice(&id.to_le_bytes());
        }
    }
    l.clan_a_stars = 0;
    l.clan_b_stars = 0;
    l.clan_a_destruction_bps = 0;
    l.clan_b_destruction_bps = 0;
    l.attacks_recorded = 0;
    l.last_attack_id = 0;
    l.attacks_chain = [0; 32];
    l.finalized = 0;
    l.bump = b;
    Ok(())
}

/// Delegates `WarLedger` to MagicBlock ER (`config.approved_validator`).
/// Accounts (11):
///   0 payer(ws), 1 config(r), 2 war(r), 3 buffer(w), 4 delegation_record(w),
///   5 delegation_metadata(w), 6 war_ledger(w), 7 owner_program(r),
///   8 delegation_program(r), 9 system(r), 10 validator(r).
/// Data (8): war_id(8).
pub fn delegate_war_ledger(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [payer, config_acc, war_acc, buffer, record, metadata, ledger_acc, owner_program, delegation_program, sys, validator, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(payer)?;
    if !payer.is_writable()
        || !buffer.is_writable()
        || !record.is_writable()
        || !metadata.is_writable()
        || !ledger_acc.is_writable()
    {
        return Err(Fail::InvalidAccountData);
    }
    check_system(sys)?;
    if !same(key(owner_program), program.as_array())
        || !same(key(delegation_program), DELEGATION.as_array())
    {
        return Err(Fail::IncorrectProgramId);
    }
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;
    if cfg.paused != 0 {
        return Err(ProtocolPaused.into());
    }
    if !same(key(payer), &cfg.settlement_authority) && !same(key(payer), &cfg.admin) {
        return Err(Unauthorized.into());
    }
    if !same(key(validator), &cfg.approved_validator) {
        return Err(ValidatorNotApproved.into());
    }

    let war_id = u64_at(args, 0);
    let war_bytes = war_id.to_le_bytes();
    check_pda(program, war_acc, &[WAR_SEED, &war_bytes])?;
    let w = open::<WarEscrow>(program, war_acc)?;
    if w.state != WAR_ACTIVE {
        return Err(InvalidWarState.into());
    }
    if !ledger_acc.owned_by(program) {
        return Err(InvalidWarLedger.into());
    }
    let l = open::<WarLedger>(program, ledger_acc)?;
    if l.war_id != war_id {
        return Err(InvalidWarLedger.into());
    }
    if l.finalized != 0 {
        return Err(LedgerAlreadyFinalized.into());
    }
    let ledger_bump = [bump(program, ledger_acc, &[WAR_LEDGER_SEED, &war_bytes])?];
    let ledger_seeds = [WAR_LEDGER_SEED, &war_bytes, &ledger_bump];

    if !empty(buffer) {
        return Err(Fail::AccountAlreadyInitialized);
    }
    let len = ledger_acc.data_len();
    let buffer_seeds = [b"buffer".as_slice(), key(ledger_acc)];
    let buffer_bump = [bump(program, buffer, &buffer_seeds)?];
    claim_space(buffer, len, program, &[buffer_seeds[0], buffer_seeds[1], &buffer_bump])?;
    if buffer.data_len() != len {
        return Err(Fail::AccountDataTooSmall);
    }

    let (mut target_view, mut buffer_view, mut payer_view) = (*ledger_acc, *buffer, *payer);
    // SAFETY: both hold `len` bytes and differ (buffer was empty); no live refs to ledger remain.
    unsafe {
        let from = target_view.data_mut_ptr();
        core::ptr::copy_nonoverlapping(from, buffer_view.data_mut_ptr(), len);
        from.write_bytes(0, len);
        target_view.assign(&SYSTEM);
    }
    assign(ledger_acc, &DELEGATION, &ledger_seeds)?;

    let mut call = [0u8; 96];
    let some = [1u8];
    let parts = [DELEGATE_WAR_LEDGER, &war_bytes, &some, key(validator)];
    fill(&mut call, &parts)?;
    let call_len: usize = parts.iter().map(|p| p.len()).sum();
    invoke(
        &DELEGATION,
        &[payer, ledger_acc, owner_program, buffer, record, metadata, sys],
        0b0111011,
        0b0000011,
        call.get(..call_len).ok_or(Fail::InvalidAccountData)?,
        &ledger_seeds,
    )?;

    let total = payer
        .lamports()
        .checked_add(buffer.lamports())
        .ok_or(Fail::ArithmeticOverflow)?;
    payer_view.set_lamports(total);
    // SAFETY: program-owned buffer with no live data references.
    unsafe { buffer_view.close_unchecked() };
    Ok(())
}

/// Records one Clan War attack directly on MagicBlock ER (gasless & sub-second), updating the
/// live scoreboard and folding `(war_id || attack_id || attacker_clan || attacker_id || defender_id ||
/// stars || destruction_bps || replay_hash)` into the SHA-256 `attacks_chain`.
///
/// Accounts (2): war_ledger(w), settlement_authority(s).
/// Data (87):
///   0..8   war_id(8)
///   8..16  attack_id(8)
///   16..24 attacker_clan(8)
///   24..32 attacker_id(8)
///   32..40 defender_id(8)
///   40     stars(1)
///   41..43 destruction_bps(2)
///   43..75 replay_hash(32)
///   75..77 clan_a_stars(2)
///   77..79 clan_b_stars(2)
///   79..83 clan_a_destruction_bps(4)
///   83..87 clan_b_destruction_bps(4)
pub fn record_war_attack(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<87>(args)?;
    let [ledger_acc, authority, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(authority)?;
    if !ledger_acc.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    let war_id = u64_at(args, 0);
    let attack_id = u64_at(args, 8);
    let attacker_clan = u64_at(args, 16);
    let stars = args[40];
    let destruction_bps = u16_at(args, 41);
    let next_a_stars = u16_at(args, 75);
    let next_b_stars = u16_at(args, 77);
    let next_a_dest = u32_at(args, 79);
    let next_b_dest = u32_at(args, 83);

    check_pda(program, ledger_acc, &[WAR_LEDGER_SEED, &war_id.to_le_bytes()])?;
    let l = open::<WarLedger>(program, ledger_acc)?;
    if !same(key(authority), &l.settlement_authority) {
        return Err(Unauthorized.into());
    }
    if l.war_id != war_id {
        return Err(InvalidWarLedger.into());
    }
    if l.finalized != 0 {
        return Err(LedgerAlreadyFinalized.into());
    }
    let attacker = u64_at(args, 24);
    let defender = u64_at(args, 32);
    if attack_id <= l.last_attack_id || attacker == 0 || defender == 0 || defender == attacker
        || (attacker_clan != l.clan_a && attacker_clan != l.clan_b)
        || stars > 3 || destruction_bps > 10_000 || l.war_size > MAX_WAR_SIZE {
        return Err(InvalidAttackData.into());
    }
    let side = usize::from(attacker_clan == l.clan_b);
    let n = usize::from(l.war_size);
    if !l.best[1 - side][..n].iter().any(|row| u64_at(row, 0) == attacker) {
        return Err(InvalidAttackData.into());
    }
    let row = l.best[side][..n].iter_mut()
        .find(|row| u64_at(*row, 0) == defender).ok_or(InvalidAttackData)?;
    let mut scores = [l.clan_a_stars, l.clan_b_stars];
    let mut destruction = [l.clan_a_destruction_bps, l.clan_b_destruction_bps];
    let old_dest = u16_at(row, 9);
    scores[side] = scores[side].checked_add(u16::from(stars.saturating_sub(row[8]))).ok_or(MathOverflow)?;
    destruction[side] = destruction[side].checked_add(u32::from(destruction_bps.saturating_sub(old_dest))).ok_or(MathOverflow)?;
    if scores != [next_a_stars, next_b_stars] || destruction != [next_a_dest, next_b_dest] {
        return Err(InvalidAttackData.into());
    }
    row[8] = row[8].max(stars);
    row[9..].copy_from_slice(&old_dest.max(destruction_bps).to_le_bytes());

    let prev = l.attacks_chain;
    l.attacks_chain = sha(&[&prev, &args[0..75]]);
    l.last_attack_id = attack_id;
    l.attacks_recorded = l.attacks_recorded.checked_add(1).ok_or(MathOverflow)?;
    l.clan_a_stars = next_a_stars;
    l.clan_b_stars = next_b_stars;
    l.clan_a_destruction_bps = next_a_dest;
    l.clan_b_destruction_bps = next_b_dest;
    Ok(())
}

#[inline(never)]
fn schedule_magic(kind: u8, payer: &AccountView, magic_prog: &AccountView, magic_ctx: &AccountView, target: &AccountView) -> Res {
    if !same(key(magic_prog), MAGIC.as_array()) || !same(key(magic_ctx), MAGIC_CONTEXT.as_array()) {
        return Err(Fail::IncorrectProgramId);
    }
    invoke(
        &MAGIC,
        &[payer, magic_ctx, target],
        0b111,
        0b001,
        &[kind, 0, 0, 0],
        &[],
    )
}

/// Commits delegated `WarLedger` state to L1 without undelegating (mid-war safety checkpoint).
/// Accounts (4): payer(ws), war_ledger(w), magic_program(r), magic_context(w).
/// Data (8): war_id(8).
pub fn checkpoint_war_ledger(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [payer, ledger_acc, magic_prog, magic_ctx, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(payer)?;
    if !payer.is_writable() || !ledger_acc.is_writable() || !magic_ctx.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    let war_id = u64_at(args, 0);
    check_pda(program, ledger_acc, &[WAR_LEDGER_SEED, &war_id.to_le_bytes()])?;
    let l = open::<WarLedger>(program, ledger_acc)?;
    if l.war_id != war_id || !same(key(payer), &l.settlement_authority) {
        return Err(Unauthorized.into());
    }
    schedule_magic(COMMIT, payer, magic_prog, magic_ctx, ledger_acc)
}

/// Commits `WarLedger` back to L1 and undelegates it from MagicBlock ER.
/// Set `finalize = 1` at the end of Battle Day to lock the scoreboard for permissionless L1 settlement.
/// Accounts (4): payer(ws), war_ledger(w), magic_program(r), magic_context(w).
/// Data (9): war_id(8) | finalize(1).
pub fn commit_and_undelegate_war_ledger(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<9>(args)?;
    let [payer, ledger_acc, magic_prog, magic_ctx, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(payer)?;
    if !payer.is_writable() || !ledger_acc.is_writable() || !magic_ctx.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    let war_id = u64_at(args, 0);
    let finalize = args[8];
    if finalize > 1 {
        return Err(Fail::InvalidInstructionData);
    }
    check_pda(program, ledger_acc, &[WAR_LEDGER_SEED, &war_id.to_le_bytes()])?;
    let l = open::<WarLedger>(program, ledger_acc)?;
    if l.war_id != war_id || !same(key(payer), &l.settlement_authority) {
        return Err(Unauthorized.into());
    }
    if finalize == 1 {
        l.finalized = 1;
    }
    schedule_magic(COMMIT_AND_UNDELEGATE, payer, magic_prog, magic_ctx, ledger_acc)
}

/// Permissionless rent recovery for `WarLedger` once the war is settled (`Claimable`/`Refundable`)
/// or closed (`empty(war)`), returning 100% of rent directly to `ledger.opener`.
/// Accounts (4): caller(s), war(r), war_ledger(w), opener(w).
/// Data (8): war_id(8).
pub fn close_war_ledger(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [caller, war_acc, ledger_acc, opener, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(caller)?;
    if !ledger_acc.is_writable() || !opener.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    let war_id = u64_at(args, 0);
    let war_bytes = war_id.to_le_bytes();
    check_pda(program, war_acc, &[WAR_SEED, &war_bytes])?;
    check_pda(program, ledger_acc, &[WAR_LEDGER_SEED, &war_bytes])?;

    if !empty(war_acc) {
        let w = open::<WarEscrow>(program, war_acc)?;
        if w.state == WAR_ACTIVE {
            return Err(InvalidWarState.into());
        }
    }
    let l = open::<WarLedger>(program, ledger_acc)?;
    if l.war_id != war_id {
        return Err(InvalidWarLedger.into());
    }
    if !same(&l.opener, key(opener)) {
        return Err(Unauthorized.into());
    }
    close_account(ledger_acc, opener)
}

/// MagicBlock Delegation Program callback when a delegated `WarLedger` returns to Solana L1.
/// Accounts (4): base_account(w), buffer(s), payer(w), system_program(r).
/// Data: Borsh `Vec<Vec<u8>>` (PDA seeds without bump).
pub fn process_undelegation(program: &Address, accounts: &[AccountView], data: &[u8]) -> Res {
    let [base, buffer, payer, sys, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(buffer)?;
    if !base.is_writable() || !payer.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_system(sys)?;
    if !buffer.owned_by(&DELEGATION) {
        return Err(Fail::InvalidAccountOwner);
    }
    check_pda(&DELEGATION, buffer, &[b"undelegate-buffer", key(base)])?;

    let mut seeds: [&[u8]; MAX_SEEDS] = [&[]; MAX_SEEDS];
    let count = parse_seeds(data, &mut seeds).ok_or(Fail::InvalidInstructionData)?;
    let Some((unsigned, rest)) = seeds.split_at_mut_checked(count) else {
        return Err(Fail::InvalidSeeds);
    };
    let b = [bump(program, base, unsigned)?];
    let Some(last) = rest.first_mut() else {
        return Err(Fail::InvalidSeeds);
    };
    *last = &b;

    let len = buffer.data_len();
    allocate_with_seeds(
        payer,
        base,
        len,
        program,
        seeds.get(..count + 1).ok_or(Fail::InvalidSeeds)?,
    )?;
    if base.data_len() != len {
        return Err(Fail::AccountDataTooSmall);
    }
    let mut base_view = *base;
    // SAFETY: both hold `len` bytes and differ (distinct owners).
    unsafe { core::ptr::copy_nonoverlapping(buffer.data_ptr(), base_view.data_mut_ptr(), len) };
    Ok(())
}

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

/// On either layer, require the admin and a config matching the intended new key.
pub fn sync_ledger_authority(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<40>(args)?;
    let [config, admin, ledger] = accounts else { return Err(Fail::NotEnoughAccountKeys) };
    signed(admin)?;
    check_pda(program, config, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config)?;
    if !same(key(admin), &cfg.admin) || !same(pow_kit::key_at(args, 8), &cfg.settlement_authority) {
        return Err(Unauthorized.into());
    }
    let id = u64_at(args, 0);
    check_pda(program, ledger, &[WAR_LEDGER_SEED, &id.to_le_bytes()])?;
    if !ledger.is_writable() { return Err(Fail::InvalidAccountData); }
    let l = open::<WarLedger>(program, ledger)?;
    if l.war_id != id { return Err(InvalidWarLedger.into()); }
    l.settlement_authority = cfg.settlement_authority;
    Ok(())
}
