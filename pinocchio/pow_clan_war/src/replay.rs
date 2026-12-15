//! Zero-rent verifiable on-chain Clan War raid replay publishing (`WarReplayLog`).
//!
//! Each raid's canonical binary `ReplayRecord` (all buildings, traps, defending War Clan Castle
//! troops, attacker unit/spell profiles, frame-by-frame deploys, and attacker/defender metadata)
//! is streamed onto Solana L1 in <= 800-byte `PublishWarReplayChunk` transaction chunks.
//! Nothing but the rolling SHA-256 hash is stored in the 129-byte `WarReplayLog` PDA, and
//! `SubmitWarResultFromLedger` enforces `published_chain == WarLedger.attacks_chain` before
//! releasing the 2x pot.
use crate::errors::*;
use crate::helpers::*;
use crate::state::*;
use pinocchio::{AccountView, Address};
use pow_kit::{check_pda, empty, exact, key, same, sha, signed, u16_at, u64_at, Fail, Res};

const RESULT_TAIL_LEN: usize = 27; // attacker_clan(8) | attacker_id(8) | defender_id(8) | stars(1) | destruction_bps(2)

/// Initializes the Solana L1 `WarReplayLog` PDA (`["war_replay_log", war_id]`) for an Active war.
/// Restricted to `settlement_authority` or `admin` (preventing MatchWar front-run griefing);
/// 100% of rent returns to `payer` via `CloseWarReplayLog` once the war settles.
///
/// Accounts (5): config(r), war(r), war_replay_log(w), payer(ws), system(r).
/// Data (8): war_id(8).
pub fn init_war_replay_log(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [config_acc, war_acc, log_acc, payer, sys, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(payer)?;
    if !payer.is_writable() || !log_acc.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_system(sys)?;
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;
    if cfg.paused != 0 {
        return Err(ProtocolPaused.into());
    }
    if !same(key(payer), &cfg.settlement_authority) && !same(key(payer), &cfg.admin) {
        return Err(Unauthorized.into());
    }

    let war_id = u64_at(args, 0);
    let war_bytes = war_id.to_le_bytes();
    check_pda(program, war_acc, &[WAR_SEED, &war_bytes])?;
    let w = open::<WarEscrow>(program, war_acc)?;
    if w.state != WAR_ACTIVE {
        return Err(InvalidWarState.into());
    }

    let log_bump = create_pda_for(
        program,
        payer,
        log_acc,
        WarReplayLog::TOTAL_LEN,
        program,
        &[WAR_REPLAY_LOG_SEED, &war_bytes],
    )?;
    let log = fresh::<WarReplayLog>(program, log_acc)?;
    *log = WarReplayLog {
        war_id,
        opener: *key(payer),
        published_chain: [0; 32],
        in_progress_hash: [0; 32],
        in_progress_attack_id: 0,
        published_count: 0,
        in_progress_index: 0,
        in_progress_chunk: 0,
        in_progress_count: 0,
        bump: log_bump,
    };
    Ok(())
}

/// Streams one canonical chunk (<= 800 B; non-final chunks must be exactly 800 B) of a Clan War
/// attack's `ReplayRecord` into Solana tx history, folding the final chunk into `published_chain`
/// with the exact 75-byte attack preimage used by `WarLedger::record_war_attack`.
///
/// The transaction `fee_payer` is separate from `authority`, so players can pay the tiny tx fees
/// (with `settlement_authority` co-signing to prevent chain poisoning) while the server crank can
/// also backfill any abandoned uploads so settlement never stalls.
///
/// Accounts (3): config(r), war_replay_log(w), authority(s).
/// Data:
///   war_id(8) | attack_index(2) | chunk_index(2) | chunk_count(2)
///   | [attack_id(8) when chunk_index == 0]
///   | [attacker_clan(8) | attacker_id(8) | defender_id(8) | stars(1) | destruction_bps(2) when last]
///   | chunk_bytes (<= 800)
pub fn publish_war_replay_chunk(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let [config_acc, log_acc, authority, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(authority)?;
    if !log_acc.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;
    if !same(key(authority), &cfg.settlement_authority) && !same(key(authority), &cfg.admin) {
        return Err(Unauthorized.into());
    }

    let Some((head, rest)) = args.split_first_chunk::<14>() else {
        return Err(Fail::InvalidInstructionData);
    };
    let war_id = u64_at(head, 0);
    let attack_index = u16_at(head, 8);
    let chunk_index = u16_at(head, 10);
    let chunk_count = u16_at(head, 12);
    if chunk_count == 0 {
        return Err(Fail::InvalidInstructionData);
    }
    if chunk_index >= chunk_count {
        return Err(ReplayOutOfOrder.into());
    }
    let next_chunk = chunk_index.wrapping_add(1);
    let is_last = next_chunk == chunk_count;
    let id_len = if chunk_index == 0 { 8 } else { 0 };
    let result_len = if is_last { RESULT_TAIL_LEN } else { 0 };

    let Some((attack_id_bytes, rest)) = rest.split_at_checked(id_len) else {
        return Err(Fail::InvalidInstructionData);
    };
    let Some((result_tail, chunk)) = rest.split_at_checked(result_len) else {
        return Err(Fail::InvalidInstructionData);
    };
    if chunk.len() > WAR_REPLAY_CHUNK_MAX {
        return Err(ReplayChunkTooLarge.into());
    }
    if !is_last && chunk.len() != WAR_REPLAY_CHUNK_MAX {
        return Err(Fail::InvalidInstructionData);
    }

    let war_bytes = war_id.to_le_bytes();
    check_pda(program, log_acc, &[WAR_REPLAY_LOG_SEED, &war_bytes])?;
    let log = open::<WarReplayLog>(program, log_acc)?;
    if log.war_id != war_id {
        return Err(InvalidWarLedger.into());
    }
    if attack_index != log.published_count {
        return Err(ReplayOutOfOrder.into());
    }

    let previous = if chunk_index == 0 {
        let attack_id = u64_at(attack_id_bytes, 0);
        if attack_id == 0 {
            return Err(InvalidAttackData.into());
        }
        log.in_progress_index = attack_index;
        log.in_progress_count = chunk_count;
        log.in_progress_attack_id = attack_id;
        sha(&[WAR_REPLAY_DOMAIN, program.as_array(), &war_bytes, attack_id_bytes])
    } else {
        if log.in_progress_chunk != chunk_index
            || log.in_progress_index != attack_index
            || log.in_progress_count != chunk_count
        {
            return Err(ReplayOutOfOrder.into());
        }
        log.in_progress_hash
    };

    let hash = sha(&[&previous, chunk]);
    if !is_last {
        log.in_progress_chunk = next_chunk;
        log.in_progress_hash = hash;
        return Ok(());
    }

    let stars = result_tail[24];
    let destruction_bps = u16_at(result_tail, 25);
    if stars > 3 || destruction_bps > 10_000 {
        return Err(InvalidAttackData.into());
    }

    let replay_hash = sha(&[&hash, &chunk_count.to_le_bytes()]);
    let in_progress_attack_id = log.in_progress_attack_id;
    let attack_id_le = in_progress_attack_id.to_le_bytes();
    let prev_chain = log.published_chain;
    // Exact same 107-byte SHA-256 preimage as `WarLedger::record_war_attack`.
    log.published_chain = sha(&[&prev_chain, &war_bytes, &attack_id_le, result_tail, &replay_hash]);
    log.published_count = attack_index.checked_add(1).ok_or(MathOverflow)?;
    clear_progress(log);
    Ok(())
}

/// Resets `WarReplayLog` back to zeros so recovery can republish cleanly from attack 0.
/// Accounts (3): config(r), war_replay_log(w), authority(s).
/// Data (8): war_id(8).
pub fn rewind_war_replay_log(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [config_acc, log_acc, authority, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(authority)?;
    if !log_acc.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;
    if !same(key(authority), &cfg.settlement_authority) && !same(key(authority), &cfg.admin) {
        return Err(Unauthorized.into());
    }
    let war_id = u64_at(args, 0);
    check_pda(program, log_acc, &[WAR_REPLAY_LOG_SEED, &war_id.to_le_bytes()])?;
    let log = open::<WarReplayLog>(program, log_acc)?;
    if log.war_id != war_id {
        return Err(InvalidWarLedger.into());
    }
    log.published_chain = [0; 32];
    log.published_count = 0;
    clear_progress(log);
    Ok(())
}

/// Permissionless rent recovery for `WarReplayLog` once the war is settled or closed.
/// Accounts (4): caller(s), war(r), war_replay_log(w), opener(w).
/// Data (8): war_id(8).
pub fn close_war_replay_log(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [caller, war_acc, log_acc, opener, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(caller)?;
    if !log_acc.is_writable() || !opener.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    let war_id = u64_at(args, 0);
    let war_bytes = war_id.to_le_bytes();
    check_pda(program, war_acc, &[WAR_SEED, &war_bytes])?;
    check_pda(program, log_acc, &[WAR_REPLAY_LOG_SEED, &war_bytes])?;

    if !empty(war_acc) {
        let w = open::<WarEscrow>(program, war_acc)?;
        if w.state == WAR_ACTIVE {
            return Err(InvalidWarState.into());
        }
    }
    let log = open::<WarReplayLog>(program, log_acc)?;
    if log.war_id != war_id {
        return Err(InvalidWarLedger.into());
    }
    if !same(&log.opener, key(opener)) {
        return Err(Unauthorized.into());
    }
    close_account(log_acc, opener)
}

#[inline(always)]
fn clear_progress(log: &mut WarReplayLog) {
    log.in_progress_hash = [0; 32];
    log.in_progress_attack_id = 0;
    log.in_progress_index = 0;
    log.in_progress_chunk = 0;
    log.in_progress_count = 0;
}
