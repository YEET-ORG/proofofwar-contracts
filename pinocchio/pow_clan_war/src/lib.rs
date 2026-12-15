//! Proof of War — Clan Wars Crowdfund Escrow (`pow_clan_war`).
//!
//! Pure `no_std` Pinocchio program:
//!   1. Admin configures `WarTier` PDAs (e.g. $50 USDC, $100 USDC, $50 SKR, $100 SKR) with
//!      configurable SPL mint, `pot_per_clan`, `min_contribution`, and `fee_bps` (default 0% = exact 2x).
//!   2. A clan opens a `ClanPledge` and members crowdfund via `ContributePledge` until `funded == pot`,
//!      automatically transitioning `Funding -> Ready`.
//!   3. Server matchmaker calls `MatchWar` to atomically pair two equal-tier `Ready` pledges from distinct
//!      clans, merging both pledge vaults into one `WarEscrow` vault (`2 * pot`) and closing both temp
//!      pledge vaults immediately (returning rent).
//!   4. After Battle Day, server calls `SubmitWarResult` (Clan A win, Clan B win, or Draw -> 1:1 refund).
//!      If server never settles within `settlement_window_secs`, anyone can call `CancelStalledWar` for 1:1 refunds.
//!   5. Winners call `ClaimWarPayout` for exact `2x` (minus optional `fee_bps`), losers reclaim contribution
//!      PDA rent immediately, expired claims sweep to `fee_treasury`, and `CloseWar` / `ClosePledge` reclaim
//!      all remaining rent (zero permanently stranded rent).
#![cfg_attr(not(test), no_std)]
#![allow(unexpected_cfgs)]
#![deny(clippy::all)]

use pinocchio::{AccountView, Address};
use pow_kit::{
    check_pda, empty, exact, i64_at, is_zero, key, key_at, log, now, same, signed,
    small_entrypoint, u16_at, u32_at, u64_at, Fail, Res,
};

mod errors;
mod helpers;
mod replay;
mod rollup;
mod state;

use core::cmp::Ordering;
use errors::*;
use helpers::*;
use replay::*;
use rollup::*;
use state::*;

// Widest instruction is `MatchWar` (16 accounts); 24 leaves safe headroom.
small_entrypoint!(process_instruction, 24);

const NAMES: &[u8] = b"Initialize\0SetConfig\0ProposeAdmin\0AcceptAdmin\0UpsertTier\0\
OpenPledge\0ContributePledge\0CancelPledge\0RefundPledge\0ClosePledge\0\
MatchWar\0SubmitWarResult\0CancelStalledWar\0ClaimWarPayout\0SweepExpiredWarClaim\0CloseWar\0\
InitWarLedger\0DelegateWarLedger\0RecordWarAttack\0CheckpointWarLedger\0CommitAndUndelegateWarLedger\0\
SubmitWarResultFromLedger\0CloseWarLedger\0\
InitWarReplayLog\0PublishWarReplayChunk\0RewindWarReplayLog\0CloseWarReplayLog\0\
SweepExpiredPledge\0";

pub fn process_instruction(program: &Address, accounts: &mut [AccountView], data: &[u8]) -> Res {
    if data.starts_with(&EXTERNAL_UNDELEGATE_DISCRIMINATOR) {
        return process_undelegation(program, accounts, &data[8..]);
    }
    let (&tag, args) = data.split_first().ok_or(Fail::InvalidInstructionData)?;
    log::instruction(NAMES, tag);
    match tag {
        0 => initialize(program, accounts, args),
        1 => set_config(program, accounts, args),
        2 => propose_admin(program, accounts, args),
        3 => accept_admin(program, accounts, args),
        4 => upsert_tier(program, accounts, args),
        5 => open_pledge(program, accounts, args),
        6 => contribute_pledge(program, accounts, args),
        7 => cancel_pledge(program, accounts, args),
        8 => refund_pledge(program, accounts, args),
        9 => close_pledge(program, accounts, args),
        10 => match_war(program, accounts, args),
        11 => submit_war_result(program, accounts, args),
        12 => cancel_stalled_war(program, accounts, args),
        13 => claim_war_payout(program, accounts, args),
        14 => sweep_expired_war_claim(program, accounts, args),
        15 => close_war(program, accounts, args),
        16 => init_war_ledger(program, accounts, args),
        17 => delegate_war_ledger(program, accounts, args),
        18 => record_war_attack(program, accounts, args),
        19 => checkpoint_war_ledger(program, accounts, args),
        20 => commit_and_undelegate_war_ledger(program, accounts, args),
        21 => submit_war_result_from_ledger(program, accounts, args),
        22 => close_war_ledger(program, accounts, args),
        23 => init_war_replay_log(program, accounts, args),
        24 => publish_war_replay_chunk(program, accounts, args),
        25 => rewind_war_replay_log(program, accounts, args),
        26 => close_war_replay_log(program, accounts, args),
        27 => sweep_expired_pledge(program, accounts, args),
        28 => sync_ledger_authority(program, accounts, args),
        _ => Err(Fail::InvalidInstructionData),
    }
}

// ─── 0..3: Config & Governance ────────────────────────────────────────────────

/// Accounts: upgrade_authority(ws), program_data(r), config(w), system(r).
/// Data (138): admin(32) | settlement_authority(32) | fee_treasury(32) | approved_validator(32) |
///             fee_bps(2) | claim_window_secs(4) | settlement_window_secs(4).
fn initialize(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<138>(args)?;
    let [upgrade_authority, program_data, config_acc, sys, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(upgrade_authority)?;
    if !upgrade_authority.is_writable() || !config_acc.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_system(sys)?;
    verify_upgrade_authority(program, upgrade_authority, program_data)?;

    let admin = key_at(args, 0);
    let settlement_authority = key_at(args, 32);
    let fee_treasury = key_at(args, 64);
    let approved_validator = key_at(args, 96);
    let fee_bps = u16_at(args, 128);
    let claim_window = u32_at(args, 130);
    let settlement_window = u32_at(args, 134);

    require_nonzero(admin)?;
    require_nonzero(settlement_authority)?;
    require_nonzero(fee_treasury)?;
    require_nonzero(approved_validator)?;
    if fee_bps > MAX_FEE_BPS {
        return Err(InvalidFeeBps.into());
    }
    check_windows(claim_window, settlement_window)?;
    if !empty(config_acc) {
        return Err(Fail::AccountAlreadyInitialized);
    }

    let b = create_pda_for(
        program,
        upgrade_authority,
        config_acc,
        WarConfig::TOTAL_LEN,
        program,
        &[CONFIG_SEED],
    )?;
    let cfg = fresh::<WarConfig>(program, config_acc)?;
    cfg.admin = *admin;
    cfg.settlement_authority = *settlement_authority;
    cfg.fee_treasury = *fee_treasury;
    cfg.approved_validator = *approved_validator;
    cfg.fee_bps = fee_bps;
    cfg.claim_window_secs = claim_window;
    cfg.settlement_window_secs = settlement_window;
    cfg.paused = 0;
    cfg.bump = b;
    cfg.pending_admin = [0; 32];
    Ok(())
}

/// Accounts: config(w), admin(s).
/// Data (107): settlement_authority(32) | fee_treasury(32) | approved_validator(32) | fee_bps(2) |
///             claim_window_secs(4) | settlement_window_secs(4) | paused(1).
fn set_config(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<107>(args)?;
    let [config_acc, admin, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(admin)?;
    if !config_acc.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;
    if !same(key(admin), &cfg.admin) {
        return Err(Unauthorized.into());
    }

    let settlement_authority = key_at(args, 0);
    let fee_treasury = key_at(args, 32);
    let approved_validator = key_at(args, 64);
    let fee_bps = u16_at(args, 96);
    let claim_window = u32_at(args, 98);
    let settlement_window = u32_at(args, 102);
    let paused = args[106];
    if paused > 1 {
        return Err(Fail::InvalidInstructionData);
    }
    require_nonzero(settlement_authority)?;
    require_nonzero(fee_treasury)?;
    require_nonzero(approved_validator)?;
    if fee_bps > MAX_FEE_BPS {
        return Err(InvalidFeeBps.into());
    }
    check_windows(claim_window, settlement_window)?;

    cfg.settlement_authority = *settlement_authority;
    cfg.fee_treasury = *fee_treasury;
    cfg.approved_validator = *approved_validator;
    cfg.fee_bps = fee_bps;
    cfg.claim_window_secs = claim_window;
    cfg.settlement_window_secs = settlement_window;
    cfg.paused = paused;
    Ok(())
}

/// Accounts: config(w), admin(s). Data (32): new_admin(32) (zero clears pending handover).
fn propose_admin(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let new_admin = exact::<32>(args)?;
    let [config_acc, admin, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(admin)?;
    if !config_acc.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;
    if !same(key(admin), &cfg.admin) {
        return Err(Unauthorized.into());
    }
    cfg.pending_admin = *new_admin;
    Ok(())
}

/// Accounts: config(w), pending_admin(s). Data (0).
fn accept_admin(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    if !args.is_empty() {
        return Err(Fail::InvalidInstructionData);
    }
    let [config_acc, new_admin, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(new_admin)?;
    if !config_acc.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;
    if is_zero(&cfg.pending_admin) || !same(key(new_admin), &cfg.pending_admin) {
        return Err(Unauthorized.into());
    }
    cfg.admin = cfg.pending_admin;
    cfg.pending_admin = [0; 32];
    Ok(())
}

// ─── 4: Tiers ($50 / $100 USDC or SKR, etc.) ──────────────────────────────────

/// Accounts: config(r), admin(ws), tier(w), mint(r), system(r).
/// Data (21): tier_id(2) | pot_per_clan(8) | min_contribution(8) | fee_bps(2) | enabled(1).
fn upsert_tier(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<21>(args)?;
    let [config_acc, admin, tier_acc, mint, sys, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(admin)?;
    if !admin.is_writable() || !tier_acc.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_system(sys)?;
    check_mint(mint)?;
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;
    if !same(key(admin), &cfg.admin) {
        return Err(Unauthorized.into());
    }

    let tier_id = u16_at(args, 0);
    let pot_per_clan = u64_at(args, 2);
    let min_contribution = u64_at(args, 10);
    let fee_bps = u16_at(args, 18);
    let enabled = args[20];
    if enabled > 1 {
        return Err(Fail::InvalidInstructionData);
    }
    if pot_per_clan == 0 || min_contribution == 0 || min_contribution > pot_per_clan {
        return Err(InvalidAmount.into());
    }
    if fee_bps > MAX_FEE_BPS {
        return Err(InvalidFeeBps.into());
    }
    // Verify 2 * pot_per_clan fits in u64 without overflow.
    if pot_per_clan.checked_mul(2).is_none() {
        return Err(MathOverflow.into());
    }

    let id_bytes = tier_id.to_le_bytes();
    if empty(tier_acc) {
        let b = create_pda_for(
            program,
            admin,
            tier_acc,
            WarTier::TOTAL_LEN,
            program,
            &[TIER_SEED, &id_bytes],
        )?;
        let t = fresh::<WarTier>(program, tier_acc)?;
        t.tier_id = tier_id;
        t.mint = *key(mint);
        t.pot_per_clan = pot_per_clan;
        t.min_contribution = min_contribution;
        t.fee_bps = fee_bps;
        t.enabled = enabled;
        t.bump = b;
    } else {
        check_pda(program, tier_acc, &[TIER_SEED, &id_bytes])?;
        let t = open::<WarTier>(program, tier_acc)?;
        // Mint is immutable on an existing tier so indices stay unambiguous.
        if !same(&t.mint, key(mint)) {
            return Err(InvalidMint.into());
        }
        t.pot_per_clan = pot_per_clan;
        t.min_contribution = min_contribution;
        t.fee_bps = fee_bps;
        t.enabled = enabled;
    }
    Ok(())
}

// ─── 5..9: Clan Crowdfunding (Pledge Lifecycle) ───────────────────────────────

/// Accounts: config(r), creator(ws), tier(r), pledge(w), pledge_vault(w),
///           vault_authority(r), mint(r), token_program(r), system(r), settlement_authority(s).
/// Data (26): pledge_id(8) | clan_id(8) | tier_id(2) | funding_deadline(8).
fn open_pledge(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<26>(args)?;
    let [config_acc, creator, tier_acc, pledge_acc, vault_acc, vault_auth, mint, token_prog, sys, authority, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(creator)?;
    signed(authority)?;
    if !creator.is_writable() || !pledge_acc.is_writable() || !vault_acc.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_token_program(token_prog)?;
    check_system(sys)?;
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;
    if cfg.paused != 0 {
        return Err(ProtocolPaused.into());
    }
    if !same(key(authority), &cfg.settlement_authority) && !same(key(authority), &cfg.admin) {
        return Err(Unauthorized.into());
    }

    let pledge_id = u64_at(args, 0);
    let clan_id = u64_at(args, 8);
    let tier_id = u16_at(args, 16);
    let funding_deadline = i64_at(args, 18);
    if pledge_id == 0 {
        return Err(InvalidPledgeId.into());
    }
    if clan_id == 0 {
        return Err(InvalidClan.into());
    }
    let ts = now()?;
    if funding_deadline <= ts {
        return Err(FundingDeadlinePassed.into());
    }
    let max_deadline = ts.checked_add(MAX_FUNDING_WINDOW_SECS).ok_or(MathOverflow)?;
    if funding_deadline > max_deadline {
        return Err(FundingWindowTooLong.into());
    }

    let tier_bytes = tier_id.to_le_bytes();
    check_pda(program, tier_acc, &[TIER_SEED, &tier_bytes])?;
    let tier = open::<WarTier>(program, tier_acc)?;
    if tier.enabled == 0 {
        return Err(TierDisabled.into());
    }
    if !same(&tier.mint, key(mint)) {
        return Err(InvalidMint.into());
    }
    if !empty(pledge_acc) || !empty(vault_acc) {
        return Err(Fail::AccountAlreadyInitialized);
    }

    let id_bytes = pledge_id.to_le_bytes();
    let vault_auth_bump = pow_kit::bump(program, vault_auth, &[PLEDGE_AUTH_SEED, &id_bytes])?;
    create_token_vault(
        program,
        creator,
        vault_acc,
        mint,
        vault_auth,
        &[PLEDGE_VAULT_SEED, &id_bytes],
    )?;
    let b = create_pda_for(
        program,
        creator,
        pledge_acc,
        ClanPledge::TOTAL_LEN,
        program,
        &[PLEDGE_SEED, &id_bytes],
    )?;

    let p = fresh::<ClanPledge>(program, pledge_acc)?;
    p.pledge_id = pledge_id;
    p.clan_id = clan_id;
    p.tier_id = tier_id;
    p.mint = tier.mint;
    p.pot_amount = tier.pot_per_clan;
    p.min_contribution = tier.min_contribution;
    p.funded_amount = 0;
    p.funding_deadline = funding_deadline;
    // This slot holds the promised term until match, then the war id or refund cutoff.
    p.war_id = u64::from(cfg.claim_window_secs.max(MIN_WINDOW_SECS));
    p.fee_bps = tier.fee_bps;
    p.contributions_open = 0;
    p.state = PLEDGE_FUNDING;
    p.bump = b;
    p.vault_auth_bump = vault_auth_bump;
    p.creator = *key(creator);
    Ok(())
}

/// Accounts: config(r), contributor(ws), pledge(w), pledge_vault(w), vault_authority(r),
///           contributor_token(w), mint(r), contribution(w), token_program(r), system(r),
///           settlement_authority(s).
/// Data (16): pledge_id(8) | amount(8).
fn contribute_pledge(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<16>(args)?;
    let [config_acc, contributor, pledge_acc, vault_acc, vault_auth, contrib_tok, mint, contrib_acc, token_prog, sys, authority, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(contributor)?;
    signed(authority)?;
    if !contributor.is_writable()
        || !pledge_acc.is_writable()
        || !vault_acc.is_writable()
        || !contrib_tok.is_writable()
        || !contrib_acc.is_writable()
    {
        return Err(Fail::InvalidAccountData);
    }
    check_token_program(token_prog)?;
    check_system(sys)?;
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;
    if cfg.paused != 0 {
        return Err(ProtocolPaused.into());
    }
    if !same(key(authority), &cfg.settlement_authority) && !same(key(authority), &cfg.admin) {
        return Err(Unauthorized.into());
    }

    let pledge_id = u64_at(args, 0);
    let amount = u64_at(args, 8);
    if amount == 0 {
        return Err(InvalidAmount.into());
    }

    let id_bytes = pledge_id.to_le_bytes();
    check_pda(program, pledge_acc, &[PLEDGE_SEED, &id_bytes])?;
    check_pda(program, vault_acc, &[PLEDGE_VAULT_SEED, &id_bytes])?;
    check_pda(program, vault_auth, &[PLEDGE_AUTH_SEED, &id_bytes])?;

    let p = open::<ClanPledge>(program, pledge_acc)?;
    if p.state != PLEDGE_FUNDING {
        return Err(InvalidPledgeState.into());
    }
    if now()? >= p.funding_deadline {
        return Err(FundingDeadlinePassed.into());
    }
    if !same(&p.mint, key(mint)) {
        return Err(InvalidMint.into());
    }
    check_token(vault_acc, mint, Some(key(vault_auth)))?;
    check_token(contrib_tok, mint, Some(key(contributor)))?;

    let funded_after = p.funded_amount.checked_add(amount).ok_or(MathOverflow)?;
    if funded_after > p.pot_amount {
        return Err(Overfunded.into());
    }
    // Enforce min_contribution unless this deposit completes the exact remaining pot.
    if amount < p.min_contribution && funded_after != p.pot_amount {
        return Err(BelowMinContribution.into());
    }

    let is_new = empty(contrib_acc);
    if is_new {
        let cb = create_pda_for(
            program,
            contributor,
            contrib_acc,
            PledgeContribution::TOTAL_LEN,
            program,
            &[CONTRIB_SEED, &id_bytes, key(contributor)],
        )?;
        let c = fresh::<PledgeContribution>(program, contrib_acc)?;
        c.pledge_id = pledge_id;
        c.contributor = *key(contributor);
        c.amount = 0;
        c.bump = cb;
        p.contributions_open = p.contributions_open.checked_add(1).ok_or(MathOverflow)?;
    } else {
        check_pda(program, contrib_acc, &[CONTRIB_SEED, &id_bytes, key(contributor)])?;
    }

    let c = open::<PledgeContribution>(program, contrib_acc)?;
    if c.pledge_id != pledge_id || !same(&c.contributor, key(contributor)) {
        return Err(Fail::InvalidAccountData);
    }
    c.amount = c.amount.checked_add(amount).ok_or(MathOverflow)?;
    p.funded_amount = funded_after;
    if funded_after == p.pot_amount {
        p.state = PLEDGE_READY;
    }

    spl_transfer(&[contrib_tok, mint, vault_acc, contributor], amount, &[])
}

/// Cancels an unmatched pledge (`Funding` or `Ready` -> `Refundable`).
/// Creator, admin, or settlement_authority may cancel anytime before match;
/// ANY caller may cancel once `now >= funding_deadline`.
/// Accounts: config(r), caller(s), pledge(w). Data (8): pledge_id(8).
fn cancel_pledge(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [config_acc, caller, pledge_acc, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(caller)?;
    if !pledge_acc.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;

    let pledge_id = u64_at(args, 0);
    check_pda(program, pledge_acc, &[PLEDGE_SEED, &pledge_id.to_le_bytes()])?;
    let p = open::<ClanPledge>(program, pledge_acc)?;
    if p.state != PLEDGE_FUNDING && p.state != PLEDGE_READY {
        return Err(InvalidPledgeState.into());
    }

    let privileged = same(key(caller), &p.creator)
        || same(key(caller), &cfg.admin)
        || same(key(caller), &cfg.settlement_authority);
    if !privileged && now()? < p.funding_deadline {
        return Err(FundingDeadlineOpen.into());
    }
    // Legacy unscheduled pledges receive the longest supported claim period.
    let term = if p.war_id == 0 { u64::from(MAX_CLAIM_WINDOW_SECS) } else { p.war_id };
    p.war_id = u64::try_from(now()?.max(p.funding_deadline)).map_err(|_| MathOverflow)?
        .checked_add(term).ok_or(MathOverflow)?;
    p.state = PLEDGE_REFUNDABLE;
    Ok(())
}

/// 1:1 refund of a `Refundable` (unmatched) pledge contribution; closes contribution PDA to `contributor`.
/// Permissionless: tokens always go to `contributor_token` (owned by `contributor`) and rent to `contributor`.
/// Accounts: pledge(w), pledge_vault(w), vault_authority(r), mint(r),
///           contribution(w), contributor(w), contributor_token(w), caller(s), token_program(r).
/// Data (8): pledge_id(8).
fn refund_pledge(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [pledge_acc, vault_acc, vault_auth, mint, contrib_acc, contributor, contrib_tok, caller, token_prog, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(caller)?;
    if !pledge_acc.is_writable()
        || !vault_acc.is_writable()
        || !contrib_acc.is_writable()
        || !contributor.is_writable()
        || !contrib_tok.is_writable()
    {
        return Err(Fail::InvalidAccountData);
    }
    check_token_program(token_prog)?;
    let pledge_id = u64_at(args, 0);
    let id_bytes = pledge_id.to_le_bytes();
    check_pda(program, pledge_acc, &[PLEDGE_SEED, &id_bytes])?;
    check_pda(program, vault_acc, &[PLEDGE_VAULT_SEED, &id_bytes])?;
    check_pda(program, vault_auth, &[PLEDGE_AUTH_SEED, &id_bytes])?;

    let p = open::<ClanPledge>(program, pledge_acc)?;
    if p.state != PLEDGE_REFUNDABLE {
        return Err(InvalidPledgeState.into());
    }
    if !same(&p.mint, key(mint)) {
        return Err(InvalidMint.into());
    }
    check_token(vault_acc, mint, Some(key(vault_auth)))?;

    let c = open::<PledgeContribution>(program, contrib_acc)?;
    if c.pledge_id != pledge_id || !same(&c.contributor, key(contributor)) {
        return Err(Unauthorized.into());
    }
    check_pda(program, contrib_acc, &[CONTRIB_SEED, &id_bytes, key(contributor)])?;
    check_token(contrib_tok, mint, Some(key(contributor)))?;

    let amount = c.amount;
    let auth_bump = [p.vault_auth_bump];
    p.contributions_open = p.contributions_open.checked_sub(1).ok_or(MathOverflow)?;

    spl_transfer(
        &[vault_acc, mint, contrib_tok, vault_auth],
        amount,
        &[PLEDGE_AUTH_SEED, &id_bytes, &auth_bump],
    )?;
    close_account(contrib_acc, contributor)
}

/// Closes a fully refunded unmatched pledge + its SPL vault, sweeping any unsolicited stray
/// token dust to `fee_treasury` and returning all rent to `pledge.creator`.
/// Accounts: config(r), caller(s), pledge(w), pledge_vault(w), vault_authority(r),
///           mint(r), treasury_token(w), creator(w), token_program(r).
/// Data (8): pledge_id(8).
fn close_pledge(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [config_acc, caller, pledge_acc, vault_acc, vault_auth, mint, treasury_tok, creator, token_prog, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(caller)?;
    if !pledge_acc.is_writable()
        || !vault_acc.is_writable()
        || !treasury_tok.is_writable()
        || !creator.is_writable()
    {
        return Err(Fail::InvalidAccountData);
    }
    check_token_program(token_prog)?;
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;

    let pledge_id = u64_at(args, 0);
    let id_bytes = pledge_id.to_le_bytes();
    check_pda(program, pledge_acc, &[PLEDGE_SEED, &id_bytes])?;
    check_pda(program, vault_acc, &[PLEDGE_VAULT_SEED, &id_bytes])?;
    check_pda(program, vault_auth, &[PLEDGE_AUTH_SEED, &id_bytes])?;

    let p = open::<ClanPledge>(program, pledge_acc)?;
    if p.state != PLEDGE_REFUNDABLE {
        return Err(InvalidPledgeState.into());
    }
    if p.contributions_open != 0 {
        return Err(ContributionsOpen.into());
    }
    if !same(&p.creator, key(creator)) {
        return Err(Unauthorized.into());
    }
    if !same(&p.mint, key(mint)) {
        return Err(InvalidMint.into());
    }
    check_token(vault_acc, mint, Some(key(vault_auth)))?;
    check_token(treasury_tok, mint, Some(&cfg.fee_treasury))?;

    let auth_bump = [p.vault_auth_bump];
    let dust = token_amount(vault_acc)?;
    spl_transfer(
        &[vault_acc, mint, treasury_tok, vault_auth],
        dust,
        &[PLEDGE_AUTH_SEED, &id_bytes, &auth_bump],
    )?;
    spl_close(
        &[vault_acc, creator, vault_auth],
        &[PLEDGE_AUTH_SEED, &id_bytes, &auth_bump],
    )?;
    close_account(pledge_acc, creator)
}

/// Permissionless post-deadline escape hatch for a `Refundable` unmatched pledge:
/// if a contributor has not refunded (or their SPL token account is frozen/blacklisted) after
/// the stored refund deadline, sweeps their tokens to `cfg.fee_treasury`
/// and closes `PledgeContribution` (returning rent to `contributor`) so `ClosePledge` is never blocked.
///
/// Accounts (10): config(r), caller(s), pledge(w), pledge_vault(w), vault_authority(r), mint(r),
///                contribution(w), contributor(w), treasury_token(w), token_program(r).
/// Data (8): pledge_id(8).
fn sweep_expired_pledge(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [config_acc, caller, pledge_acc, vault_acc, vault_auth, mint, contrib_acc, contributor, treasury_tok, token_prog, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(caller)?;
    if !pledge_acc.is_writable()
        || !vault_acc.is_writable()
        || !contrib_acc.is_writable()
        || !contributor.is_writable()
        || !treasury_tok.is_writable()
    {
        return Err(Fail::InvalidAccountData);
    }
    check_token_program(token_prog)?;
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;

    let pledge_id = u64_at(args, 0);
    let id_bytes = pledge_id.to_le_bytes();
    check_pda(program, pledge_acc, &[PLEDGE_SEED, &id_bytes])?;
    check_pda(program, vault_acc, &[PLEDGE_VAULT_SEED, &id_bytes])?;
    check_pda(program, vault_auth, &[PLEDGE_AUTH_SEED, &id_bytes])?;

    let p = open::<ClanPledge>(program, pledge_acc)?;
    if p.state != PLEDGE_REFUNDABLE {
        return Err(InvalidPledgeState.into());
    }
    // A legacy refundable pledge without a recorded cutoff remains refundable.
    if p.war_id == 0 || u64::try_from(now()?).map_err(|_| MathOverflow)? <= p.war_id {
        return Err(ClaimWindowOpen.into());
    }
    if !same(&p.mint, key(mint)) {
        return Err(InvalidMint.into());
    }
    check_token(vault_acc, mint, Some(key(vault_auth)))?;
    check_token(treasury_tok, mint, Some(&cfg.fee_treasury))?;

    let c = open::<PledgeContribution>(program, contrib_acc)?;
    if c.pledge_id != pledge_id || !same(&c.contributor, key(contributor)) {
        return Err(Unauthorized.into());
    }
    check_pda(program, contrib_acc, &[CONTRIB_SEED, &id_bytes, key(contributor)])?;

    let amount = c.amount;
    let auth_bump = [p.vault_auth_bump];
    p.contributions_open = p.contributions_open.checked_sub(1).ok_or(MathOverflow)?;
    spl_transfer(
        &[vault_acc, mint, treasury_tok, vault_auth],
        amount,
        &[PLEDGE_AUTH_SEED, &id_bytes, &auth_bump],
    )?;
    close_account(contrib_acc, contributor)
}

// ─── 10..15: War Matchmaking, Settlement, Claims, Sweeps, Cleanup ─────────────

/// Atomically pairs two `Ready` equal-tier pledges into an `Active` `WarEscrow`, merges both vaults
/// into `war_vault` (`2 * pot_per_clan`), and closes both temporary pledge vaults immediately.
///
/// Accounts (16):
///   0 config(r), 1 settlement_authority(ws),
///   2 pledge_a(w), 3 pledge_a_vault(w), 4 pledge_a_auth(r), 5 creator_a(w),
///   6 pledge_b(w), 7 pledge_b_vault(w), 8 pledge_b_auth(r), 9 creator_b(w),
///   10 war(w), 11 war_vault(w), 12 war_auth(r), 13 mint(r), 14 token_program(r), 15 system(r).
/// Data (33): war_id(8) | pledge_a_id(8) | pledge_b_id(8) | mode(1) | battle_end(8).
const DIRECT: u64 = 1;
const LEDGER_TIEBREAK: u64 = 2;
const LEDGER_STARS: u64 = 3;

fn match_war(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<33>(args)?;
    let [config_acc, authority, pa_acc, va_acc, aa_acc, ca_acc, pb_acc, vb_acc, ab_acc, cb_acc, war_acc, wv_acc, wa_acc, mint, token_prog, sys, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(authority)?;
    if !authority.is_writable()
        || !pa_acc.is_writable()
        || !va_acc.is_writable()
        || !ca_acc.is_writable()
        || !pb_acc.is_writable()
        || !vb_acc.is_writable()
        || !cb_acc.is_writable()
        || !war_acc.is_writable()
        || !wv_acc.is_writable()
    {
        return Err(Fail::InvalidAccountData);
    }
    check_token_program(token_prog)?;
    check_system(sys)?;
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;
    if cfg.paused != 0 {
        return Err(ProtocolPaused.into());
    }
    if !same(key(authority), &cfg.settlement_authority) {
        return Err(Unauthorized.into());
    }

    let war_id = u64_at(args, 0);
    let pledge_a_id = u64_at(args, 8);
    let pledge_b_id = u64_at(args, 16);
    if war_id == 0 || pledge_a_id == pledge_b_id || same(key(pa_acc), key(pb_acc)) {
        return Err(PledgeMismatch.into());
    }

    let pa_bytes = pledge_a_id.to_le_bytes();
    let pb_bytes = pledge_b_id.to_le_bytes();
    let war_bytes = war_id.to_le_bytes();

    check_pda(program, pa_acc, &[PLEDGE_SEED, &pa_bytes])?;
    check_pda(program, va_acc, &[PLEDGE_VAULT_SEED, &pa_bytes])?;
    check_pda(program, aa_acc, &[PLEDGE_AUTH_SEED, &pa_bytes])?;
    check_pda(program, pb_acc, &[PLEDGE_SEED, &pb_bytes])?;
    check_pda(program, vb_acc, &[PLEDGE_VAULT_SEED, &pb_bytes])?;
    check_pda(program, ab_acc, &[PLEDGE_AUTH_SEED, &pb_bytes])?;

    let pa = open::<ClanPledge>(program, pa_acc)?;
    let pb = open::<ClanPledge>(program, pb_acc)?;
    if pa.state != PLEDGE_READY || pb.state != PLEDGE_READY {
        return Err(InvalidPledgeState.into());
    }
    let ts = now()?;
    if ts >= pa.funding_deadline || ts >= pb.funding_deadline {
        return Err(FundingDeadlinePassed.into());
    }
    let mode = u64::from(args[24]);
    let end = i64_at(args, 25);
    let expiry = ts.checked_add(i64::from(cfg.settlement_window_secs)).ok_or(MathOverflow)?;
    if !(DIRECT..=LEDGER_STARS).contains(&mode)
        || end <= ts || end.checked_add(3600).ok_or(MathOverflow)? > expiry {
        return Err(Fail::InvalidInstructionData);
    }
    if pa.clan_id == pb.clan_id {
        return Err(InvalidClan.into());
    }
    if !same(&pa.mint, key(mint))
        || !same(&pb.mint, key(mint))
        || pa.pot_amount != pb.pot_amount
        || pa.fee_bps != pb.fee_bps
        || pa.funded_amount != pa.pot_amount
        || pb.funded_amount != pb.pot_amount
    {
        return Err(PledgeMismatch.into());
    }
    if !same(&pa.creator, key(ca_acc)) || !same(&pb.creator, key(cb_acc)) {
        return Err(Unauthorized.into());
    }
    check_token(va_acc, mint, Some(key(aa_acc)))?;
    check_token(vb_acc, mint, Some(key(ab_acc)))?;
    if !empty(war_acc) || !empty(wv_acc) {
        return Err(Fail::AccountAlreadyInitialized);
    }

    let pot = pa.pot_amount;
    let fee_bps = pa.fee_bps;
    let clan_a = pa.clan_id;
    let clan_b = pb.clan_id;
    let abump_a = [pa.vault_auth_bump];
    let abump_b = [pb.vault_auth_bump];

    // Transition both pledges to Matched before CPIs.
    pa.state = PLEDGE_MATCHED;
    let term = u64::from(cfg.claim_window_secs.max(MIN_WINDOW_SECS)).max(pa.war_id).max(pb.war_id);
    pa.war_id = war_id;
    pb.state = PLEDGE_MATCHED;
    pb.war_id = war_id;

    let war_auth_bump = pow_kit::bump(program, wa_acc, &[WAR_AUTH_SEED, &war_bytes])?;
    create_token_vault(
        program,
        authority,
        wv_acc,
        mint,
        wa_acc,
        &[WAR_VAULT_SEED, &war_bytes],
    )?;
    let wb = create_pda_for(
        program,
        authority,
        war_acc,
        WarEscrow::TOTAL_LEN,
        program,
        &[WAR_SEED, &war_bytes],
    )?;

    // Move full balance of each pledge vault (tolerating exact pot) into war_vault, then close both temp vaults.
    let bal_a = token_amount(va_acc)?;
    let bal_b = token_amount(vb_acc)?;
    if bal_a < pot || bal_b < pot {
        return Err(InvalidVault.into());
    }
    spl_transfer(&[va_acc, mint, wv_acc, aa_acc], bal_a, &[PLEDGE_AUTH_SEED, &pa_bytes, &abump_a])?;
    spl_close(&[va_acc, ca_acc, aa_acc], &[PLEDGE_AUTH_SEED, &pa_bytes, &abump_a])?;
    spl_transfer(&[vb_acc, mint, wv_acc, ab_acc], bal_b, &[PLEDGE_AUTH_SEED, &pb_bytes, &abump_b])?;
    spl_close(&[vb_acc, cb_acc, ab_acc], &[PLEDGE_AUTH_SEED, &pb_bytes, &abump_b])?;

    let w = fresh::<WarEscrow>(program, war_acc)?;
    w.war_id = war_id;
    w.pledge_a = pledge_a_id;
    w.pledge_b = pledge_b_id;
    w.clan_a = clan_a;
    w.clan_b = clan_b;
    w.mint = *key(mint);
    w.pot_per_clan = pot;
    w.fee_bps = fee_bps;
    w.matched_at = ts;
    // Active-only union. Settlement replaces all four fields with payout data.
    w.claim_start = end;
    w.claim_deadline = expiry;
    w.winner_pledge = mode;
    w.claimed_total = 0;
    w.swept_total = 0;
    w.fee_paid = term;
    w.state = WAR_ACTIVE;
    w.bump = wb;
    w.vault_auth_bump = war_auth_bump;
    w.opener = *key(authority);
    Ok(())
}

/// Shared settlement core used by both `SubmitWarResult` (authority) and
/// `SubmitWarResultFromLedger` (settlement signer, derived from MagicBlock ER `WarLedger`).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn settle_war_inner(
    program: &Address,
    cfg: &WarConfig,
    war_id: u64,
    outcome: u8,
    from_ledger: bool,
    war_acc: &AccountView,
    wv_acc: &AccountView,
    wa_acc: &AccountView,
    mint: &AccountView,
    treasury_tok: &AccountView,
) -> Res {
    if outcome > OUTCOME_CLAN_B {
        return Err(Fail::InvalidInstructionData);
    }
    let war_bytes = war_id.to_le_bytes();
    check_pda(program, war_acc, &[WAR_SEED, &war_bytes])?;
    check_pda(program, wv_acc, &[WAR_VAULT_SEED, &war_bytes])?;
    check_pda(program, wa_acc, &[WAR_AUTH_SEED, &war_bytes])?;

    let w = open::<WarEscrow>(program, war_acc)?;
    if w.state != WAR_ACTIVE {
        return Err(InvalidWarState.into());
    }
    let ts = now()?;
    if cfg.paused != 0 {
        return Err(ProtocolPaused.into());
    }
    if !matches!(w.winner_pledge, DIRECT | LEDGER_TIEBREAK | LEDGER_STARS)
        || (w.winner_pledge != DIRECT) != from_ledger {
        return Err(InvalidWarState.into());
    }
    if ts < w.claim_start {
        return Err(SettlementOpen.into());
    }
    let settle_deadline = w.claim_deadline;
    if ts >= settle_deadline {
        return Err(SettlementExpired.into());
    }
    if !same(&w.mint, key(mint)) {
        return Err(InvalidMint.into());
    }
    check_token(wv_acc, mint, Some(key(wa_acc)))?;
    check_token(treasury_tok, mint, Some(&cfg.fee_treasury))?;

    let claim_deadline = ts
        .checked_add(i64::try_from(w.fee_paid).map_err(|_| MathOverflow)?)
        .ok_or(MathOverflow)?;
    w.claim_start = ts;
    w.claim_deadline = claim_deadline;

    if outcome == OUTCOME_DRAW {
        w.state = WAR_REFUNDABLE;
        w.winner_pledge = 0;
        w.fee_paid = 0;
        return Ok(());
    }

    w.state = WAR_CLAIMABLE;
    w.winner_pledge = if outcome == OUTCOME_CLAN_A {
        w.pledge_a
    } else {
        w.pledge_b
    };

    let fee = base_platform_fee(w.pot_per_clan, w.fee_bps)?;
    w.fee_paid = fee;
    let auth_bump = [w.vault_auth_bump];
    spl_transfer(
        &[wv_acc, mint, treasury_tok, wa_acc],
        fee,
        &[WAR_AUTH_SEED, &war_bytes, &auth_bump],
    )
}

/// Submits the war outcome (`0 = Draw -> RefundClaimable`, `1 = Clan A wins`, `2 = Clan B wins`).
/// Accounts: config(r), settlement_authority(s), war(w), war_vault(w), war_auth(r),
///           mint(r), treasury_token(w), token_program(r).
/// Data (9): war_id(8) | outcome(1).
fn submit_war_result(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<9>(args)?;
    let [config_acc, authority, war_acc, wv_acc, wa_acc, mint, treasury_tok, token_prog, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(authority)?;
    if !war_acc.is_writable() || !wv_acc.is_writable() || !treasury_tok.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_token_program(token_prog)?;
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;
    if !same(key(authority), &cfg.settlement_authority) {
        return Err(Unauthorized.into());
    }
    settle_war_inner(
        program,
        cfg,
        u64_at(args, 0),
        args[8],
        false,
        war_acc,
        wv_acc,
        wa_acc,
        mint,
        treasury_tok,
    )
}

/// Settlement signed by the current authority directly from an undelegated, finalized MagicBlock ER `WarLedger` on L1,
/// verified against `WarReplayLog` so every raid's full binary `ReplayRecord` MUST be published on L1
/// and match `WarLedger.attacks_chain` byte-for-byte before the 2x pot unlocks.
/// Outcome is computed deterministically on-chain from `(clan_a_stars, clan_a_destruction_bps)` vs
/// `(clan_b_stars, clan_b_destruction_bps)`.
/// Accounts (10): config(r), caller(s), war(w), war_ledger(r), war_replay_log(r), war_vault(w),
///                war_auth(r), mint(r), treasury_token(w), token_program(r).
/// Data (8): war_id(8).
fn submit_war_result_from_ledger(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [config_acc, caller, war_acc, ledger_acc, replay_log_acc, wv_acc, wa_acc, mint, treasury_tok, token_prog, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(caller)?;
    if !war_acc.is_writable() || !wv_acc.is_writable() || !treasury_tok.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_token_program(token_prog)?;
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;

    let war_id = u64_at(args, 0);
    let war_bytes = war_id.to_le_bytes();
    check_pda(program, ledger_acc, &[WAR_LEDGER_SEED, &war_bytes])?;
    let l = open::<WarLedger>(program, ledger_acc)?;
    if !same(key(caller), &cfg.settlement_authority) || !same(key(caller), &l.settlement_authority) {
        return Err(Unauthorized.into());
    }
    check_pda(program, war_acc, &[WAR_SEED, &war_bytes])?;
    let w = open::<WarEscrow>(program, war_acc)?;
    if u64::from(l.settlement_mode) != w.winner_pledge || l.war_id != war_id || l.finalized == 0 || l.clan_a != w.clan_a || l.clan_b != w.clan_b {
        return Err(InvalidWarLedger.into());
    }
    check_pda(program, replay_log_acc, &[WAR_REPLAY_LOG_SEED, &war_bytes])?;
    let rl = open::<WarReplayLog>(program, replay_log_acc)?;
    if rl.war_id != war_id
        || rl.in_progress_count != 0
        || u32::from(rl.published_count) != l.attacks_recorded
        || !same(&rl.published_chain, &l.attacks_chain)
    {
        return Err(ReplaysNotPublished.into());
    }
    let (a_stars, b_stars) = (l.clan_a_stars, l.clan_b_stars);
    let (a_dest, b_dest) = (l.clan_a_destruction_bps, l.clan_b_destruction_bps);
    let outcome = match a_stars.cmp(&b_stars) {
        Ordering::Greater => OUTCOME_CLAN_A,
        Ordering::Less => OUTCOME_CLAN_B,
        Ordering::Equal if w.winner_pledge == LEDGER_STARS => OUTCOME_DRAW,
        Ordering::Equal => match a_dest.cmp(&b_dest) {
            Ordering::Greater => OUTCOME_CLAN_A,
            Ordering::Less => OUTCOME_CLAN_B,
            Ordering::Equal => OUTCOME_DRAW,
        },
    };
    settle_war_inner(
        program,
        cfg,
        war_id,
        outcome,
        true,
        war_acc,
        wv_acc,
        wa_acc,
        mint,
        treasury_tok,
    )
}

/// Permissionless escape hatch: if an `Active` war passes `settlement_window_secs` without a result,
/// anyone moves it to `RefundClaimable` (1:1 refund to all contributors on both sides, 0 fee).
/// Accounts: config(r), caller(s), war(w). Data (8): war_id(8).
fn cancel_stalled_war(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [config_acc, caller, war_acc, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(caller)?;
    if !war_acc.is_writable() {
        return Err(Fail::InvalidAccountData);
    }
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;

    let war_id = u64_at(args, 0);
    check_pda(program, war_acc, &[WAR_SEED, &war_id.to_le_bytes()])?;
    let w = open::<WarEscrow>(program, war_acc)?;
    if w.state != WAR_ACTIVE {
        return Err(InvalidWarState.into());
    }
    let ts = now()?;
    let (settle_deadline, term) = if w.winner_pledge == 0 {
        // Legacy active escrows have no mode and can only be refunded.
        (w.matched_at.checked_add(i64::from(cfg.settlement_window_secs)).ok_or(MathOverflow)?,
         i64::from(MAX_CLAIM_WINDOW_SECS))
    } else {
        (w.claim_deadline, i64::try_from(w.fee_paid).map_err(|_| MathOverflow)?)
    };
    if ts < settle_deadline {
        return Err(SettlementOpen.into());
    }
    w.state = WAR_REFUNDABLE;
    w.winner_pledge = 0;
    w.claim_start = ts;
    w.fee_paid = 0;
    w.claim_deadline = ts
        .checked_add(term)
        .ok_or(MathOverflow)?;
    Ok(())
}

/// Claims a war payout (`2x` minus optional `fee_bps` for winners, `1x` for draws/stalled refunds,
/// or `0` for losing contributors to reclaim their contribution PDA rent immediately).
///
/// Accounts: war(w), pledge(w), war_vault(w), war_auth(r), mint(r), contribution(w),
///           contributor(w), contributor_token(w), caller(s), token_program(r).
/// Data (8): war_id(8).
fn claim_war_payout(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [war_acc, pledge_acc, wv_acc, wa_acc, mint, contrib_acc, contributor, contrib_tok, caller, token_prog, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(caller)?;
    if !war_acc.is_writable()
        || !pledge_acc.is_writable()
        || !wv_acc.is_writable()
        || !contrib_acc.is_writable()
        || !contributor.is_writable()
    {
        return Err(Fail::InvalidAccountData);
    }
    check_token_program(token_prog)?;
    let war_id = u64_at(args, 0);
    let war_bytes = war_id.to_le_bytes();
    check_pda(program, war_acc, &[WAR_SEED, &war_bytes])?;
    check_pda(program, wv_acc, &[WAR_VAULT_SEED, &war_bytes])?;
    check_pda(program, wa_acc, &[WAR_AUTH_SEED, &war_bytes])?;

    let w = open::<WarEscrow>(program, war_acc)?;
    if w.state != WAR_CLAIMABLE && w.state != WAR_REFUNDABLE {
        return Err(InvalidWarState.into());
    }
    if !same(&w.mint, key(mint)) {
        return Err(InvalidMint.into());
    }
    check_token(wv_acc, mint, Some(key(wa_acc)))?;

    let p = open::<ClanPledge>(program, pledge_acc)?;
    let pledge_id = p.pledge_id;
    if p.state != PLEDGE_MATCHED
        || p.war_id != war_id
        || (pledge_id != w.pledge_a && pledge_id != w.pledge_b)
    {
        return Err(InvalidPledgeState.into());
    }
    let pledge_bytes = pledge_id.to_le_bytes();
    check_pda(program, pledge_acc, &[PLEDGE_SEED, &pledge_bytes])?;

    let c = open::<PledgeContribution>(program, contrib_acc)?;
    if c.pledge_id != pledge_id || !same(&c.contributor, key(contributor)) {
        return Err(Unauthorized.into());
    }
    check_pda(program, contrib_acc, &[CONTRIB_SEED, &pledge_bytes, key(contributor)])?;

    let ts = now()?;
    let payout = if w.state == WAR_CLAIMABLE {
        if pledge_id == w.winner_pledge {
            if ts < w.claim_start {
                return Err(ClaimWindowNotOpen.into());
            }
            if ts > w.claim_deadline {
                return Err(ClaimExpired.into());
            }
            winner_payout(c.amount, w.fee_bps)?
        } else {
            // Losing contributor: 0 payout, can close PDA immediately to recover rent.
            0
        }
    } else {
        if ts < w.claim_start {
            return Err(ClaimWindowNotOpen.into());
        }
        if ts > w.claim_deadline {
            return Err(ClaimExpired.into());
        }
        c.amount
    };

    if payout > 0 {
        // Contributor signs when claiming their tokens.
        if !same(key(caller), key(contributor)) {
            return Err(Unauthorized.into());
        }
        if !contrib_tok.is_writable() {
            return Err(Fail::InvalidAccountData);
        }
        check_token(contrib_tok, mint, Some(key(contributor)))?;
        w.claimed_total = w.claimed_total.checked_add(payout).ok_or(MathOverflow)?;
    }

    p.contributions_open = p.contributions_open.checked_sub(1).ok_or(MathOverflow)?;
    let auth_bump = [w.vault_auth_bump];
    spl_transfer(
        &[wv_acc, mint, contrib_tok, wa_acc],
        payout,
        &[WAR_AUTH_SEED, &war_bytes, &auth_bump],
    )?;
    close_account(contrib_acc, contributor)
}

/// Permissionless post-deadline sweep: moves any unclaimed winner/refund payout to `fee_treasury`
/// and closes `PledgeContribution` returning rent directly to `contributor`.
///
/// Accounts: config(r), caller(s), war(w), pledge(w), war_vault(w), war_auth(r), mint(r),
///           contribution(w), contributor(w), treasury_token(w), token_program(r).
/// Data (8): war_id(8).
fn sweep_expired_war_claim(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [config_acc, caller, war_acc, pledge_acc, wv_acc, wa_acc, mint, contrib_acc, contributor, treasury_tok, token_prog, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(caller)?;
    if !war_acc.is_writable()
        || !pledge_acc.is_writable()
        || !wv_acc.is_writable()
        || !contrib_acc.is_writable()
        || !contributor.is_writable()
        || !treasury_tok.is_writable()
    {
        return Err(Fail::InvalidAccountData);
    }
    check_token_program(token_prog)?;
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;

    let war_id = u64_at(args, 0);
    let war_bytes = war_id.to_le_bytes();
    check_pda(program, war_acc, &[WAR_SEED, &war_bytes])?;
    check_pda(program, wv_acc, &[WAR_VAULT_SEED, &war_bytes])?;
    check_pda(program, wa_acc, &[WAR_AUTH_SEED, &war_bytes])?;

    let w = open::<WarEscrow>(program, war_acc)?;
    if w.state != WAR_CLAIMABLE && w.state != WAR_REFUNDABLE {
        return Err(InvalidWarState.into());
    }
    if now()? <= w.claim_deadline {
        return Err(ClaimWindowOpen.into());
    }
    if !same(&w.mint, key(mint)) {
        return Err(InvalidMint.into());
    }
    check_token(wv_acc, mint, Some(key(wa_acc)))?;
    check_token(treasury_tok, mint, Some(&cfg.fee_treasury))?;

    let p = open::<ClanPledge>(program, pledge_acc)?;
    let pledge_id = p.pledge_id;
    if p.state != PLEDGE_MATCHED
        || p.war_id != war_id
        || (pledge_id != w.pledge_a && pledge_id != w.pledge_b)
    {
        return Err(InvalidPledgeState.into());
    }
    let pledge_bytes = pledge_id.to_le_bytes();
    check_pda(program, pledge_acc, &[PLEDGE_SEED, &pledge_bytes])?;

    let c = open::<PledgeContribution>(program, contrib_acc)?;
    if c.pledge_id != pledge_id || !same(&c.contributor, key(contributor)) {
        return Err(Unauthorized.into());
    }
    check_pda(program, contrib_acc, &[CONTRIB_SEED, &pledge_bytes, key(contributor)])?;

    let sweep_amount = if w.state == WAR_CLAIMABLE {
        if pledge_id == w.winner_pledge {
            winner_payout(c.amount, w.fee_bps)?
        } else {
            0
        }
    } else {
        c.amount
    };

    w.swept_total = w.swept_total.checked_add(sweep_amount).ok_or(MathOverflow)?;
    p.contributions_open = p.contributions_open.checked_sub(1).ok_or(MathOverflow)?;
    let auth_bump = [w.vault_auth_bump];
    spl_transfer(
        &[wv_acc, mint, treasury_tok, wa_acc],
        sweep_amount,
        &[WAR_AUTH_SEED, &war_bytes, &auth_bump],
    )?;
    close_account(contrib_acc, contributor)
}

/// Permissionless final cleanup once every contribution on BOTH pledges is closed
/// (`contributions_open == 0` via claims or post-deadline sweeps): sweeps any sub-lamport fee
/// rounding dust to `fee_treasury`, closes `war_vault` + `WarEscrow` (rent -> `opener`),
/// `pledge_a` (rent -> `creator_a`), and `pledge_b` (rent -> `creator_b`). Zero stranded rent.
///
/// Accounts (13):
///   0 config(r), 1 caller(s), 2 war(w), 3 pledge_a(w), 4 pledge_b(w),
///   5 war_vault(w), 6 war_auth(r), 7 mint(r), 8 treasury_token(w),
///   9 opener(w), 10 creator_a(w), 11 creator_b(w), 12 token_program(r).
/// Data (8): war_id(8).
fn close_war(program: &Address, accounts: &[AccountView], args: &[u8]) -> Res {
    let args = exact::<8>(args)?;
    let [config_acc, caller, war_acc, pa_acc, pb_acc, wv_acc, wa_acc, mint, treasury_tok, opener, ca_acc, cb_acc, token_prog, ..] =
        accounts
    else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(caller)?;
    if !war_acc.is_writable()
        || !pa_acc.is_writable()
        || !pb_acc.is_writable()
        || !wv_acc.is_writable()
        || !treasury_tok.is_writable()
        || !opener.is_writable()
        || !ca_acc.is_writable()
        || !cb_acc.is_writable()
    {
        return Err(Fail::InvalidAccountData);
    }
    check_token_program(token_prog)?;
    check_pda(program, config_acc, &[CONFIG_SEED])?;
    let cfg = open::<WarConfig>(program, config_acc)?;

    let war_id = u64_at(args, 0);
    let war_bytes = war_id.to_le_bytes();
    check_pda(program, war_acc, &[WAR_SEED, &war_bytes])?;
    check_pda(program, wv_acc, &[WAR_VAULT_SEED, &war_bytes])?;
    check_pda(program, wa_acc, &[WAR_AUTH_SEED, &war_bytes])?;

    let w = open::<WarEscrow>(program, war_acc)?;
    if w.state != WAR_CLAIMABLE && w.state != WAR_REFUNDABLE {
        return Err(InvalidWarState.into());
    }
    if !same(&w.mint, key(mint)) {
        return Err(InvalidMint.into());
    }
    if !same(&w.opener, key(opener)) {
        return Err(Unauthorized.into());
    }
    check_token(wv_acc, mint, Some(key(wa_acc)))?;
    check_token(treasury_tok, mint, Some(&cfg.fee_treasury))?;

    let pa_id = w.pledge_a;
    let pb_id = w.pledge_b;
    let auth_bump = [w.vault_auth_bump];
    check_pda(program, pa_acc, &[PLEDGE_SEED, &pa_id.to_le_bytes()])?;
    check_pda(program, pb_acc, &[PLEDGE_SEED, &pb_id.to_le_bytes()])?;

    let pa = open::<ClanPledge>(program, pa_acc)?;
    let pb = open::<ClanPledge>(program, pb_acc)?;
    if pa.contributions_open != 0 || pb.contributions_open != 0 {
        return Err(ContributionsOpen.into());
    }
    if pa.state != PLEDGE_MATCHED
        || pb.state != PLEDGE_MATCHED
        || pa.war_id != war_id
        || pb.war_id != war_id
    {
        return Err(InvalidPledgeState.into());
    }
    if !same(&pa.creator, key(ca_acc)) || !same(&pb.creator, key(cb_acc)) {
        return Err(Unauthorized.into());
    }

    // Sweep any tiny integer-floor rounding dust (or stray third-party transfers) before closing vault.
    let dust = token_amount(wv_acc)?;
    spl_transfer(
        &[wv_acc, mint, treasury_tok, wa_acc],
        dust,
        &[WAR_AUTH_SEED, &war_bytes, &auth_bump],
    )?;
    spl_close(&[wv_acc, opener, wa_acc], &[WAR_AUTH_SEED, &war_bytes, &auth_bump])?;
    close_account(pa_acc, ca_acc)?;
    close_account(pb_acc, cb_acc)?;
    close_account(war_acc, opener)
}

#[cfg(test)]
mod tests {
    use super::helpers::{base_platform_fee, winner_payout};

    #[test]
    fn zero_fee_pays_exact_2x() {
        let pot = 100_000_000u64; // 100 USDC (6 decimals)
        let splits = [20_000_000u64, 30_000_000, 50_000_000];
        assert_eq!(splits.iter().sum::<u64>(), pot);
        assert_eq!(base_platform_fee(pot, 0).unwrap(), 0);
        let payouts: u64 = splits.iter().map(|&c| winner_payout(c, 0).unwrap()).sum();
        assert_eq!(payouts, 200_000_000);
    }

    #[test]
    fn fee_payouts_never_exceed_distributable_vault() {
        for fee_bps in [0u16, 1, 50, 250, 500, 1000] {
            for pot in [50_000_000u64, 100_000_000, 999_999, 1_000_000_000_000] {
                let fee = base_platform_fee(pot, fee_bps).unwrap();
                let remaining = pot * 2 - fee;
                // Odd uneven splits to stress-test floor rounding.
                let a = pot / 3;
                let b = pot / 7;
                let c = pot - a - b;
                let total_paid = winner_payout(a, fee_bps).unwrap()
                    + winner_payout(b, fee_bps).unwrap()
                    + winner_payout(c, fee_bps).unwrap();
                assert!(total_paid <= remaining, "fee={fee_bps} pot={pot}: {total_paid} > {remaining}");
                assert!(remaining - total_paid <= 3, "dust bounded by contributor count");
            }
        }
    }
}
