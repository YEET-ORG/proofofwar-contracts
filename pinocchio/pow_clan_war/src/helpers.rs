//! Shared PDA, SPL Token, payout math, and close helpers for `pow_clan_war`.
use crate::errors::*;
use pinocchio::{AccountView, Address};
use pow_kit::{bump, check_pda, invoke, is_zero, key, owned, rent, same, system, transfer, Fail, Res};

pub const SYSTEM: Address = Address::new_from_array([0; 32]);
/// TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA
pub const SPL_TOKEN: Address = Address::new_from_array([
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
]);
/// BPFLoaderUpgradeab1e11111111111111111111111
pub const BPF_LOADER_UPGRADEABLE: Address = Address::new_from_array([
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22,
    193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
]);
/// DELeGGvXpWV2fqJUhqcF5ZSYMS4JTLjteaAMARRSaeSh
pub const DELEGATION: Address = Address::new_from_array([
    181, 183, 0, 225, 242, 87, 58, 192, 204, 6, 34, 1, 52, 74, 207, 151, 184, 53, 6, 235, 140, 229,
    25, 152, 204, 98, 126, 24, 147, 128, 167, 62,
]);
/// Magic11111111111111111111111111111111111111
pub const MAGIC: Address = Address::new_from_array([
    5, 69, 180, 36, 176, 218, 112, 149, 236, 185, 214, 222, 195, 119, 215, 40, 145, 182, 231, 142,
    146, 234, 18, 214, 223, 187, 58, 64, 0, 0, 0, 0,
]);
/// MagicContext1111111111111111111111111111111
pub const MAGIC_CONTEXT: Address = Address::new_from_array([
    5, 69, 180, 36, 196, 165, 40, 191, 95, 180, 3, 47, 68, 82, 130, 142, 187, 56, 171, 193, 210,
    220, 151, 247, 63, 139, 148, 84, 128, 0, 0, 0,
]);

pub const TOKEN_ACCOUNT_LEN: usize = 165;
pub const BPS_DENOMINATOR: u128 = 10_000;
pub const MAX_FEE_BPS: u16 = 1_000; // 10% hard ceiling
pub const MIN_WINDOW_SECS: u32 = 86_400;
pub const MAX_CLAIM_WINDOW_SECS: u32 = 30 * 86_400;
pub const MAX_SETTLEMENT_WINDOW_SECS: u32 = 14 * 86_400;
pub const MAX_FUNDING_WINDOW_SECS: i64 = 7 * 86_400; // 7-day cap so creators cannot lock funds indefinitely
pub const MAX_WAR_SIZE: u16 = 50;

pub const CONFIG_SEED: &[u8] = b"config";
pub const TIER_SEED: &[u8] = b"tier";
pub const PLEDGE_SEED: &[u8] = b"pledge";
pub const PLEDGE_VAULT_SEED: &[u8] = b"pledge_vault";
pub const PLEDGE_AUTH_SEED: &[u8] = b"pledge_auth";
pub const CONTRIB_SEED: &[u8] = b"contrib";
pub const WAR_SEED: &[u8] = b"war";
pub const WAR_VAULT_SEED: &[u8] = b"war_vault";
pub const WAR_AUTH_SEED: &[u8] = b"war_auth";
pub const WAR_LEDGER_SEED: &[u8] = b"war_ledger";
pub const WAR_REPLAY_LOG_SEED: &[u8] = b"war_replay_log";
pub const WAR_REPLAY_DOMAIN: &[u8] = b"POW_WAR_REPLAY_V1";
pub const WAR_REPLAY_CHUNK_MAX: usize = 800;

#[inline(never)]
pub fn check_token_program(account: &AccountView) -> Res {
    if !same(key(account), SPL_TOKEN.as_array()) {
        return Err(Fail::IncorrectProgramId);
    }
    Ok(())
}

#[inline(never)]
pub fn check_mint(mint: &AccountView) -> Res {
    if !mint.owned_by(&SPL_TOKEN) || mint.data_len() != 82 {
        return Err(InvalidMint.into());
    }
    Ok(())
}

#[inline(never)]
pub fn check_token(account: &AccountView, mint: &AccountView, owner: Option<&[u8; 32]>) -> Res {
    if !account.owned_by(&SPL_TOKEN) {
        return Err(Fail::IllegalOwner);
    }
    // SAFETY: not written while borrowed.
    let data = unsafe { account.borrow_unchecked() };
    let Ok(data) = <&[u8; TOKEN_ACCOUNT_LEN]>::try_from(data) else {
        return Err(Fail::InvalidAccountData);
    };
    if !same(pow_kit::key_at(data, 0), key(mint))
        || owner.is_some_and(|o| !same(pow_kit::key_at(data, 32), o))
        || data[108] == 0
    {
        return Err(Fail::InvalidAccountData);
    }
    Ok(())
}

#[inline(always)]
pub fn token_amount(account: &AccountView) -> Res<u64> {
    // SAFETY: not written while borrowed.
    let data = unsafe { account.borrow_unchecked() };
    match data.get(64..72) {
        Some(slice) => Ok(pow_kit::u64_at(slice, 0)),
        None => Err(Fail::InvalidAccountData),
    }
}

#[inline(never)]
pub fn require_nonzero(k: &[u8; 32]) -> Res {
    if is_zero(k) {
        return Err(InvalidAuthority.into());
    }
    Ok(())
}

#[inline(never)]
pub fn check_windows(claim_window: u32, settlement_window: u32) -> Res {
    if !(MIN_WINDOW_SECS..=MAX_CLAIM_WINDOW_SECS).contains(&claim_window)
        || !(MIN_WINDOW_SECS..=MAX_SETTLEMENT_WINDOW_SECS).contains(&settlement_window)
    {
        return Err(InvalidWindow.into());
    }
    Ok(())
}

/// Allocates a canonical PDA owned by `owner`, funding rent exemption from `payer`
/// (tolerating pre-funded lamports so nobody can grief creation).
#[inline(never)]
pub fn create_pda_for(
    program: &Address,
    payer: &AccountView,
    target: &AccountView,
    space: usize,
    owner: &Address,
    seeds: &[&[u8]],
) -> Res<u8> {
    let b = bump(program, target, seeds)?;
    let lamports = rent(space)?;
    let held = target.lamports();
    if lamports > held {
        transfer(payer, target, lamports - held)?;
    }
    let bump_slice = [b];
    let mut alloc = [0u8; 12];
    alloc[0] = 8; // System::Allocate
    alloc[4..].copy_from_slice(&(space as u64).to_le_bytes());
    let mut assign = [0u8; 36];
    assign[0] = 1; // System::Assign
    assign[4..].copy_from_slice(owner.as_array());

    match seeds {
        [s0] => {
            let full = [*s0, &bump_slice];
            invoke(&SYSTEM, &[target], 1, 1, &alloc, &full)?;
            invoke(&SYSTEM, &[target], 1, 1, &assign, &full)?;
        }
        [s0, s1] => {
            let full = [*s0, *s1, &bump_slice];
            invoke(&SYSTEM, &[target], 1, 1, &alloc, &full)?;
            invoke(&SYSTEM, &[target], 1, 1, &assign, &full)?;
        }
        [s0, s1, s2] => {
            let full = [*s0, *s1, *s2, &bump_slice];
            invoke(&SYSTEM, &[target], 1, 1, &alloc, &full)?;
            invoke(&SYSTEM, &[target], 1, 1, &assign, &full)?;
        }
        _ => return Err(Fail::InvalidSeeds),
    }
    Ok(b)
}

/// Creates and initializes a canonical SPL Token vault PDA (`InitializeAccount3`).
#[inline(never)]
pub fn create_token_vault(
    program: &Address,
    payer: &AccountView,
    vault: &AccountView,
    mint: &AccountView,
    authority: &AccountView,
    vault_seeds: &[&[u8]],
) -> Res<u8> {
    check_mint(mint)?;
    let b = create_pda_for(program, payer, vault, TOKEN_ACCOUNT_LEN, &SPL_TOKEN, vault_seeds)?;
    let mut init = [18u8; 33]; // SPL Token InitializeAccount3
    init[1..].copy_from_slice(key(authority));
    invoke(&SPL_TOKEN, &[vault, mint], 0b01, 0, &init, &[])?;
    Ok(b)
}

/// SPL Token `TransferChecked` `[from (w), mint (r), to (w), authority (s)]`. No-op for `amount == 0`.
#[inline(never)]
pub fn spl_transfer(
    accounts: &[&AccountView; 4],
    amount: u64,
    signer_seeds: &[&[u8]],
) -> Res {
    if amount == 0 {
        return Ok(());
    }
    let mint = accounts[1];
    check_mint(mint)?;
    let mut data = [12u8; 10]; // TransferChecked
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    // SAFETY: SPL Mint is 82 bytes; decimals is at byte 44.
    data[9] = unsafe { *mint.data_ptr().add(44) };
    invoke(&SPL_TOKEN, accounts, 0b0101, 0b1000, &data, signer_seeds)
}

/// SPL Token `CloseAccount` `[account (w), destination (w), authority (s)]`.
#[inline(never)]
pub fn spl_close(accounts: &[&AccountView; 3], signer_seeds: &[&[u8]]) -> Res {
    invoke(&SPL_TOKEN, accounts, 0b011, 0b100, &[9u8], signer_seeds)
}

/// Moves all lamports from a program-owned account to `destination` and zeroes it.
#[inline(never)]
pub fn close_account(account: &AccountView, destination: &AccountView) -> Res {
    if same(key(account), key(destination)) {
        return Err(Fail::InvalidAccountData);
    }
    let (mut src, mut dst) = (*account, *destination);
    let total = dst
        .lamports()
        .checked_add(src.lamports())
        .ok_or(Fail::ArithmeticOverflow)?;
    dst.set_lamports(total);
    // SAFETY: callers verify ownership by `program` and drop references beforehand.
    unsafe { src.close_unchecked() };
    Ok(())
}

/// Verifies `upgrade_authority` against the program's BPF Upgradeable `ProgramData` account.
#[inline(never)]
pub fn verify_upgrade_authority(
    program: &Address,
    upgrade_authority: &AccountView,
    program_data: &AccountView,
) -> Res {
    check_pda(&BPF_LOADER_UPGRADEABLE, program_data, &[program.as_ref()])?;
    owned(program_data, &BPF_LOADER_UPGRADEABLE)?;
    // SAFETY: read-only header check.
    let data = unsafe { program_data.borrow_unchecked() };
    let valid = data.first_chunk::<45>().is_some_and(|h| {
        pow_kit::u32_at(h, 0) == 3
            && h[12] == 1
            && same(pow_kit::key_at(h, 13), key(upgrade_authority))
    });
    if !valid {
        return Err(Unauthorized.into());
    }
    Ok(())
}

/// Exact integer winner payout for one contributor:
/// `floor(amount * 2 * (10_000 - fee_bps) / 10_000)`.
/// When `fee_bps == 0`, this is exact `2 * amount`.
/// For any `fee_bps <= 1000`, `sum(winner_payout(c_i)) <= distributable_pool(pot_per_clan, fee_bps)`.
#[inline(always)]
pub fn winner_payout(amount: u64, fee_bps: u16) -> Res<u64> {
    let keep = BPS_DENOMINATOR
        .checked_sub(u128::from(fee_bps))
        .ok_or(MathOverflow)?;
    let num = u128::from(amount)
        .checked_mul(2)
        .and_then(|v| v.checked_mul(keep))
        .ok_or(MathOverflow)?;
    let out = num / BPS_DENOMINATOR;
    u64::try_from(out).map_err(|_| MathOverflow.into())
}

/// Base platform fee transferred to treasury when a winner is submitted:
/// `2 * pot_per_clan - floor(2 * pot_per_clan * (10_000 - fee_bps) / 10_000)`.
/// Leaves at least `sum(winner_payout(c_i))` in the vault for any split of contributors.
#[inline(always)]
pub fn base_platform_fee(pot_per_clan: u64, fee_bps: u16) -> Res<u64> {
    if fee_bps == 0 {
        return Ok(0);
    }
    let total_pot = u128::from(pot_per_clan)
        .checked_mul(2)
        .ok_or(MathOverflow)?;
    let keep = BPS_DENOMINATOR
        .checked_sub(u128::from(fee_bps))
        .ok_or(MathOverflow)?;
    let distributable = total_pot
        .checked_mul(keep)
        .ok_or(MathOverflow)?
        / BPS_DENOMINATOR;
    let fee = total_pot.checked_sub(distributable).ok_or(MathOverflow)?;
    u64::try_from(fee).map_err(|_| MathOverflow.into())
}

#[inline(never)]
pub fn allocate_with_seeds(
    payer: &AccountView,
    target: &AccountView,
    space: usize,
    owner: &Address,
    seeds: &[&[u8]],
) -> Res {
    let lamports = rent(space)?;
    let held = target.lamports();
    if lamports > held {
        transfer(payer, target, lamports - held)?;
    }
    claim_space(target, space, owner, seeds)
}

#[inline(never)]
pub fn claim_space(target: &AccountView, space: usize, owner: &Address, seeds: &[&[u8]]) -> Res {
    let mut alloc = [0u8; 12];
    alloc[0] = 8; // System::Allocate
    alloc[4..].copy_from_slice(&(space as u64).to_le_bytes());
    invoke(&SYSTEM, &[target], 1, 1, &alloc, seeds)?;
    assign(target, owner, seeds)
}

#[inline(never)]
pub fn assign(target: &AccountView, owner: &Address, seeds: &[&[u8]]) -> Res {
    let mut data = [0u8; 36];
    data[0] = 1; // System::Assign
    data[4..].copy_from_slice(owner.as_array());
    invoke(&SYSTEM, &[target], 1, 1, &data, seeds)
}

#[inline(always)]
pub fn check_system(account: &AccountView) -> Res {
    system(account)
}
