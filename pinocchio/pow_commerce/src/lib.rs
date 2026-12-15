//! Commerce v1 account adapter. No deployed address or keypair is assigned yet.
#![no_std]
#![allow(unexpected_cfgs)]
use pinocchio::{AccountView, Address};

mod checkout;
mod creators;
mod inventory;
mod loot_bridge;
mod names;
mod tokens;
use pow_kit::*;
pub const BINDING_TAG: &[u8; 8] = b"POWBND01";
pub const BINDING_LEN: usize = 48;
pub type Binding = [u8; BINDING_LEN];

// The largest instruction is a creator-supported token checkout of eight lines (34 accounts).
small_entrypoint!(process_instruction, 40);

pub fn process_instruction(program: &Address, accounts: &mut [AccountView], data: &[u8]) -> Res {
    use security::ConfigKind::Commerce;
    // First, so even a rejected instruction shows its name.
    names::instruction(data);
    let (&tag, args) = data.split_first().ok_or(Fail::InvalidInstructionData)?;
    let (index, mask) = match tag {
        1 => (2, security::PAUSE_REGISTRAR),
        8 | 17 => (1, security::PAUSE_PURCHASES),
        23 => (1, security::PAUSE_REGISTRAR),
        24 => (0, security::PAUSE_REGISTRAR),
        2 | 4 | 5 | 9 | 14 | 20 => (1, security::PAUSE_PUBLISHING),
        _ => (0, 0),
    };
    if mask != 0 {
        let config = accounts.get(index).ok_or(Fail::NotEnoughAccountKeys)?;
        security::enabled(program, config, Commerce, mask)?;
    }
    match tag {
        0 => initialize_config(program, accounts, args, Commerce),
        30..=33 => security::govern(program, accounts, tag, args, Commerce),
        34 => loot_bridge::switch(program, accounts, args),
        2 => checkout::publish(program, accounts, args),
        // Tags 3, 12 and 15 are retired public payment-only instructions. Payment helpers are
        // callable only inside atomic checkout below; never reuse these numbers.
        4 => inventory::create_item(program, accounts, args),
        5 => inventory::create_product(program, accounts, args),
        6 if args.is_empty() => inventory::fulfill(program, accounts),
        7 => inventory::redeem(program, accounts, args),
        8 if args.len() == 132 && accounts.len() >= 15 => {
            checkout_and_fulfill(program, accounts, 3, 9, args)
        }
        9 => creators::configure(program, accounts, args),
        10 if args.is_empty() => creators::select(program, accounts),
        11 if args.is_empty() => creators::claim_sol(program, accounts),
        14 => tokens::configure(program, accounts, args),
        16 if args.is_empty() => creators::claim_token(program, accounts),
        13 if args.is_empty() => creators::clear_support(program, accounts),
        17 => {
            let [payment, count, args @ ..] = args else {
                return Err(Fail::InvalidInstructionData);
            };
            let count = *count as usize;
            if args.is_empty() || count < 9 || accounts.len() < count + 6 {
                return Err(Fail::InvalidInstructionData);
            }
            checkout_and_fulfill(program, accounts, *payment, count, args)
        }
        20 => loot_bridge::configure(program, accounts, args),
        21 => loot_bridge::consume(program, accounts, args),
        22 => loot_bridge::grant(program, accounts, args),
        26 => loot_bridge::record_delivery(program, accounts, args),
        23 => inventory::award_box(program, accounts, args),
        24 | 25 => inventory::finish_gem_order(program, accounts, args, tag == 25),
        1 if args.len() == 8 => bind_account(program, accounts, u64_at(args, 0)),
        _ => Err(Fail::InvalidInstructionData),
    }
}

/// Payment and delivery succeed or fail together. `count` is at least nine and leaves at least
/// six fulfillment accounts (checked by the callers above).
#[inline(never)]
fn checkout_and_fulfill(
    program: &Address,
    accounts: &mut [AccountView],
    payment: u8,
    count: usize,
    args: &[u8],
) -> Res {
    let receipt = *accounts.get(6).ok_or(Fail::NotEnoughAccountKeys)?.address();
    let (purchase, fulfillment) = accounts
        .split_at_mut_checked(count)
        .ok_or(Fail::NotEnoughAccountKeys)?;
    // All payment fragments start with the same nine accounts. A restricted
    // offer needs a registrar signature over the entire, expiring checkout.
    let mut offer_slot = slot::<{ checkout::OFFER_LEN }>();
    let offer = load(&mut offer_slot, &purchase[4], program, checkout::OFFER_TAG)?;
    let fulfillment = if offer[116] == 2 {
        let (registrar, rest) = fulfillment.split_last_mut().ok_or(Fail::NotEnoughAccountKeys)?;
        security::enabled(program, &purchase[1], security::ConfigKind::Commerce, security::PAUSE_REGISTRAR)?;
        authority(program, registrar, &purchase[1], REGISTRAR)?;
        rest
    } else {
        fulfillment
    };
    if fulfillment
        .get(1)
        .is_none_or(|a| !same(key(a), receipt.as_array()))
    {
        return Err(Fail::InvalidAccountData);
    }
    match payment {
        3 => checkout::buy_sol(program, purchase, args)?,
        12 => creators::buy(program, purchase, args)?,
        15 => tokens::buy(program, purchase, args)?,
        _ => return Err(Fail::InvalidInstructionData),
    }
    inventory::fulfill(program, fulfillment)?;
    say!("Buy successful");
    Ok(())
}

/// Both indexes are permanent. There is intentionally no close/rebind instruction.
/// Registrar co-signature proves authorization of the game account; wallet proves consent.
fn bind_account(program: &Address, accounts: &mut [AccountView], account_id: u64) -> Res {
    let [wallet, registrar, config, by_wallet, by_account, sys] = accounts else {
        return Err(Fail::InvalidInstructionData);
    };
    if account_id == 0 {
        return Err(Fail::InvalidInstructionData);
    }
    signed(wallet)?;
    if !wallet.is_writable() || !by_wallet.is_writable() || !by_account.is_writable() {
        return Err(invalid());
    }
    system(sys)?;
    authority(program, registrar, config, REGISTRAR)?;
    let account_seed = account_id.to_le_bytes();
    let wallet_key = *key(wallet);
    // Creation refuses an existing account, so a binding is never overwritten.
    create(
        program,
        wallet,
        by_wallet,
        BINDING_LEN,
        &[b"wallet", &wallet_key],
    )?;
    create(
        program,
        wallet,
        by_account,
        BINDING_LEN,
        &[b"account", &account_seed],
    )?;
    for target in [by_wallet, by_account] {
        put(target, 0, &[BINDING_TAG, &wallet_key, &account_seed])?;
    }
    say!("Account # linked to wallet:", account_id);
    log::address(&wallet_key);
    Ok(())
}
/// The permanent binding of an account, as `wallet32 + account8` at 8..48.
pub fn bound_account<'a>(
    slot: &'a mut Slot<BINDING_LEN>,
    program: &Address,
    binding: &AccountView,
    account: &[u8; 8],
) -> Res<&'a Binding> {
    check_pda(program, binding, &[b"account", account])?;
    let b = load(slot, binding, program, BINDING_TAG)?;
    if u64_at(b, 40) != u64::from_le_bytes(*account) {
        return Err(invalid());
    }
    Ok(b)
}
