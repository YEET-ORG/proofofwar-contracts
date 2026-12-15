use super::*;
use pow_commerce_core::{prepare_purchase, Counters, Offer, Quote};

pub const OFFER_TAG: &[u8; 8] = b"POWOFR02";
pub const OFFER_LEN: usize = 199;
const USAGE_TAG: &[u8; 8] = b"POWUSE01";
const RECEIPT_TAG: &[u8; 8] = b"POWRCP02";
const RECEIPT_LEN: usize = 212;

// id32, revision4, content commitment32, price8, start8, end8, stock8,
// per-account cap8, mode1 (0 disabled, 1 public, 2 registrar approval). Zero caps mean unlimited, never zero available stock.
pub fn publish(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    // Short forms leave the mint and holder gate at zero and inherit the creator rate.
    let mut terms = [0u8; 183];
    terms[181..].copy_from_slice(&u16::MAX.to_le_bytes());
    if !matches!(args.len(), 109 | 141 | 183) {
        return Err(Fail::InvalidInstructionData);
    }
    terms[..args.len()].copy_from_slice(args);
    let [publisher, config, offer, sys] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    if !publisher.is_writable() || !offer.is_writable() {
        return Err(invalid());
    }
    system(sys)?;
    authority(program, publisher, config, PUBLISHER)?;
    let bps = u16_at(&terms, 181);
    if is_zero(key_at(&terms, 141)) != (u64_at(&terms, 173) == 0) || (bps != u16::MAX && bps > 3000)
    {
        return Err(invalid());
    }
    let id = key_at(&terms, 0);
    let revision = u32_at(&terms, 32);
    let start = i64_at(&terms, 76);
    if is_zero(id)
        || is_zero(key_at(&terms, 36))
        || revision == 0
        || u64_at(&terms, 68) == 0
        || start < 0
        || i64_at(&terms, 84) <= start
        || terms[108] > 2
    {
        return Err(Fail::InvalidInstructionData);
    }
    let (old, sold) = if open(
        program,
        publisher,
        offer,
        OFFER_TAG,
        OFFER_LEN,
        &[b"offer", id],
    )? {
        (0, 0)
    } else {
        let mut s = slot::<OFFER_LEN>();
        let old = load(&mut s, offer, program, OFFER_TAG)?;
        (u32_at(old, 40), u64_at(old, 117))
    };
    let stock = u64_at(&terms, 92);
    if old.checked_add(1) != Some(revision) || (stock != 0 && stock < sold) {
        return Err(invalid());
    }
    // Header8 + terms109 + sold8 + payment mint and holder gate.
    put(
        offer,
        0,
        &[OFFER_TAG, &terms[..109], &sold.to_le_bytes(), &terms[109..]],
    )
}

// account8, offer32, revision4, content32, quantity8, max-payment8, expiry8, nonce32
pub fn buy_sol(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    buy_payment(program, accounts, args, None, None)
}
fn limit(value: u64) -> Option<u64> {
    (value != 0).then_some(value)
}
#[inline(never)]
pub fn buy_payment(
    program: &Address,
    accounts: &mut [AccountView],
    args: &[u8],
    commission: Option<(&AccountView, u64)>,
    token: Option<&tokens::TokenPayment<'_>>,
) -> Res {
    let args = exact::<132>(args)?;
    let Some((base, gate_accounts)) = accounts.split_at_mut_checked(9) else {
        return Err(invalid());
    };
    let [wallet, config, by_wallet, by_account, offer_account, usage, receipt, treasury, sys] =
        base
    else {
        return Err(invalid());
    };
    signed(wallet)?;
    for a in [&*wallet, &*offer_account, &*usage, &*receipt, &*treasury] {
        if !a.is_writable() {
            return Err(invalid());
        }
    }
    system(sys)?;
    check_pda(program, config, &[b"config"])?;
    let wallet_key = *key(wallet);
    {
        let mut s = slot::<CONFIG_LEN>();
        let cfg = load(&mut s, config, program, CONFIG_TAG)?;
        if !same(key(treasury), key_at(cfg, 72)) || same(key(treasury), &wallet_key) {
            return Err(invalid());
        }
    }
    let account_id = u64_at(args, 0);
    let account_seed = account_id.to_le_bytes();
    check_pda(program, by_wallet, &[b"wallet", &wallet_key])?;
    check_pda(program, by_account, &[b"account", &account_seed])?;
    for a in [by_wallet, by_account] {
        let mut s = slot::<BINDING_LEN>();
        let b = load(&mut s, a, program, BINDING_TAG)?;
        if !same(key_at(b, 8), &wallet_key) || u64_at(b, 40) != account_id {
            return Err(invalid());
        }
    }
    let id = key_at(args, 8);
    check_pda(program, offer_account, &[b"offer", id])?;
    let mut s = slot::<OFFER_LEN>();
    let data = &*load(&mut s, offer_account, program, OFFER_TAG)?;
    let gate = key_at(data, 157);
    if !is_zero(gate) {
        let [mint, holding] = gate_accounts else {
            return Err(invalid());
        };
        if !same(key(mint), gate) {
            return Err(invalid());
        }
        tokens::validate_mint(mint)?;
        if tokens::validate_account(holding, &wallet_key, gate)? < u64_at(data, 189) {
            return Err(Fail::InsufficientFunds);
        }
    } else if !gate_accounts.is_empty() {
        return Err(invalid());
    }
    let count = if open(
        program,
        wallet,
        usage,
        USAGE_TAG,
        16,
        &[b"usage", id, &account_seed],
    )? {
        0
    } else {
        u64_at(load(&mut slot::<16>(), usage, program, USAGE_TAG)?, 8)
    };
    let nonce = key_at(args, 100);
    let asset = token.map_or(&[0; 32], |p| key(p.mint));
    let now = now()?;
    let (paid, next) = prepare_purchase(
        &Offer {
            id,
            revision: u32_at(data, 40),
            content_hash: key_at(data, 44),
            payment_asset: key_at(data, 125),
            unit_price: u64_at(data, 76),
            starts_at: i64_at(data, 84),
            ends_at: i64_at(data, 92),
            enabled: matches!(data[116], 1 | 2),
            stock: limit(u64_at(data, 100)),
            per_account_limit: limit(u64_at(data, 108)),
        },
        &Quote {
            offer: id,
            revision: u32_at(args, 40),
            content_hash: key_at(args, 44),
            payment_asset: asset,
            quantity: u64_at(args, 76),
            max_payment: u64_at(args, 84),
            expires_at: i64_at(args, 92),
        },
        Counters {
            sold: u64_at(data, 117),
            purchased_by_account: count,
        },
        !empty(receipt),
        now,
    )
    .map_err(|e| Fail::custom(7100 + e as u32))?;
    create(
        program,
        wallet,
        receipt,
        RECEIPT_LEN,
        &[b"receipt", &wallet_key, nonce],
    )?;
    let creator_amount = commission.map_or(0, |(_, amount)| amount);
    let store_amount = paid
        .checked_sub(creator_amount)
        .ok_or(Fail::ArithmeticOverflow)?;
    if let Some((destination, amount)) = commission.filter(|(_, amount)| *amount > 0) {
        pay(token, wallet, destination, amount)?;
    }
    pay(
        token,
        wallet,
        token.map_or(&*treasury, |p| p.destination),
        store_amount,
    )?;
    put(
        usage,
        0,
        &[USAGE_TAG, &next.purchased_by_account.to_le_bytes()],
    )?;
    put(offer_account, 117, &[&next.sold.to_le_bytes()])?;
    put(
        receipt,
        0,
        &[
            RECEIPT_TAG,
            &wallet_key,
            &args[..84],
            // Store exact executed payment instead of the signed ceiling.
            &paid.to_le_bytes(),
            &args[92..],
            &now.to_le_bytes(),
            asset,
        ],
    )?;
    say!("Account #, wallet:", account_id);
    log::address(&wallet_key);
    say!("Bought #x offer:", u64_at(args, 76));
    log::address(key(offer_account));
    if let Some(p) = token {
        say!("Paid $ of token:", paid, 0, p.decimals as u64);
        log::address(key(p.mint));
    } else {
        say!("Paid $ SOL", paid, 0, 9);
    }
    Ok(())
}
#[inline(never)]
fn pay(
    token: Option<&tokens::TokenPayment<'_>>,
    wallet: &AccountView,
    destination: &AccountView,
    amount: u64,
) -> Res {
    match token {
        Some(payment) => tokens::transfer(
            &tokens::TokenPayment {
                destination,
                ..*payment
            },
            wallet,
            amount,
            &[],
        ),
        None => transfer(wallet, destination, amount),
    }
}
