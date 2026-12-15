use super::*;
const TAG: &[u8; 8] = b"POWCRT01";
const LEN: usize = 111;
const EARNINGS_TAG: &[u8; 8] = b"POWEAR01";
const EARNINGS_LEN: usize = 88;
const SUPPORT_TAG: &[u8; 8] = b"POWSUP01";
const SUPPORT_LEN: usize = 72;

pub fn clear_support(program: &Address, accounts: &mut [AccountView]) -> Res {
    let [wallet, support] = accounts else {
        return Err(invalid());
    };
    signed(wallet)?;
    selected(&mut slot(), program, wallet, support)?;
    put(support, 40, &[&[0; 32]])
}
/// The wallet's own support record.
#[inline(never)]
fn selected<'a>(
    slot: &'a mut Slot<SUPPORT_LEN>,
    program: &Address,
    wallet: &AccountView,
    support: &AccountView,
) -> Res<&'a [u8; SUPPORT_LEN]> {
    let wallet = key(wallet);
    check_pda(program, support, &[b"support", wallet])?;
    let d = load(slot, support, program, SUPPORT_TAG)?;
    if !same(key_at(d, 8), wallet) {
        return Err(invalid());
    }
    Ok(d)
}
/// An enabled creator that neither is nor pays `wallet`.
#[inline(never)]
fn supported<'a>(
    slot: &'a mut Slot<LEN>,
    program: &Address,
    creator: &AccountView,
    wallet: &[u8; 32],
) -> Res<&'a [u8; LEN]> {
    let c = load(slot, creator, program, TAG)?;
    check_pda(program, creator, &[b"creator", key_at(c, 8)])?;
    if c[110] != 1 || same(key_at(c, 40), wallet) || same(key_at(c, 72), wallet) {
        return Err(invalid());
    }
    Ok(c)
}
/// The beneficiary's earnings in one asset and the still unclaimed amount. Marks all of it claimed;
/// the caller pays it out in the same instruction.
#[inline(never)]
fn unclaimed(
    d: &mut Slot<EARNINGS_LEN>,
    program: &Address,
    beneficiary: &AccountView,
    earnings: &mut AccountView,
    asset: &[u8; 32],
) -> Res<(u64, u8)> {
    signed(beneficiary)?;
    let d = &*load(d, earnings, program, EARNINGS_TAG)?;
    let owner = key_at(d, 40);
    if !same(owner, key(beneficiary)) {
        return Err(invalid());
    }
    let bump = bump(
        program,
        earnings,
        &[b"earnings", key_at(d, 8), owner, asset],
    )?;
    let amount = u64_at(d, 72)
        .checked_sub(u64_at(d, 80))
        .ok_or(Fail::ArithmeticOverflow)?;
    if amount == 0 {
        return Err(Fail::InsufficientFunds);
    }
    put(earnings, 80, &[&d[72..80]])?;
    Ok((amount, bump))
}

pub fn claim_token(program: &Address, accounts: &mut [AccountView]) -> Res {
    let [beneficiary, earnings, mint, vault, destination, token_program] = accounts else {
        return Err(invalid());
    };
    if !same(key(token_program), tokens::TOKEN.as_array()) {
        return Err(Fail::IncorrectProgramId);
    }
    let mint_key = key(mint);
    let mut s = slot::<EARNINGS_LEN>();
    let (amount, bump) = unclaimed(&mut s, program, beneficiary, earnings, mint_key)?;
    // SAFETY: initialized by the successful call above.
    let d = unsafe { s.assume_init_ref() };
    let decimals = tokens::validate_mint(mint)?;
    tokens::validate_account(vault, key(earnings), mint_key)?;
    tokens::validate_account(destination, key(beneficiary), mint_key)?;
    tokens::transfer(
        &tokens::TokenPayment {
            mint,
            source: vault,
            destination,
            decimals,
        },
        earnings,
        amount,
        &[b"earnings", key_at(d, 8), key_at(d, 40), mint_key, &[bump]],
    )?;
    say!("Claimed $ of token:", amount, 0, decimals as u64);
    log::address(mint_key);
    Ok(())
}

// Earnings accounts are segregated by creator, beneficiary and payment asset.
// SOL asset seed is all zeroes; only claimable accrued lamports can be removed.
pub fn claim_sol(program: &Address, accounts: &mut [AccountView]) -> Res {
    let [beneficiary, earnings] = accounts else {
        return Err(invalid());
    };
    if !beneficiary.is_writable() || !earnings.is_writable() {
        return Err(invalid());
    }
    let (amount, _) = unclaimed(&mut slot(), program, beneficiary, earnings, &[0; 32])?;
    let remaining = earnings
        .lamports()
        .checked_sub(amount)
        .ok_or(Fail::InsufficientFunds)?;
    let destination = beneficiary
        .lamports()
        .checked_add(amount)
        .ok_or(Fail::ArithmeticOverflow)?;
    earnings.set_lamports(remaining);
    beneficiary.set_lamports(destination);
    say!("Claimed $ SOL", amount, 0, 9);
    Ok(())
}

// Purchase132 + creator address32 + revision4 + beneficiary32 + effective bps2 (+ mint32).
// Extra accounts after the ordinary checkout: support, creator, earnings, attribution and, for
// tokens: asset config, mint, buyer ATA, treasury ATA, creator vault ATA, SPL Token program.
pub fn buy(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let (accounts, token_accounts) = match args.len() {
        202 => (accounts, None),
        234 => {
            let (accounts, tail) = accounts.split_last_chunk_mut::<6>().ok_or(invalid())?;
            (accounts, Some(tail))
        }
        _ => return Err(Fail::InvalidInstructionData),
    };
    let (purchase, [support, creator, earnings, attribution]) =
        accounts.split_last_chunk_mut::<4>().ok_or(invalid())?;
    let [wallet, _, _, _, offer, _, receipt, ..] = &*purchase else {
        return Err(invalid());
    };
    signed(wallet)?;
    let (wallet_key, treasury) = tokens::parties(purchase)?;
    let receipt_key = *key(receipt);
    let creator_key = *key(creator);
    let mut s = slot();
    let c = supported(&mut s, program, creator, &wallet_key)?;
    let payout = key_at(c, 72);
    let mut s = slot::<{ checkout::OFFER_LEN }>();
    let data = &*load(&mut s, offer, program, checkout::OFFER_TAG)?;
    let bps = match u16_at(data, 197) {
        u16::MAX => u16_at(c, 104),
        rate => rate,
    };
    // The buyer signed these exact creator terms.
    let mut s = slot();
    if !same(
        key_at(selected(&mut s, program, wallet, support)?, 40),
        &creator_key,
    ) || !same(key_at(args, 132), &creator_key)
        || u32_at(args, 164) != u32_at(c, 106)
        || !same(key_at(args, 168), payout)
        || u16_at(args, 200) != bps
    {
        return Err(invalid());
    }
    let total = pow_commerce_core::checked_mul(u64_at(data, 76), u64_at(args, 76))
        .ok_or(Fail::ArithmeticOverflow)?;
    let (commission, _) = pow_commerce_core::split_payment(total, bps).map_err(|_| invalid())?;
    let asset = if token_accounts.is_some() {
        key_at(args, 202)
    } else {
        &[0; 32]
    };
    let (earned, claimed) = if open(
        program,
        wallet,
        earnings,
        EARNINGS_TAG,
        EARNINGS_LEN,
        &[b"earnings", &creator_key, payout, asset],
    )? {
        (0, 0)
    } else {
        let mut s = slot::<EARNINGS_LEN>();
        let e = load(&mut s, earnings, program, EARNINGS_TAG)?;
        if !same(key_at(e, 8), &creator_key) || !same(key_at(e, 40), payout) {
            return Err(invalid());
        }
        (u64_at(e, 72), u64_at(e, 80))
    };
    let next = earned
        .checked_add(commission)
        .ok_or(Fail::ArithmeticOverflow)?;
    create(
        program,
        wallet,
        attribution,
        118,
        &[b"attribution", &receipt_key],
    )?;
    let token;
    let (vault, token) = match token_accounts {
        Some([paying @ .., vault, token_program]) => {
            token = tokens::payment(
                program,
                paying,
                token_program,
                &wallet_key,
                &treasury,
                asset,
            )?;
            tokens::validate_account(vault, key(earnings), asset)?;
            (&*vault, Some(&token))
        }
        None => (&*earnings, None),
    };
    checkout::buy_payment(
        program,
        purchase,
        &args[..132],
        Some((vault, commission)),
        token,
    )?;
    put(
        earnings,
        0,
        &[
            EARNINGS_TAG,
            &creator_key,
            payout,
            &next.to_le_bytes(),
            &claimed.to_le_bytes(),
        ],
    )?;
    put(
        attribution,
        0,
        &[
            b"POWATT01",
            &receipt_key,
            &args[132..202],
            &commission.to_le_bytes(),
        ],
    )?;
    let decimals = token.map_or(9, |p| p.decimals);
    let code = log::Text::code(key_at(c, 8));
    say!("Creator @ earned $", code; commission, 0, decimals as u64);
    Ok(())
}

// code32 (ASCII uppercase, zero-padded), identity32, payout32, bps u16, revision u32, enabled u8.
pub fn configure(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let args = exact::<103>(args)?;
    let identity = key_at(args, 32);
    let consented = accounts
        .iter()
        .any(|a| a.is_signer() && same(key(a), identity));
    let ([publisher, config, creator, sys] | [publisher, config, creator, sys, _]) = accounts
    else {
        return Err(invalid());
    };
    system(sys)?;
    authority(program, publisher, config, PUBLISHER)?;
    let code = key_at(args, 0);
    let mut length = 0u32;
    for (i, &b) in code.iter().enumerate() {
        let allowed = match b {
            0 => continue,
            b'A'..=b'Z' | b'0'..=b'9' => true,
            b'_' | b'-' => i > 0,
            _ => false,
        };
        // A character after the zero padding started also fails here.
        if !allowed || length != i as u32 {
            return Err(invalid());
        }
        length += 1;
    }
    if !(3..=24).contains(&length)
        || is_zero(identity)
        || is_zero(key_at(args, 64))
        || u16_at(args, 96) > 3000
        || args[102] > 1
    {
        return Err(invalid());
    }
    let mut old = 0;
    if !open(program, publisher, creator, TAG, LEN, &[b"creator", code])? {
        let mut s = slot::<LEN>();
        let d = load(&mut s, creator, program, TAG)?;
        if !same(key_at(d, 40), identity) {
            return Err(invalid());
        }
        // Redirecting the payout needs the creator's own signature.
        if !same(key_at(d, 72), key_at(args, 64)) && !consented {
            return Err(Fail::MissingRequiredSignature);
        }
        old = u32_at(d, 106);
    }
    if old.checked_add(1) != Some(u32_at(args, 98)) {
        return Err(invalid());
    }
    put(creator, 0, &[TAG, args])?;
    let rate = u16_at(args, 96) as u64;
    say!("Creator @ rate $%", log::Text::code(code); rate, 0, 2);
    Ok(())
}

// A wallet can persist its support selection. Disabled creators cannot be selected.
pub fn select(program: &Address, accounts: &mut [AccountView]) -> Res {
    let [wallet, creator, support, sys] = accounts else {
        return Err(invalid());
    };
    signed(wallet)?;
    system(sys)?;
    let wallet_key = key(wallet);
    let mut s = slot();
    let code = key_at(supported(&mut s, program, creator, wallet_key)?, 8);
    open(
        program,
        wallet,
        support,
        SUPPORT_TAG,
        SUPPORT_LEN,
        &[b"support", wallet_key],
    )?;
    put(support, 0, &[SUPPORT_TAG, wallet_key, key(creator)])?;
    say!("Supporting creator @", log::Text::code(code););
    Ok(())
}
