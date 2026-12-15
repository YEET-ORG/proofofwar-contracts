use super::*;
pub const TOKEN: Address = Address::new_from_array([
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
]);
const ATA: Address = Address::new_from_array([
    140, 151, 37, 143, 78, 36, 137, 241, 187, 61, 16, 41, 20, 142, 13, 131, 11, 90, 19, 153, 218,
    255, 16, 132, 4, 142, 123, 216, 219, 233, 248, 89,
]);
const ASSET_TAG: &[u8; 8] = b"POWAST01";
const ASSET_LEN: usize = 42;
#[derive(Clone, Copy)]
pub struct TokenPayment<'a> {
    pub mint: &'a AccountView,
    pub source: &'a AccountView,
    pub destination: &'a AccountView,
    pub decimals: u8,
}

pub fn configure(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let [enabled @ 0..=1] = args else {
        return Err(invalid());
    };
    let [publisher, config, mint, asset, sys] = accounts else {
        return Err(invalid());
    };
    system(sys)?;
    authority(program, publisher, config, PUBLISHER)?;
    let decimals = validate_mint(mint)?;
    let mint = key(mint);
    open(
        program,
        publisher,
        asset,
        ASSET_TAG,
        ASSET_LEN,
        &[b"asset", mint],
    )?;
    put(asset, 0, &[ASSET_TAG, mint, &[decimals, *enabled]])
}
#[inline(never)]
pub fn validate_mint(mint: &AccountView) -> Res<u8> {
    owned(mint, &TOKEN)?;
    // SAFETY: read and dropped before anything is written.
    let d: &[u8; 82] = unsafe { sized(mint) }?;
    if d[45] != 1 || d[44] > 18 {
        return Err(invalid());
    }
    Ok(d[44])
}
/// Canonical associated token account of `owner`; returns its balance.
#[inline(never)]
pub fn validate_account(account: &AccountView, owner: &[u8; 32], mint: &[u8; 32]) -> Res<u64> {
    owned(account, &TOKEN)?;
    check_pda(&ATA, account, &[owner, TOKEN.as_ref(), mint])?;
    // SAFETY: read and dropped before anything is written.
    let d: &[u8; 165] = unsafe { sized(account) }?;
    if !same(key_at(d, 0), mint) || !same(key_at(d, 32), owner) || d[108] != 1 {
        return Err(invalid());
    }
    Ok(u64_at(d, 64))
}
/// Accounts `[asset config, mint, buyer ATA, treasury ATA]` of an approved classic SPL currency.
#[inline(never)]
pub fn payment<'a>(
    program: &Address,
    accounts: &'a [AccountView; 4],
    token_program: &AccountView,
    buyer: &[u8; 32],
    treasury: &[u8; 32],
    expected: &[u8; 32],
) -> Res<TokenPayment<'a>> {
    let [asset, mint, source, destination] = accounts;
    let mint_key = key(mint);
    if !same(key(token_program), TOKEN.as_array()) || !same(mint_key, expected) {
        return Err(invalid());
    }
    check_pda(program, asset, &[b"asset", mint_key])?;
    let mut s = slot::<ASSET_LEN>();
    let a = load(&mut s, asset, program, ASSET_TAG)?;
    let decimals = validate_mint(mint)?;
    if a[41] != 1 || a[40] != decimals || !same(key_at(a, 8), mint_key) {
        return Err(invalid());
    }
    validate_account(source, buyer, mint_key)?;
    validate_account(destination, treasury, mint_key)?;
    Ok(TokenPayment {
        mint,
        source,
        destination,
        decimals,
    })
}

// Purchase132 + expected mint32. Extra accounts: asset config, mint, buyer ATA,
// configured treasury ATA, classic SPL Token program. Token-2022 is rejected.
pub fn buy(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let args = exact::<164>(args)?;
    if !matches!(accounts.len(), 14 | 16) {
        return Err(invalid());
    }
    let Some((purchase, [token_accounts @ .., token_program])) =
        accounts.split_last_chunk_mut::<5>()
    else {
        return Err(invalid());
    };
    let (wallet, treasury) = parties(purchase)?;
    let token = payment(
        program,
        token_accounts,
        token_program,
        &wallet,
        &treasury,
        key_at(args, 132),
    )?;
    checkout::buy_payment(program, purchase, &args[..132], None, Some(&token))
}
/// Wallet and treasury addresses of a purchase account list.
pub fn parties(purchase: &[AccountView]) -> Res<([u8; 32], [u8; 32])> {
    let [wallet, _, _, _, _, _, _, treasury, ..] = purchase else {
        return Err(invalid());
    };
    Ok((*key(wallet), *key(treasury)))
}
/// TransferChecked, then proof that exactly `amount` arrived (no fee or hook in between).
#[inline(never)]
pub fn transfer(
    payment: &TokenPayment,
    authority: &AccountView,
    amount: u64,
    seeds: &[&[u8]],
) -> Res {
    let before = balance(payment.destination)?;
    let mut data = [12u8; 10];
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = payment.decimals;
    invoke(
        &TOKEN,
        &[payment.source, payment.mint, payment.destination, authority],
        0b0101,
        0b1000,
        &data,
        seeds,
    )?;
    if balance(payment.destination)?.checked_sub(before) != Some(amount) {
        return Err(invalid());
    }
    Ok(())
}
#[inline(never)]
fn balance(account: &AccountView) -> Res<u64> {
    // SAFETY: read and dropped before anything is written.
    let d = unsafe { bytes(account) };
    Ok(u64_at(d.get(64..72).ok_or(invalid())?, 0))
}
