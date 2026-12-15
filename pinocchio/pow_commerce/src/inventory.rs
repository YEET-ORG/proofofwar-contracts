//! Immutable product definitions and account-bound balances. Resource redemptions
//! create permanent outbox records; database delivery must deduplicate by that PDA.
use super::*;
use pow_commerce_core::checked_mul;
const PRODUCT_TAG: &[u8; 8] = b"POWPRD01";
const PRODUCT_DOMAIN: &[u8] = b"pow:commerce:product:v2\0";
pub const INVENTORY_TAG: &[u8; 8] = b"POWINV01";
pub const INVENTORY_LEN: usize = 89;
/// A gem-paid order may not contain gems: it would let the registrar mint premium currency.
const GEMS_FOR_GEMS: Fail = Fail::custom(7202);
/// Cosmetics are unique: an account owns zero or one.
const ALREADY_OWNED: Fail = Fail::custom(7201);

// Kinds: 0 gems, 1 gold, 2 elixir, 3 hero skin, 4 scenery, 5 unopened box.
pub fn unique(kind: u8) -> bool {
    kind == 3 || kind == 4
}
/// Balance of one inventory row, or `None` when it does not exist yet. `holder` is wallet32 +
/// account8, `item` is id32 + kind1.
#[inline(never)]
pub fn held(
    program: &Address,
    inventory: &AccountView,
    holder: &[u8; 40],
    item: &[u8; 33],
) -> Res<Option<u64>> {
    check_pda(
        program,
        inventory,
        &[b"inventory", &holder[32..], &item[..32]],
    )?;
    if empty(inventory) {
        return Ok(None);
    }
    let mut s = slot::<INVENTORY_LEN>();
    let d = load(&mut s, inventory, program, INVENTORY_TAG)?;
    if d[8..48] != holder[..] || d[48..81] != item[..] {
        return Err(invalid());
    }
    Ok(Some(u64_at(d, 81)))
}
/// Adds to a row, creating it when needed.
#[inline(never)]
pub fn credit(
    program: &Address,
    payer: &AccountView,
    inventory: &mut AccountView,
    holder: &[u8; 40],
    item: &[u8; 33],
    amount: u64,
) -> Res {
    let old = match held(program, inventory, holder, item)? {
        Some(old) => old,
        None => {
            create(
                program,
                payer,
                inventory,
                INVENTORY_LEN,
                &[b"inventory", &holder[32..], &item[..32]],
            )?;
            0
        }
    };
    let next = old.checked_add(amount).ok_or(Fail::ArithmeticOverflow)?;
    if unique(item[32]) && next > 1 {
        return Err(ALREADY_OWNED);
    }
    put(
        inventory,
        0,
        &[INVENTORY_TAG, holder, item, &next.to_le_bytes()],
    )?;
    let kind = names::kind(item[32]);
    say!("Account # received # @, has #", kind; u64_at(holder, 32), amount, next);
    Ok(())
}
/// A row stored in an inventory account whose address was not given by the caller's own data.
#[inline(never)]
pub fn owned_row<'a>(
    slot: &'a mut Slot<INVENTORY_LEN>,
    program: &Address,
    inventory: &AccountView,
    wallet: &AccountView,
) -> Res<&'a [u8; INVENTORY_LEN]> {
    let d = load(slot, inventory, program, INVENTORY_TAG)?;
    if !same(key_at(d, 8), key(wallet)) {
        return Err(invalid());
    }
    check_pda(program, inventory, &[b"inventory", &d[40..48], &d[48..80]])?;
    Ok(d)
}

// The registrar attests a durable database gem debit, not an on-chain currency transfer.
// account8, product hash32, quantity8, paid gems8, globally unique order ID32.
pub fn finish_gem_order(
    program: &Address,
    accounts: &mut [AccountView],
    args: &[u8],
    cancel: bool,
) -> Res {
    let args = exact::<88>(args)?;
    let gems = u64_at(args, 48);
    if u64_at(args, 40) == 0 || gems == 0 || gems > i32::MAX as u64 {
        return Err(invalid());
    }
    let ([config, binding], fulfillment) = accounts.split_first_chunk_mut::<2>().ok_or(invalid())?;
    let (payer, receipt, tag) = match fulfillment {
        [payer, receipt, sys] if cancel => {
            system(sys)?;
            (payer, receipt, b"POWGCN01")
        }
        // Fulfillment below checks the exact accounts, System Program included.
        [payer, receipt, _, _, sys, _, ..] if !cancel => {
            system(sys)?;
            (payer, receipt, b"POWGEM01")
        }
        _ => return Err(invalid()),
    };
    authority(program, payer, config, REGISTRAR)?;
    let account: &[u8; 8] = args[..8].try_into().unwrap();
    let mut s = slot();
    let b = bound_account(&mut s, program, binding, account)?;
    create(
        program,
        payer,
        receipt,
        128,
        &[b"gem_receipt", key_at(args, 56)],
    )?;
    put(receipt, 0, &[tag, key_at(b, 8), args])?;
    say!("Account # order of # gems", u64_at(args, 0), gems);
    if cancel {
        return Ok(());
    }
    fulfill(program, fulfillment)
}

// Registrar-authorized gameplay award. Global event nonce prevents repeat grants.
// account8, box item32, quantity8, event nonce32.
pub fn award_box(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let args = exact::<80>(args)?;
    let amount = u64_at(args, 40);
    if amount == 0 {
        return Err(invalid());
    }
    let [registrar, config, binding, definition, inventory, award, sys] = accounts else {
        return Err(invalid());
    };
    system(sys)?;
    authority(program, registrar, config, REGISTRAR)?;
    let account: &[u8; 8] = args[..8].try_into().unwrap();
    let mut s = slot();
    let b = bound_account(&mut s, program, binding, account)?;
    let mut item = [5; 33];
    item[..32].copy_from_slice(key_at(args, 8));
    if item_kind(program, definition, key_at(args, 8))? != 5 {
        return Err(invalid());
    }
    create(
        program,
        registrar,
        award,
        88,
        &[b"earned_box", key_at(args, 48)],
    )?;
    put(award, 0, &[b"POWAWD01", args])?;
    let holder = b[8..].try_into().unwrap();
    credit(program, registrar, inventory, holder, &item, amount)
}

pub fn create_item(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let args = exact::<33>(args)?;
    if args[32] > 5 || is_zero(key_at(args, 0)) {
        return Err(Fail::InvalidInstructionData);
    }
    let [publisher, config, item, sys] = accounts else {
        return Err(invalid());
    };
    authority(program, publisher, config, PUBLISHER)?;
    system(sys)?;
    create(
        program,
        publisher,
        item,
        ITEM_LEN,
        &[b"item", key_at(args, 0)],
    )?;
    put(item, 0, &[ITEM_TAG, args])
}

/// Splits `count1 + count * (item ID32, kind1, quantity8)` and checks the count.
#[inline(always)]
fn lines(product: &[u8]) -> Res<&[u8]> {
    match product {
        [count @ 1..=8, rows @ ..] if rows.len() == 41 * *count as usize => Ok(rows),
        _ => Err(invalid()),
    }
}
#[inline(always)]
fn line(row: &[u8]) -> (&[u8; 33], u64) {
    (row[..33].try_into().unwrap(), u64_at(row, 33))
}

// count u8 followed by sorted (item ID32, kind u8, quantity u64) rows.
pub fn create_product(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let rows = lines(args)?;
    let ([publisher, config, product, sys], items) =
        accounts.split_first_chunk_mut::<4>().ok_or(invalid())?;
    if items.len() != args[0] as usize {
        return Err(invalid());
    }
    authority(program, publisher, config, PUBLISHER)?;
    system(sys)?;
    let mut previous = &[0u8; 32];
    for (row, definition) in rows.chunks_exact(41).zip(items.iter()) {
        let (item, quantity) = line(row);
        let id = key_at(item, 0);
        if id <= previous
            || quantity == 0
            || (unique(item[32]) && quantity != 1)
            || item_kind(program, definition, id)? != item[32]
        {
            return Err(invalid());
        }
        previous = id;
    }
    let hash = sha(&[PRODUCT_DOMAIN, args]);
    create(
        program,
        publisher,
        product,
        8 + args.len(),
        &[b"product", &hash],
    )?;
    put(product, 0, &[PRODUCT_TAG, args])
}

#[inline(never)]
pub fn fulfill(program: &Address, accounts: &mut [AccountView]) -> Res {
    let ([payer, receipt, product, marker, sys], balances) =
        accounts.split_first_chunk_mut::<5>().ok_or(invalid())?;
    signed(payer)?;
    system(sys)?;
    let receipt_key = *key(receipt);
    let gem = tagged(receipt, b"POWGEM01");
    // Offsets of the product commitment, quantity and nonce in either kind of receipt.
    let (tag, len, at) = if gem {
        (b"POWGEM01", 128, 48)
    } else {
        (b"POWRCP02", 212, 84)
    };
    check_data(receipt, program, tag, len)?;
    // SAFETY: this instruction writes neither the receipt nor the product. Every account written
    // below is first proven to be a different PDA: the marker or an inventory row.
    let (r, p) = unsafe { (bytes(receipt), bytes(product)) };
    let holder: &[u8; 40] = r[8..48].try_into().unwrap();
    let commitment = key_at(r, at);
    let quantity = u64_at(r, at + 32);
    if gem {
        check_pda(program, receipt, &[b"gem_receipt", key_at(r, 96)])?;
    } else {
        check_pda(
            program,
            receipt,
            &[b"receipt", &holder[..32], key_at(r, 140)],
        )?;
    }
    check_pda(program, product, &[b"product", commitment])?;
    owned(product, program)?;
    let (head, contents) = p.split_first_chunk::<8>().ok_or(invalid())?;
    let rows = lines(contents)?;
    if head != PRODUCT_TAG
        || rows.len() != 41 * balances.len()
        || !same(&sha(&[PRODUCT_DOMAIN, contents]), commitment)
        || u64_at(holder, 32) == 0
        || quantity == 0
    {
        return Err(invalid());
    }
    // One delivery per receipt: creating the marker fails if it already exists.
    create(program, payer, marker, 8, &[b"fulfilled", &receipt_key])?;
    put(marker, 0, &[b"POWFIL01"])?;
    for (row, balance) in rows.chunks_exact(41).zip(balances) {
        let (item, each) = line(row);
        if gem && item[32] == 0 {
            return Err(GEMS_FOR_GEMS);
        }
        let amount = checked_mul(each, quantity).ok_or(Fail::ArithmeticOverflow)?;
        credit(program, payer, balance, holder, item, amount)?;
    }
    Ok(())
}

// quantity u64, nonce32. Only resource kinds can leave inventory for game spending.
pub fn redeem(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let args = exact::<40>(args)?;
    let amount = u64_at(args, 0);
    // Game balances use signed i32. Larger inventories must be redeemed in chunks.
    if amount == 0 || amount > i32::MAX as u64 {
        return Err(Fail::InvalidInstructionData);
    }
    let [wallet, balance, redemption, sys] = accounts else {
        return Err(invalid());
    };
    signed(wallet)?;
    system(sys)?;
    let mut s = slot();
    let d = owned_row(&mut s, program, balance, wallet)?;
    if d[80] > 2 {
        return Err(invalid());
    }
    let remaining = u64_at(d, 81)
        .checked_sub(amount)
        .ok_or(Fail::InsufficientFunds)?;
    let nonce = key_at(args, 8);
    create(
        program,
        wallet,
        redemption,
        129,
        &[b"redemption", key(wallet), nonce],
    )?;
    put(
        redemption,
        0,
        &[
            b"POWRDM01",
            &d[8..81],
            &amount.to_le_bytes(),
            nonce,
            &now()?.to_le_bytes(),
        ],
    )?;
    put(balance, 81, &[&remaining.to_le_bytes()])?;
    let kind = names::kind(d[80]);
    say!("Account # redeemed # @, has #", kind; u64_at(d, 40), amount, remaining);
    Ok(())
}
