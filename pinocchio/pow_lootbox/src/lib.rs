//! Immutable weighted loot tables (up to 16 tiered rows + dual hard pity + smart unowned-hero pity)
//! and request -> callback -> hybrid settlement with opening rent refund and stuck-VRF escape hatch.
//! The VRF callback records bytes only; retryable settlement does not reroll.
#![cfg_attr(not(test), no_std)]
#![allow(unexpected_cfgs)]
use pinocchio::{AccountView, Address};
use pow_kit::*;
mod recovery;
mod vrf;
use recovery::{opened, OPENING_LEN, OPENING_TAG};

const VRF: Address = Address::new_from_array([
    7, 100, 104, 119, 200, 241, 253, 43, 158, 185, 243, 92, 234, 235, 93, 25, 63, 162, 158, 196,
    92, 7, 181, 101, 242, 27, 167, 177, 39, 172, 247, 127,
]);
const ACTIVE_TAG: &[u8; 8] = b"POWACT01";
const ACTIVE_LEN: usize = 44;
const TABLE_TAG: &[u8; 8] = b"POWTBL03";
const TABLE_DOMAIN: &[u8] = b"pow:loot:table:v3\0";
const PITY_TAG: &[u8; 8] = b"POWPTY02";
const PITY_LEN: usize = 48; // tag8 + hero_pity2 + epic_pity2 + total4 + active32 (wallet & box_id bound in PDA seeds)
const LINK_TAG: &[u8; 8] = b"POWLNK01";
const LINK_OFF_TAG: &[u8; 8] = b"POWLNK00";
const LINK_LEN: usize = 40;
const LOCK_TAG: &[u8; 8] = b"POWBOX01";
const LOCK_LEN: usize = 113;
const INVENTORY_TAG: &[u8; 8] = b"POWINV01";
const INVENTORY_LEN: usize = 89;
const AUTHORITY: &[u8] = b"commerce_authority";

const MAX_ROWS: usize = 16;
const MAX_ITEMS: usize = 26;
const PALETTE_ENTRY_LEN: usize = 33; // item_id32 + item_kind1
const COMPACT_ROW_LEN: usize = 23; // tier1 + weight4 + reward_idx1 + amount8 + fallback_idx1 + amount8
const MAX_TABLE_PAYLOAD: usize = 40 + 1 + MAX_ITEMS * PALETTE_ENTRY_LEN + 1 + MAX_ROWS * COMPACT_ROW_LEN; // 1268 bytes
const TIER_EPIC: u8 = 2;
const TIER_HERO: u8 = 3;

/// Delay (24h) before an unfulfilled `state == 0` opening can be abandoned to unblock pity & refund rent.
const ABANDON_DELAY: i64 = 24 * 60 * 60;

/// An unsettled opening already exists for this `(wallet, box_id)`.
const ACTIVE_OPENING_PENDING: Fail = Fail::custom(7400);

// Widest instruction: PublishTable (6 fixed + up to 26 unique items) or SettleBox (15 + up to 16 hero inventories).
small_entrypoint!(process_instruction, 36);

/// Instruction names by tag, for logs. The explorer IDL repeats them
/// (`ServerBun/scripts/build-commerce-idl.ts`).
const NAMES: &[u8] = b"Initialize\0PublishTable\0OpenBox\0RecordDraw\0SettleBox\0RecoverDraw\0\
VerifyDraw\0AbandonOpening\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0SetPause\0ProposeRole\0AcceptRole\0CancelRole\0";

pub fn process_instruction(program: &Address, accounts: &mut [AccountView], data: &[u8]) -> Res {
    use security::ConfigKind::Lootbox;
    let (&tag, args) = data.split_first().ok_or(Fail::InvalidInstructionData)?;
    // First, so even a rejected instruction shows its name.
    log::instruction(NAMES, tag);
    let mask = match tag {
        1 => security::PAUSE_PUBLISHING,
        2 => security::PAUSE_PURCHASES,
        _ => 0,
    };
    if mask != 0 {
        let config = accounts.get(1).ok_or(Fail::NotEnoughAccountKeys)?;
        security::enabled(program, config, Lootbox, mask)?;
    }
    match tag {
        // Reuses authority-checked initialization only. Config payload means
        // publisher, commerce program, VRF queue for this separate program.
        0 => initialize_config(program, accounts, args, Lootbox),
        30..=33 => security::govern(program, accounts, tag, args, Lootbox),
        1 => publish(program, accounts, args),
        2 => open_box(program, accounts, args),
        3 => callback(program, accounts, args),
        4 if args.is_empty() => settle(program, accounts),
        // Read-only verification (6) lets public proofs be retained before the recovery delay.
        5 | 6 => recovery::verify(program, accounts, args, tag == 5),
        7 if args.is_empty() => abandon(program, accounts),
        _ => Err(Fail::InvalidInstructionData),
    }
}

/// Config: publisher 8, commerce program 40, VRF queue 72.
fn config<'a>(
    slot: &'a mut Slot<CONFIG_LEN>,
    program: &Address,
    account: &AccountView,
) -> Res<&'a security::Config> {
    Ok(security::config(
        slot,
        program,
        account,
        security::ConfigKind::Lootbox,
    )?)
}

/// Stored palette-compressed table payload (`POWTBL03`):
/// `box_id32 + revision4 + hero_pity2 + epic_pity2 + item_count1 + item_count * (id32, kind1) + row_count1 + row_count * (tier1, weight4, r_idx1, amount8, f_idx1, amount8)`
#[inline(never)]
fn parse_table_body(table: &[u8]) -> Res<(&[u8], &[u8])> {
    let (_, rest) = table.split_at_checked(40).ok_or(invalid())?;
    let (&item_count, rest) = rest.split_first().ok_or(invalid())?;
    if item_count == 0 || item_count as usize > MAX_ITEMS {
        return Err(invalid());
    }
    let (palette, rest) = rest
        .split_at_checked(item_count as usize * PALETTE_ENTRY_LEN)
        .ok_or(invalid())?;
    let (&row_count, rows) = rest.split_first().ok_or(invalid())?;
    if row_count == 0
        || row_count as usize > MAX_ROWS
        || rows.len() != row_count as usize * COMPACT_ROW_LEN
    {
        return Err(invalid());
    }
    Ok((palette, rows))
}

#[inline(never)]
fn palette_entry(palette: &[u8], idx: u8) -> Res<(&[u8; 32], u8)> {
    let off = idx as usize * PALETTE_ENTRY_LEN;
    let entry = palette.get(off..off + PALETTE_ENTRY_LEN).ok_or(invalid())?;
    Ok((key_at(entry, 0), entry[32]))
}

/// Contents of an immutable published `POWTBL03` table; its content hash goes to `hash`.
#[inline(never)]
fn table<'a>(program: &Address, account: &'a AccountView, hash: &mut [u8; 32]) -> Res<&'a [u8]> {
    owned(account, program)?;
    // SAFETY: no instruction writes an existing table or passes it to another program.
    let (tag, contents) = unsafe { bytes(account) }
        .split_first_chunk::<8>()
        .ok_or(invalid())?;
    if tag != TABLE_TAG {
        return Err(invalid());
    }
    parse_table_body(contents)?;
    *hash = sha(&[TABLE_DOMAIN, contents]);
    check_pda(program, account, &[b"table", hash])?;
    Ok(contents)
}

/// Reads a canonical `POWITM01` account owned by `commerce`, returning `(item_id, item_kind)`.
#[inline(never)]
fn load_item(commerce: &Address, definition: &AccountView) -> Res<([u8; 32], u8)> {
    let mut s = slot::<ITEM_LEN>();
    let d = load(&mut s, definition, commerce, ITEM_TAG)?;
    let id = *key_at(d, 8);
    if is_zero(&id) {
        return Err(invalid());
    }
    check_pda(commerce, definition, &[b"item", &id])?;
    Ok((id, d[40]))
}

/// Verifies the commerce `loot_bridge` PDA is owned by `commerce`, linked to `program`, and enabled.
#[inline(never)]
fn check_bridge(program: &Address, commerce: &Address, bridge: &AccountView) -> Res {
    check_pda(commerce, bridge, &[b"loot_bridge"])?;
    owned(bridge, commerce)?;
    if tagged(bridge, LINK_OFF_TAG) {
        return Err(security::PAUSED);
    }
    let mut s = slot::<LINK_LEN>();
    let d = load(&mut s, bridge, commerce, LINK_TAG)?;
    if !same(key_at(d, 8), program.as_array()) {
        return Err(invalid());
    }
    Ok(())
}

/// Moves all lamports from a program-owned account to `destination` and closes it.
#[inline(never)]
fn close(account: &AccountView, destination: &AccountView) -> Res {
    if same(key(account), key(destination)) {
        return Err(invalid());
    }
    let (mut account, mut destination) = (*account, *destination);
    let total = destination
        .lamports()
        .checked_add(account.lamports())
        .ok_or(Fail::ArithmeticOverflow)?;
    destination.set_lamports(total);
    // SAFETY: caller validated ownership by `program` and keeps no references into `account`.
    unsafe { account.close_unchecked() };
    Ok(())
}

/// Compact PublishTable args:
/// `box_id32 + revision4 + hero_pity2 + epic_pity2 + count1 + count * (tier1, weight4, reward_idx1, amount8, fallback_idx1, fallback_amount8)`
/// Accounts: `[publisher, cfg, box_definition, active, table, sys, item_definitions...]`
#[inline(never)]
fn publish(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let Some((header, rest)) = args.split_at_checked(40) else {
        return Err(invalid());
    };
    let [count @ 1..=16, compact_rows @ ..] = rest else {
        return Err(invalid());
    };
    let count = *count as usize;
    if compact_rows.len() != COMPACT_ROW_LEN * count {
        return Err(invalid());
    }
    let ([publisher, cfg, box_definition, active, table_acc, sys], definitions) =
        accounts.split_first_chunk_mut::<6>().ok_or(invalid())?;
    if definitions.is_empty() || definitions.len() > MAX_ITEMS {
        return Err(invalid());
    }
    system(sys)?;
    let commerce = {
        let mut s = slot();
        let c = config(&mut s, program, cfg)?;
        signed(publisher)?;
        if !same(key(publisher), key_at(c, 8)) {
            return Err(invalid());
        }
        Address::new_from_array(*key_at(c, 40))
    };
    let box_id = key_at(header, 0);
    if item_kind(&commerce, box_definition, box_id)? != 5 {
        return Err(invalid());
    }
    let revision = u32_at(header, 32);
    let hero_pity = u16_at(header, 36);
    let epic_pity = u16_at(header, 38);

    // Build compact palette-compressed POWTBL03 payload directly on stack.
    let item_count = definitions.len();
    let palette_len = item_count * PALETTE_ENTRY_LEN;
    let payload_len = 40 + 1 + palette_len + 1 + compact_rows.len();
    let mut stored = [0u8; MAX_TABLE_PAYLOAD];
    stored[..40].copy_from_slice(header);
    stored[40] = item_count as u8;
    for (i, def) in definitions.iter().enumerate() {
        let (id, kind) = load_item(&commerce, def)?;
        if kind > 4 {
            return Err(invalid());
        }
        let dst = &mut stored[41 + i * PALETTE_ENTRY_LEN..][..PALETTE_ENTRY_LEN];
        dst[..32].copy_from_slice(&id);
        dst[32] = kind;
    }
    let palette = &stored[41..41 + palette_len];
    let mut total = 0u64;
    let mut hero_total = 0u64;
    let mut epic_plus_total = 0u64;
    for row in compact_rows.chunks_exact(COMPACT_ROW_LEN) {
        let tier = row[0];
        let weight = u32_at(row, 1);
        let (_, reward_kind) = palette_entry(palette, row[5])?;
        let amount = u64_at(row, 6);
        let (_, fallback_kind) = palette_entry(palette, row[14])?;
        let fallback_amount = u64_at(row, 15);
        if tier > TIER_HERO
            || weight == 0
            || fallback_kind > 2
            || amount == 0
            || fallback_amount == 0
            || amount > i32::MAX as u64 || fallback_amount > i32::MAX as u64
            || (reward_kind >= 3 && amount != 1)
        {
            return Err(invalid());
        }
        total += weight as u64;
        if tier >= TIER_EPIC {
            epic_plus_total += weight as u64;
        }
        if tier == TIER_HERO {
            hero_total += weight as u64;
        }
    }
    if total > u32::MAX as u64
        || (hero_pity > 0 && hero_total == 0)
        || (epic_pity > 0 && epic_plus_total == 0)
    {
        return Err(invalid());
    }
    stored[41 + palette_len] = count as u8;
    stored[42 + palette_len..payload_len].copy_from_slice(compact_rows);
    let payload = &stored[..payload_len];
    let hash = sha(&[TABLE_DOMAIN, payload]);
    let old = if open(
        program,
        publisher,
        active,
        ACTIVE_TAG,
        ACTIVE_LEN,
        &[b"box", box_id],
    )? {
        0
    } else {
        u32_at(
            load(&mut slot::<ACTIVE_LEN>(), active, program, ACTIVE_TAG)?,
            40,
        )
    };
    if old.checked_add(1) != Some(revision) {
        return Err(invalid());
    }
    create(
        program,
        publisher,
        table_acc,
        8 + payload_len,
        &[b"table", &hash],
    )?;
    put(table_acc, 0, &[TABLE_TAG, payload])?;
    put(active, 0, &[ACTIVE_TAG, &hash, &header[32..36]])?;
    say!(
        "Table revision #, total weight #, hero pity #",
        revision as u64,
        total,
        hero_pity as u64
    );
    say!("Epic pity #", epic_pity as u64);
    for (i, row) in compact_rows.chunks_exact(COMPACT_ROW_LEN).enumerate() {
        say!(
            "Reward # (tier #): weight #",
            i as u64 + 1,
            row[0] as u64,
            u32_at(row, 1) as u64
        );
    }
    Ok(())
}

// wallet, cfg, table, active, opening, inventory, lock, bridge, commerce authority,
// commerce program, VRF program, queue, request identity, slot hashes, system,
// oracle identity, oracle registration (both readonly), pity (writable).
#[inline(never)]
fn open_box(program: &Address, accounts: &mut [AccountView], nonce: &[u8]) -> Res {
    let nonce = exact::<32>(nonce)?;
    let [wallet, cfg, table_account, active, opening, inventory, lock, bridge, commerce_authority, commerce_program, vrf, queue, identity, slot_hashes, sys, oracle, oracle_data, pity, heroes @ ..] =
        accounts
    else {
        return Err(invalid());
    };
    signed(wallet)?;
    system(sys)?;
    if !pity.is_writable() || !opening.is_writable() {
        return Err(invalid());
    }
    let commerce = commerce_program.address();
    {
        let mut s = slot();
        let c = config(&mut s, program, cfg)?;
        if !same(key(commerce_program), key_at(c, 40))
            || !same(key(vrf), VRF.as_array())
            || !same(key(queue), key_at(c, 72))
        {
            return Err(invalid());
        }
    }
    owned(queue, &VRF)?;
    check_pda(&VRF, oracle_data, &[b"oracle", key(oracle)])?;
    let oracle_key = recovery::oracle_key(oracle_data)?;
    {
        // SAFETY: dropped before the request writes the queue.
        let q = unsafe { bytes(queue) }
            .first_chunk::<24>()
            .ok_or(invalid())?;
        if u64_at(q, 0) != 3 {
            return Err(invalid());
        }
        check_pda(&VRF, queue, &[b"queue", key(oracle), &q[16..17]])?;
    }
    let now = now()?;
    if now < 0 {
        return Err(invalid());
    }
    let mut hash = [0; 32];
    let contents = table(program, table_account, &mut hash)?;
    let box_id = *key_at(contents, 0);
    let account_id: [u8; 8];
    check_pda(program, active, &[b"box", &box_id])?;
    {
        let mut s = slot::<ACTIVE_LEN>();
        let current = load(&mut s, active, program, ACTIVE_TAG)?;
        let mut s = slot::<INVENTORY_LEN>();
        let held = load(&mut s, inventory, commerce, INVENTORY_TAG)?;
        account_id = held[40..48].try_into().map_err(|_| invalid())?;
        if !same(key_at(current, 8), &hash) || !same(key_at(held, 48), &box_id) {
            return Err(invalid());
        }
    }
    // Enforce 1 unsettled opening per `(wallet, box_id)` so settlement order cannot game pity.
    if open(
        program,
        wallet,
        pity,
        PITY_TAG,
        PITY_LEN,
        &[b"pity", key(wallet), &box_id],
    )? {
        put(pity, 0, &[PITY_TAG])?;
    } else {
        let mut s = slot::<PITY_LEN>();
        let p = load(&mut s, pity, program, PITY_TAG)?;
        if !is_zero(key_at(p, 16)) {
            return Err(ACTIVE_OPENING_PENDING);
        }
    }
    // The signed nonce commits the owned-row bitmap before randomness is requested.
    let mut snapshot = slot::<PITY_LEN>();
    let spins = u16_at(load(&mut snapshot, pity, program, PITY_TAG)?, 8);
    let threshold = u16_at(contents, 36);
    if threshold > 0 && spins.saturating_add(1) >= threshold {
        check_hero_snapshot(contents, heroes, commerce, key(wallet), &account_id, nonce)?;
    } else if !heroes.is_empty() {
        return Err(invalid());
    }
    create(
        program,
        wallet,
        opening,
        OPENING_LEN,
        &[b"opening", key(wallet), nonce],
    )?;
    let authority_bump = [bump(program, commerce_authority, &[AUTHORITY])?];
    let mut consume = [21; 33];
    consume[1..].copy_from_slice(nonce);
    invoke(
        commerce,
        &[wallet, inventory, lock, bridge, commerce_authority, sys],
        0b000111,
        0b010001,
        &consume,
        &[AUTHORITY, &authority_bump],
    )?;
    // State, randomness and request input (136..201) stay zero from allocation.
    put(
        opening,
        0,
        &[
            OPENING_TAG,
            key(wallet),
            nonce,
            key(table_account),
            key(lock),
        ],
    )?;
    put(
        opening,
        201,
        &[oracle_key, &now.to_le_bytes(), key(oracle_data)],
    )?;
    // MagicBlock's instruction8 ABI: tag10 + seven padding bytes, then Borsh arguments.
    // Callback pins the oracle registration too, preventing a key-rotation mismatch
    // between normal provider delivery and independent recovery verification.
    let identity_bump = [bump(program, identity, &[b"identity"])?];
    let mut request = [0; 185];
    fill(
        &mut request,
        &[
            &[10, 0, 0, 0, 0, 0, 0, 0],
            nonce,
            program.as_array(),
            // Discriminator [3], then two account metas.
            &[1, 0, 0, 0, 3, 2, 0, 0, 0],
            key(opening),
            &[0, 1],
            key(oracle_data),
            &[0, 0, 32, 0, 0, 0],
            nonce,
        ],
    )?;
    invoke(
        &VRF,
        &[wallet, identity, queue, sys, slot_hashes],
        0b00101,
        0b00011,
        &request,
        &[b"identity", &identity_bump],
    )?;
    let input = recovery::request_input(
        program,
        queue,
        key(opening),
        nonce,
        key(oracle_data),
        slot_hashes,
    )?;
    if opened(&mut slot(), program, opening)?[136] != 0 {
        return Err(invalid());
    }
    put(opening, 169, &[&input])?;
    put(pity, 16, &[key(opening)])?;
    say!("Draw requested, opening:");
    log::address(key(opening));
    Ok(())
}

// VRF output32 + nonce32, signed by the provider's identity for this program.
#[inline(never)]
fn callback(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let args = exact::<64>(args)?;
    let [identity, opening, oracle_data] = accounts else {
        return Err(invalid());
    };
    if check_pda(&VRF, identity, &[b"identity", program.as_array()]).is_err() {
        return Err(Fail::MissingRequiredSignature);
    }
    signed(identity)?;
    let mut s = slot();
    let d = opened(&mut s, program, opening)?;
    if d[136] != 0
        || !same(key_at(d, 40), key_at(args, 32))
        || !same(key_at(d, 241), key(oracle_data))
        || !same(key_at(d, 201), recovery::oracle_key(oracle_data)?)
    {
        return Err(invalid());
    }
    put(opening, 136, &[&[1], &args[..32]])?;
    drawn(key_at(args, 0));
    Ok(())
}

fn drawn(randomness: &[u8; 32]) {
    say!("Draw recorded, randomness:");
    log::address(randomness);
}

#[inline(never)]
fn check_hero_snapshot(contents: &[u8], heroes: &[AccountView], commerce: &Address,
    wallet: &[u8; 32], account: &[u8; 8], nonce: &[u8; 32]) -> Res {
    let (palette, rows) = parse_table_body(contents)?;
    let hero_rows = rows.chunks_exact(COMPACT_ROW_LEN).enumerate().filter(|(_, row)| row[0] == TIER_HERO);
    let count = hero_rows.clone().count();
    if count < 2 {
        return if heroes.is_empty() { Ok(()) } else { Err(invalid()) };
    }
    if heroes.len() != count {
        return Err(invalid());
    }
    let mut owned = 0u16;
    for ((index, row), inventory) in hero_rows.zip(heroes) {
        let (id, kind) = palette_entry(palette, row[5])?;
        if kind >= 3 {
            if owns_cosmetic(commerce, inventory, wallet, account, id, kind)? {
                owned |= 1 << index;
            }
        } else {
            check_pda(commerce, inventory, &[b"inventory", account, id])?;
        }
    }
    if nonce[..4] != *b"HP01" || u16_at(nonce, 4) != owned {
        return Err(invalid());
    }
    Ok(())
}

/// Checks whether the commerce inventory row for `(wallet, account_id, item_id)` already holds >0.
#[inline(never)]
fn owns_cosmetic(
    commerce: &Address,
    inventory: &AccountView,
    wallet: &[u8; 32],
    account_id_bytes: &[u8; 8],
    item_id: &[u8; 32],
    item_kind: u8,
) -> Res<bool> {
    check_pda(commerce, inventory, &[b"inventory", account_id_bytes, item_id])?;
    if empty(inventory) {
        return Ok(false);
    }
    let mut s = slot::<INVENTORY_LEN>();
    let inv = load(&mut s, inventory, commerce, INVENTORY_TAG)?;
    if !same(key_at(inv, 8), wallet)
        || inv[40..48] != account_id_bytes[..]
        || !same(key_at(inv, 48), item_id)
        || inv[80] != item_kind
    {
        return Err(invalid());
    }
    Ok(u64_at(inv, 81) > 0)
}

// Permissionless settlement with dual hard pity (Hero + Epic+), smart unowned-hero pity when
// multiple Hero items exist, hybrid delivery (unowned cosmetics via pow_commerce; resources and
// duplicate cosmetic fallbacks settled directly for zero-popup server delivery), and closing of
// the opening PDA to refund its rent back to `wallet`.
// Trailing accounts: when Hero pity triggers on a table with >1 Hero row, pass one readonly
// commerce inventory PDA per Hero row (in table order) to guarantee unowned-hero preference.
#[inline(never)]
fn settle(program: &Address, accounts: &mut [AccountView]) -> Res {
    let ([payer, cfg, opening, table_account, pity, wallet, bridge, authority, lock, reward_definition, reward_inventory, fallback_definition, fallback_inventory, commerce_program, sys], trailing) =
        accounts.split_first_chunk_mut::<15>().ok_or(invalid())?;
    signed(payer)?;
    system(sys)?;
    let commerce = commerce_program.address();
    {
        let mut s = slot();
        let c = config(&mut s, program, cfg)?;
        if !same(key(commerce_program), key_at(c, 40)) {
            return Err(invalid());
        }
    }
    // Enforce commerce's emergency bridge pause switch even for instant resource settlements.
    check_bridge(program, commerce, bridge)?;

    let mut s_open = slot();
    let o = opened(&mut s_open, program, opening)?;
    let wallet_key = key_at(o, 8);
    let nonce = key_at(o, 40);
    if o[136] != 1
        || !same(key_at(o, 72), key(table_account))
        || !same(key_at(o, 104), key(lock))
        || !same(wallet_key, key(wallet))
        || !wallet.is_writable()
        || !opening.is_writable()
        || !pity.is_writable()
    {
        return Err(invalid());
    }

    let contents = table(program, table_account, &mut [0; 32])?;
    let box_id = key_at(contents, 0);
    let hero_pity_threshold = u16_at(contents, 36);
    let epic_pity_threshold = u16_at(contents, 38);
    let (palette, raw_rows) = parse_table_body(contents)?;
    let rows = raw_rows.chunks_exact(COMPACT_ROW_LEN);

    let (account_id_bytes, account_id) = {
        check_pda(commerce, lock, &[b"box_lock", wallet_key, nonce])?;
        let mut s_lock = slot::<LOCK_LEN>();
        let l = load(&mut s_lock, lock, commerce, LOCK_TAG)?;
        if l[112] != 0
            || !same(key_at(l, 8), wallet_key)
            || !same(key_at(l, 48), box_id)
            || !same(key_at(l, 80), nonce)
        {
            return Err(invalid());
        }
        let bytes: [u8; 8] = l[40..48].try_into().unwrap();
        (bytes, u64::from_le_bytes(bytes))
    };

    check_pda(program, pity, &[b"pity", wallet_key, box_id])?;
    let (spins_since_hero, spins_since_epic, total_spins) = {
        let mut s_pity = slot::<PITY_LEN>();
        let p = load(&mut s_pity, pity, program, PITY_TAG)?;
        if !same(key_at(p, 16), key(opening)) {
            return Err(invalid());
        }
        (u16_at(p, 8), u16_at(p, 10), u32_at(p, 12))
    };

    let hero_pity =
        hero_pity_threshold > 0 && (spins_since_hero as u32 + 1) >= hero_pity_threshold as u32;
    let epic_pity = !hero_pity
        && epic_pity_threshold > 0
        && (spins_since_epic as u32 + 1) >= epic_pity_threshold as u32;
    let pity_mode: u8 = if hero_pity {
        2
    } else if epic_pity {
        1
    } else {
        0
    };

    // Build eligibility bitmask (up to 16 rows). For multi-Hero hard pity, verify each Hero row's
    // commerce inventory PDA and restrict to unowned Hero items if at least one is still unowned.
    let mut eligible_mask = 0u16;
    if hero_pity {
        let mut hero_mask = 0u16;
        let mut hero_count = 0usize;
        for (i, row) in rows.clone().enumerate() {
            if row[0] == TIER_HERO {
                hero_mask |= 1u16 << i;
                hero_count += 1;
            }
        }
        if hero_count > 1 {
            if trailing.len() != hero_count {
                return Err(invalid());
            }
            let mut unowned_mask = 0u16;
            let mut h_idx = 0usize;
            for (i, row) in rows.clone().enumerate() {
                if row[0] != TIER_HERO {
                    continue;
                }
                let inv_acc = &trailing[h_idx];
                h_idx += 1;
                let (r_id, r_kind) = palette_entry(palette, row[5])?;
                if r_kind >= 3 {
                    if !owns_cosmetic(commerce, inv_acc, wallet_key, &account_id_bytes, r_id, r_kind)? {
                        unowned_mask |= 1u16 << i;
                    }
                } else {
                    check_pda(commerce, inv_acc, &[b"inventory", &account_id_bytes, r_id])?;
                    unowned_mask |= 1u16 << i;
                }
            }
            // Older pending openings have no snapshot and retain their original policy.
            if &nonce[..4] == b"HP01" {
                unowned_mask = hero_mask & !u16_at(nonce, 4);
            }
            eligible_mask = if unowned_mask != 0 {
                unowned_mask
            } else {
                hero_mask
            };
        } else {
            if !trailing.is_empty() {
                return Err(invalid());
            }
            eligible_mask = hero_mask;
        }
    } else {
        if !trailing.is_empty() {
            return Err(invalid());
        }
        for (i, row) in rows.clone().enumerate() {
            if !epic_pity || row[0] >= TIER_EPIC {
                eligible_mask |= 1u16 << i;
            }
        }
    }

    let mut total = 0u64;
    for (i, row) in rows.clone().enumerate() {
        if (eligible_mask >> i) & 1 == 1 {
            total += u32_at(row, 1) as u64;
        }
    }
    if total == 0 || total > u32::MAX as u64 {
        return Err(invalid());
    }

    // Rejection sampling avoids modulo bias. Rehashing is deterministic, never
    // a new VRF request; all retries of settlement select the same reward.
    let threshold = total.wrapping_neg() % total;
    let mut drawn_val = None;
    for counter in 0u32..32 {
        let hash = sha(&[b"pow:loot:draw:v1", key_at(o, 137), &counter.to_le_bytes()]);
        let n = u64_at(&hash, 0);
        if n >= threshold {
            drawn_val = Some(n % total);
            break;
        }
    }
    let mut rem = drawn_val.ok_or(invalid())?;
    let draw = rem;

    let mut winner: Option<(usize, &[u8])> = None;
    for (i, row) in rows.enumerate() {
        if (eligible_mask >> i) & 1 == 0 {
            continue;
        }
        let weight = u32_at(row, 1) as u64;
        if rem < weight {
            winner = Some((i, row));
            break;
        }
        rem -= weight;
    }
    let (win_idx, row) = winner.ok_or(invalid())?;
    let win_tier = row[0];
    let win_weight = u32_at(row, 1) as u64;
    let (reward_id, reward_kind) = palette_entry(palette, row[5])?;
    let reward_amount = u64_at(row, 6);
    let (fallback_id, fallback_kind) = palette_entry(palette, row[14])?;
    let fallback_amount = u64_at(row, 15);

    if reward_kind > 4
        || fallback_kind > 2
        || reward_amount == 0
        || fallback_amount == 0
        || (reward_kind >= 3 && reward_amount != 1)
    {
        return Err(invalid());
    }
    // Validate reward & fallback definitions match the winning row.
    if item_kind(commerce, reward_definition, reward_id)? != reward_kind
        || item_kind(commerce, fallback_definition, fallback_id)? != fallback_kind
    {
        return Err(invalid());
    }

    let next_spins_since_hero = if win_tier == TIER_HERO {
        0u16
    } else {
        spins_since_hero.saturating_add(1)
    };
    let next_spins_since_epic = if win_tier >= TIER_EPIC {
        0u16
    } else {
        spins_since_epic.saturating_add(1)
    };
    let next_total_spins = total_spins.saturating_add(1);

    say!("Drew # of #", draw, total);
    say!(
        "Won reward # (tier #, pity #)",
        win_idx as u64 + 1,
        win_tier as u64,
        pity_mode as u64
    );
    say!("Chance # of #", win_weight, total);
    say!(
        "Next pity hero #, epic #, total #",
        next_spins_since_hero as u64,
        next_spins_since_epic as u64,
        next_total_spins as u64
    );

    let (delivered_id, delivered_kind, delivered_amount, is_duplicate, onchain_granted) =
        if reward_kind >= 3 {
            let owned_already = owns_cosmetic(
                commerce,
                reward_inventory,
                wallet_key,
                &account_id_bytes,
                reward_id,
                reward_kind,
            )?;
            if !owned_already {
                let mut grant = [22; 81];
                grant[1..33].copy_from_slice(reward_id);
                grant[33..41].copy_from_slice(&row[6..14]);
                grant[41..73].copy_from_slice(fallback_id);
                grant[73..81].copy_from_slice(&row[15..23]);
                let bump = [bump(program, authority, &[AUTHORITY])?];
                invoke(
                    commerce,
                    &[
                        payer,
                        bridge,
                        authority,
                        lock,
                        reward_definition,
                        reward_inventory,
                        fallback_definition,
                        fallback_inventory,
                        sys,
                    ],
                    0b0_1010_1001,
                    0b0_0000_0101,
                    &grant,
                    &[AUTHORITY, &bump],
                )?;
                (reward_id, reward_kind, reward_amount, false, true)
            } else {
                (fallback_id, fallback_kind, fallback_amount, true, false)
            }
        } else {
            (reward_id, reward_kind, reward_amount, false, false)
        };

    if !onchain_granted {
        // Persist the award before closing the opening. Database retries read this receipt.
        let mut receipt = [0u8; 53];
        fill(&mut receipt, &[
            &[26], delivered_id, &delivered_amount.to_le_bytes(),
            &[is_duplicate as u8, win_idx as u8, win_tier, pity_mode],
            &next_spins_since_hero.to_le_bytes(), &next_spins_since_epic.to_le_bytes(),
            &next_total_spins.to_le_bytes(),
        ])?;
        let definition = if is_duplicate { &*fallback_definition } else { &*reward_definition };
        let b = [bump(program, authority, &[AUTHORITY])?];
        invoke(commerce, &[bridge, authority, lock, definition], 0b0100, 0b0010, &receipt, &[AUTHORITY, &b])?;
    }

    // Update dual pity counters and clear active_opening lock.
    put(
        pity,
        8,
        &[
            &next_spins_since_hero.to_le_bytes(),
            &next_spins_since_epic.to_le_bytes(),
            &next_total_spins.to_le_bytes(),
            &[0u8; 32],
        ],
    )?;

    // Close the opening PDA and refund its rent directly to the player's wallet.
    close(opening, wallet)?;

    say!(
        "Settled account # kind # amount #",
        account_id,
        delivered_kind as u64,
        delivered_amount
    );
    say!(
        "Delivery onchain # dup #",
        onchain_granted as u64,
        is_duplicate as u64
    );
    say!("Reward item:");
    log::address(delivered_id);
    say!("Open successful");
    Ok(())
}

/// Stuck-VRF escape hatch (tag 7): if an opening still has `state == 0` after 24 hours
/// (oracle permanently dropped it and no proof could be recovered), `wallet` or `recovery`
/// can clear `pity.active_opening` and close `opening` to refund rent back to `wallet`.
/// Grants no reward, does not advance pity, and never refunds the consumed box (zero reroll edge).
/// Accounts: `[signer, cfg, opening, table_account, pity, wallet]`
#[inline(never)]
fn abandon(program: &Address, accounts: &mut [AccountView]) -> Res {
    let [signer, cfg, opening, table_account, pity, wallet] = accounts else {
        return Err(invalid());
    };
    signed(signer)?;
    let recovery_key = {
        let mut s = slot();
        *key_at(config(&mut s, program, cfg)?, 104)
    };
    let mut s_open = slot();
    let o = opened(&mut s_open, program, opening)?;
    let wallet_key = key_at(o, 8);
    if !same(key(signer), wallet_key) && !same(key(signer), &recovery_key) {
        return Err(Fail::MissingRequiredSignature);
    }
    let created = i64_at(o, 233);
    if o[136] != 0
        || created < 0
        || now()? < created.checked_add(ABANDON_DELAY).ok_or(invalid())?
        || !same(key_at(o, 72), key(table_account))
        || !same(wallet_key, key(wallet))
        || !wallet.is_writable()
        || !opening.is_writable()
        || !pity.is_writable()
    {
        return Err(invalid());
    }
    let contents = table(program, table_account, &mut [0; 32])?;
    let box_id = key_at(contents, 0);
    check_pda(program, pity, &[b"pity", wallet_key, box_id])?;
    {
        let mut s_pity = slot::<PITY_LEN>();
        let p = load(&mut s_pity, pity, program, PITY_TAG)?;
        if !same(key_at(p, 16), key(opening)) {
            return Err(invalid());
        }
    }
    // Clear active_opening without changing pity counters or total_spins.
    put(pity, 16, &[&[0u8; 32]])?;
    close(opening, wallet)?;
    say!("Opening abandoned after timeout");
    Ok(())
}
