//! Narrow capability for the registered lootbox program: consume one box and
//! settle one reward against that permanent consumption record.
use super::*;
use crate::inventory::{credit, held, owned_row, unique};
use crate::security::ConfigKind;

const LINK_TAG: &[u8; 8] = b"POWLNK01";
const LINK_OFF_TAG: &[u8; 8] = b"POWLNK00";
const LINK_LEN: usize = 40;
const LOCK_TAG: &[u8; 8] = b"POWBOX01";
const LOCK_LEN: usize = 113;

// Permanent, so the publisher alone is not enough: recovery must consent too.
// Accounts [publisher, config, bridge, system, recovery]. Args loot program32.
pub fn configure(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let args = exact::<32>(args)?;
    if is_zero(args) {
        return Err(invalid());
    }
    let [publisher, config, bridge, sys, recovery] = accounts else {
        return Err(invalid());
    };
    system(sys)?;
    authority(program, publisher, config, PUBLISHER)?;
    authority(program, recovery, config, RECOVERY)?;
    create(program, publisher, bridge, LINK_LEN, &[b"loot_bridge"])?;
    put(bridge, 0, &[LINK_TAG, args])
}

// Emergency stop for a faulty or hostile lootbox program. Never changes which program is linked;
// boxes already opened keep their draw and settle once the bridge is enabled again.
// Accounts [recovery signer, writable config, writable bridge]. Args enabled1, expected revision8.
pub fn switch(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let args = exact::<9>(args)?;
    if args[0] > 1 {
        return Err(invalid());
    }
    let [signer, config, bridge] = accounts else {
        return Err(invalid());
    };
    let mut s = slot();
    let c = security::config(&mut s, program, config, ConfigKind::Commerce)?;
    security::authorize(signer, config, c)?;
    let revision = security::next_revision(c, u64_at(args, 1))?;
    if !bridge.is_writable() {
        return Err(invalid());
    }
    check_pda(program, bridge, &[b"loot_bridge"])?;
    let (from, to) = if args[0] == 1 {
        (LINK_OFF_TAG, LINK_TAG)
    } else {
        (LINK_TAG, LINK_OFF_TAG)
    };
    check_data(bridge, program, from, LINK_LEN)?;
    put(bridge, 0, &[to])?;
    put(config, 170, &[&revision.to_le_bytes()])
}
#[inline(never)]
fn authorize(program: &Address, bridge: &AccountView, authority: &AccountView) -> Res {
    check_pda(program, bridge, &[b"loot_bridge"])?;
    // Owner is checked first, so a foreign account can never pass as a disabled bridge.
    owned(bridge, program)?;
    if tagged(bridge, LINK_OFF_TAG) {
        return Err(security::PAUSED);
    }
    let mut s = slot::<LINK_LEN>();
    let d = load(&mut s, bridge, program, LINK_TAG)?;
    let loot = Address::new_from_array(*key_at(d, 8));
    if check_pda(&loot, authority, &[b"commerce_authority"]).is_err() {
        return Err(Fail::MissingRequiredSignature);
    }
    signed(authority)
}

pub fn consume(program: &Address, accounts: &mut [AccountView], nonce: &[u8]) -> Res {
    let nonce = exact::<32>(nonce)?;
    let [wallet, inventory, lock, bridge, authority, sys] = accounts else {
        return Err(invalid());
    };
    authorize(program, bridge, authority)?;
    signed(wallet)?;
    system(sys)?;
    let mut s = slot();
    let d = owned_row(&mut s, program, inventory, wallet)?;
    if d[80] != 5 {
        return Err(invalid());
    }
    let remaining = u64_at(d, 81)
        .checked_sub(1)
        .ok_or(Fail::InsufficientFunds)?;
    create(
        program,
        wallet,
        lock,
        LOCK_LEN,
        &[b"box_lock", key(wallet), nonce],
    )?;
    // The settled flag at 112 stays zero from allocation.
    put(lock, 0, &[LOCK_TAG, &d[8..80], nonce])?;
    put(inventory, 81, &[&remaining.to_le_bytes()])?;
    say!(
        "Account # opens a loot box, has #",
        u64_at(d, 40),
        remaining
    );
    Ok(())
}

// reward ID32 amount8 + duplicate-resource ID32 amount8. The trusted lootbox
// program selects these from its immutable table, never from the player's input.
pub fn grant(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let args = exact::<80>(args)?;
    let [payer, bridge, authority, lock, reward_definition, reward_inventory, fallback_definition, fallback_inventory, sys] =
        accounts
    else {
        return Err(invalid());
    };
    authorize(program, bridge, authority)?;
    signed(payer)?;
    system(sys)?;
    let mut s = slot::<LOCK_LEN>();
    let l = &*load(&mut s, lock, program, LOCK_TAG)?;
    check_pda(program, lock, &[b"box_lock", key_at(l, 8), key_at(l, 80)])?;
    if l[112] != 0 {
        return Err(Fail::AccountAlreadyInitialized);
    }
    let holder: &[u8; 40] = l[8..48].try_into().unwrap();
    let reward = reward_row(program, reward_definition, args, 0)?;
    let fallback = reward_row(program, fallback_definition, args, 40)?;
    let amount = u64_at(args, 32);
    let once = unique(reward[32]);
    if fallback[32] > 2 || reward[32] > 4 || (once && amount != 1) {
        return Err(invalid());
    }
    let owned = held(program, reward_inventory, holder, &reward)?;
    if once && owned.is_some_and(|balance| balance > 0) {
        credit(
            program,
            payer,
            fallback_inventory,
            holder,
            &fallback,
            u64_at(args, 72),
        )?;
    } else {
        credit(program, payer, reward_inventory, holder, &reward, amount)?;
    }
    put(lock, 112, &[&[1]])
}
/// `id32 + kind1` of the reward at `offset`, which must also have a nonzero amount.
#[inline(never)]
fn reward_row(
    program: &Address,
    definition: &AccountView,
    args: &[u8; 80],
    offset: usize,
) -> Res<[u8; 33]> {
    let id = key_at(args, offset);
    if u64_at(args, offset + 32) == 0 {
        return Err(invalid());
    }
    let mut row = [0; 33];
    row[..32].copy_from_slice(id);
    row[32] = item_kind(program, definition, id)?;
    Ok(row)
}

/// Turn a consumed lock into an immutable game-delivery receipt in place.
/// Same PDA and rent. Retain the nonce for canonical wallet/opening verification.
pub fn record_delivery(program: &Address, accounts: &mut [AccountView], args: &[u8]) -> Res {
    let [bridge, authority, lock, definition] = accounts else {
        return Err(invalid());
    };
    authorize(program, bridge, authority)?;
    let args = exact::<52>(args)?;
    let mut s = slot::<LOCK_LEN>();
    let l = load(&mut s, lock, program, LOCK_TAG)?;
    check_pda(program, lock, &[b"box_lock", key_at(l, 8), key_at(l, 80)])?;
    let amount = u64_at(args, 32);
    let kind = item_kind(program, definition, key_at(args, 0))?;
    if l[112] != 0 || kind > 2 || amount == 0 || amount > i32::MAX as u64
        || args[40] > 1 || args[41] >= 16 || args[42] > 3 || args[43] > 2 {
        return Err(invalid());
    }
    // tag, nonce, account, item, amount, duplicate, row, tier, pity, counters, kind.
    put(lock, 0, &[b"POWDLV01", &l[80..112], &l[40..48], args, &[kind], &[0; 12]])
}
