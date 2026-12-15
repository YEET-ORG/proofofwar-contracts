//! Binds the original provider request and verifies its proof after queue removal.
use super::*;
use pinocchio::sysvars::{clock::Clock, Sysvar};

pub const OPENING_TAG: &[u8; 8] = b"POWOPN02";
pub const OPENING_LEN: usize = 273;
pub const RECOVERY_DELAY: i64 = 128;

/// Registered verification key of the oracle.
#[inline(never)]
pub fn oracle_key(oracle: &AccountView) -> Res<&[u8; 32]> {
    owned(oracle, &VRF)?;
    // SAFETY: the registration is owned by the VRF program and never written or passed as writable.
    let d: &[u8; 56] = unsafe { sized(oracle) }?;
    let key = key_at(d, 8);
    if u64_at(d, 0) != 1 || is_zero(key) || !vrf::valid(key) {
        return Err(invalid());
    }
    Ok(key)
}
fn range(d: &[u8], start: usize, len: usize) -> Res<&[u8]> {
    d.get(start..)
        .and_then(|rest| rest.get(..len))
        .ok_or(invalid())
}

// Offsets/layout are pinned to upstream Queue/QueueItem at commit 4c6c97d150ba.
// All ranges are checked before reading; queue storage is never trusted as a Rust struct.
#[inline(never)]
pub fn request_input(
    program: &Address,
    queue: &AccountView,
    opening: &[u8; 32],
    nonce: &[u8; 32],
    oracle_data: &[u8; 32],
    slot_hashes: &AccountView,
) -> Res<[u8; 32]> {
    let Ok(clock) = Clock::get() else {
        return Err(Fail::UnsupportedSysvar);
    };
    owned(queue, &VRF)?;
    // SAFETY: nothing is written while these are read.
    let (d, hashes) = unsafe { (bytes(queue), bytes(slot_hashes)) };
    if d.len() < 24 || d.len() > 512 * 1024 || u64_at(d, 0) != 3 {
        return Err(invalid());
    }
    let end = u32_at(d, 12) as usize + 8;
    if end < 24 || end > d.len() {
        return Err(invalid());
    }
    let mut cursor = 24usize;
    let mut found = None;
    while cursor < end {
        let row: &[u8; 96] = exact(range(d, cursor, 96)?)?;
        let disc_len = u16_at(row, 84) as usize;
        let metas_len = u16_at(row, 86) as usize;
        let args_len = u16_at(row, 88) as usize;
        // Every term is below 2^22, so none of these sums can overflow.
        let disc = cursor + 96;
        let metas = disc + disc_len;
        let args = metas + metas_len * 33;
        let next = args + args_len;
        if next > end
            || u32_at(row, 72) as usize + 8 != disc
            || u32_at(row, 76) as usize + 8 != metas
            || u32_at(row, 80) as usize + 8 != args
        {
            return Err(invalid());
        }
        // Callback of this program: tag 3, two accounts (writable opening, readonly oracle
        // registration) and the nonce as argument.
        if row[91] == 1
            && same(key_at(row, 40), program.as_array())
            && disc_len == 1
            && metas_len == 2
            && args_len == 32
        {
            let call: &[u8; 99] = exact(range(d, disc, 99)?)?;
            if call[0] == 3
                && same(key_at(call, 1), opening)
                && call[33] == 1
                && same(key_at(call, 34), oracle_data)
                && call[66] == 0
                && same(key_at(call, 67), nonce)
            {
                let input = sha(&[
                    nonce,
                    &clock.slot.to_le_bytes(),
                    range(hashes, 16, 32)?,
                    &[3],
                    program.as_array(),
                    &clock.unix_timestamp.to_le_bytes(),
                    &(cursor as u32 - 8).to_le_bytes(),
                ]);
                if found.is_some()
                    || !same(key_at(row, 8), &input)
                    || row[92] != 1
                    || u64_at(row, 0) != clock.slot
                    || u16_at(row, 94) != (clock.unix_timestamp as u64 / 4) as u16
                {
                    return Err(invalid());
                }
                found = Some(input);
            }
        }
        cursor = if next == end { end } else { (next + 7) & !7 };
    }
    if cursor != end {
        return Err(invalid());
    }
    found.ok_or(invalid())
}

/// The canonical opening of its own wallet and nonce.
#[inline(never)]
pub fn opened<'a>(
    slot: &'a mut Slot<OPENING_LEN>,
    program: &Address,
    opening: &AccountView,
) -> Res<&'a [u8; OPENING_LEN]> {
    let d = load(slot, opening, program, OPENING_TAG)?;
    check_pda(program, opening, &[b"opening", key_at(d, 8), key_at(d, 40)])?;
    Ok(d)
}

/// Tag 6 only verifies; tag 5 (`recover`) also records the proven randomness after the delay.
#[inline(never)]
pub fn verify(program: &Address, accounts: &mut [AccountView], proof: &[u8], recover: bool) -> Res {
    let [opening] = accounts else {
        return Err(invalid());
    };
    let proof = exact::<128>(proof)?;
    let mut s = slot();
    let d = opened(&mut s, program, opening)?;
    let key = key_at(d, 201);
    if d[136] > 2 || is_zero(key) || !vrf::verify(key, key_at(d, 169), proof) {
        return Err(invalid());
    }
    if !recover {
        say!("Proof valid");
        return Ok(());
    }
    let created = i64_at(d, 233);
    if d[136] != 0 || created < 0 || now()? < created.checked_add(RECOVERY_DELAY).ok_or(invalid())?
    {
        return Err(invalid());
    }
    let randomness = sha(&[&proof[..32]]);
    put(opening, 136, &[&[1], &randomness])?;
    drawn(&randomness);
    Ok(())
}
