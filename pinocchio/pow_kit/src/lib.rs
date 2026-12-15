//! Account primitives, config and governance shared by the commerce and lootbox programs.
#![no_std]
#![allow(unexpected_cfgs)]
pub use pinocchio;
use pinocchio::{AccountView, Address};

mod entrypoint;
mod error;
mod kit;
pub mod log;
pub mod security;
pub use entrypoint::run;
pub use error::{Fail, Res};
pub use kit::*;

pub const CONFIG_TAG: &[u8; 8] = b"POWCFG03";
pub const CONFIG_LEN: usize = 186;
pub const ITEM_TAG: &[u8; 8] = b"POWITM01";
pub const ITEM_LEN: usize = 41;

pub fn initialize_config(
    program: &Address,
    accounts: &mut [AccountView],
    args: &[u8],
    kind: security::ConfigKind,
) -> Res {
    let args = exact::<128>(args)?;
    let [authority, program_data, config, sys, recovery] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    signed(authority)?;
    signed(recovery)?;
    let root = key_at(args, 96);
    if !same(key(recovery), root) {
        return Err(Fail::MissingRequiredSignature);
    }
    if !authority.is_writable() || !config.is_writable() || is_zero(root) {
        return Err(invalid());
    }
    for offset in [0, 32, 64] {
        let role = key_at(args, offset);
        if is_zero(role) || same(role, root) {
            return Err(invalid());
        }
    }
    let loader = Address::new_from_array([
        2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61,
        22, 193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
    ]);
    if check_pda(&loader, program_data, &[program.as_ref()]).is_err() {
        return Err(Fail::IllegalOwner);
    }
    owned(program_data, &loader)?;
    // SAFETY: read before anything is written.
    let header = unsafe { bytes(program_data) }
        .first_chunk::<45>()
        .ok_or(invalid())?;
    if u32_at(header, 0) != 3 || header[12] != 1 || !same(key_at(header, 13), key(authority)) {
        return Err(invalid());
    }
    system(sys)?;
    create(program, authority, config, CONFIG_LEN, &[b"config"])?;
    // Everything after the mask (pending handover, revision, nonce) stays zero from allocation.
    put(config, 0, &[CONFIG_TAG, args, &[kind.pause_mask()]])
}

/// Signature, canonical config and the role key stored at `offset`.
#[inline(never)]
pub fn authority(
    program: &Address,
    signer: &AccountView,
    config: &AccountView,
    offset: usize,
) -> Res {
    signed(signer)?;
    check_pda(program, config, &[b"config"])?;
    let mut s = slot::<CONFIG_LEN>();
    let d = load(&mut s, config, program, CONFIG_TAG)?;
    if d.get(offset..offset + 32) != Some(key(signer).as_slice()) {
        return Err(Fail::MissingRequiredSignature);
    }
    Ok(())
}
pub const REGISTRAR: usize = 8;
pub const PUBLISHER: usize = 40;
pub const RECOVERY: usize = 104;

/// Kind of the canonical item definition `id` of the commerce program.
#[inline(never)]
pub fn item_kind(program: &Address, definition: &AccountView, id: &[u8; 32]) -> Res<u8> {
    check_pda(program, definition, &[b"item", id])?;
    let mut s = slot::<ITEM_LEN>();
    let d = load(&mut s, definition, program, ITEM_TAG)?;
    if !same(key_at(d, 8), id) {
        return Err(invalid());
    }
    Ok(d[40])
}
