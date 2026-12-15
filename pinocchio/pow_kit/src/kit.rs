//! Shared account primitives. Each check exists once and is kept out of line on purpose: program
//! rent is paid per byte, and these run in almost every instruction.
use crate::{Fail, Res};
use core::mem::{transmute, MaybeUninit};
use pinocchio::{
    cpi::{invoke_signed_unchecked, CpiAccount, Seed, Signer},
    instruction::{InstructionAccount, InstructionView},
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address,
};

/// The System Program address is all zeroes.
const SYSTEM: Address = Address::new_from_array([0; 32]);
/// `[b"earnings", creator, beneficiary, asset]` is the longest seed list; the bump makes five.
const MAX_SEEDS: usize = 5;
/// The reward grant is the widest cross-program call.
const MAX_CPI: usize = 9;

#[inline(always)]
pub fn invalid() -> Fail {
    Fail::InvalidAccountData
}
#[inline(always)]
pub fn u64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}
#[inline(always)]
pub fn i64_at(data: &[u8], offset: usize) -> i64 {
    u64_at(data, offset) as i64
}
#[inline(always)]
pub fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}
#[inline(always)]
pub fn u16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap())
}
#[inline(always)]
pub fn key_at(data: &[u8], offset: usize) -> &[u8; 32] {
    data[offset..offset + 32].try_into().unwrap()
}
#[inline(always)]
pub fn key(account: &AccountView) -> &[u8; 32] {
    account.address().as_array()
}
#[inline(never)]
pub fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a == b
}
#[inline(always)]
pub fn is_zero(a: &[u8; 32]) -> bool {
    same(a, &[0; 32])
}
/// Exact-length view of instruction arguments.
#[inline(always)]
pub fn exact<const N: usize>(data: &[u8]) -> Res<&[u8; N]> {
    data.try_into().map_err(|_| Fail::InvalidInstructionData)
}
#[inline(always)]
pub fn signed(account: &AccountView) -> Res {
    if !account.is_signer() {
        return Err(Fail::MissingRequiredSignature);
    }
    Ok(())
}
#[inline(never)]
pub fn system(account: &AccountView) -> Res {
    if !same(key(account), SYSTEM.as_array()) {
        return Err(Fail::IncorrectProgramId);
    }
    Ok(())
}
#[inline(never)]
pub fn owned(account: &AccountView, program: &Address) -> Res {
    if !account.owned_by(program) {
        return Err(Fail::IllegalOwner);
    }
    Ok(())
}
#[inline(never)]
pub fn sha(parts: &[&[u8]]) -> [u8; 32] {
    solana_sha256_hasher::hashv(parts).to_bytes()
}
#[inline(never)]
pub fn now() -> Res<i64> {
    match Clock::get() {
        Ok(clock) => Ok(clock.unix_timestamp),
        Err(_) => Err(Fail::UnsupportedSysvar),
    }
}

/// Current account bytes.
///
/// # Safety
/// Nothing may write this account while the slice is alive: not `put` (also through a duplicate
/// account entry) and not a cross-program call that receives it as writable.
#[inline(always)]
pub unsafe fn bytes(account: &AccountView) -> &[u8] {
    account.borrow_unchecked()
}
/// Account bytes of an exact length.
///
/// # Safety
/// As `bytes`.
#[inline(always)]
pub unsafe fn sized<const N: usize>(account: &AccountView) -> Res<&[u8; N]> {
    bytes(account).try_into().map_err(|_| invalid())
}
/// Owner, exact length and tag, without copying.
#[inline(never)]
pub fn check_data(account: &AccountView, program: &Address, tag: &[u8; 8], len: usize) -> Res {
    owned(account, program)?;
    if account.data_len() != len || !tagged(account, tag) {
        return Err(invalid());
    }
    Ok(())
}
#[inline(never)]
pub fn tagged(account: &AccountView, tag: &[u8; 8]) -> bool {
    // SAFETY: the slice does not outlive this comparison.
    unsafe { bytes(account) }.first_chunk::<8>() == Some(tag)
}
pub type Slot<const N: usize> = MaybeUninit<[u8; N]>;
/// Uninitialized stack space for `load`.
#[inline(always)]
pub fn slot<const N: usize>() -> Slot<N> {
    MaybeUninit::uninit()
}
/// Owner, exact length and tag, then a snapshot. A copy rather than a borrow, so later writes to
/// the same account (also through a duplicate account entry) never change what was validated.
#[inline(always)]
pub fn load<'a, const N: usize>(
    slot: &'a mut Slot<N>,
    account: &AccountView,
    program: &Address,
    tag: &[u8; 8],
) -> Res<&'a mut [u8; N]> {
    // SAFETY: `slot` is exactly N writable bytes; on success all N are initialized.
    unsafe {
        snapshot(account, program, tag, slot.as_mut_ptr().cast(), N)?;
        Ok(slot.assume_init_mut())
    }
}
/// # Safety
/// `out` must be valid for writing `len` bytes. All of them are written whenever this returns `Ok`.
#[inline(never)]
unsafe fn snapshot(
    account: &AccountView,
    program: &Address,
    tag: &[u8; 8],
    out: *mut u8,
    len: usize,
) -> Res {
    check_data(account, program, tag, len)?;
    core::ptr::copy_nonoverlapping(account.data_ptr(), out, len);
    Ok(())
}
#[inline(never)]
pub fn empty(account: &AccountView) -> bool {
    account.owned_by(&SYSTEM) && account.data_len() == 0
}
/// Writes the parts one after another, starting at `offset`.
#[inline(never)]
pub fn put(account: &mut AccountView, offset: usize, parts: &[&[u8]]) -> Res {
    // SAFETY: snapshots are copies, and `bytes` callers keep no slice of an account being written.
    let data = unsafe { account.borrow_unchecked_mut() };
    fill(data.get_mut(offset..).ok_or(invalid())?, parts)
}
#[inline(never)]
pub fn fill(mut out: &mut [u8], parts: &[&[u8]]) -> Res {
    for part in parts {
        let (head, tail) = out.split_at_mut_checked(part.len()).ok_or(invalid())?;
        head.copy_from_slice(part);
        out = tail;
    }
    Ok(())
}

#[inline(never)]
pub fn derive(program: &Address, seeds: &[&[u8]], out: &mut Address) -> Res<u8> {
    match Address::try_find_program_address(seeds, program) {
        Some((address, bump)) => {
            *out = address;
            Ok(bump)
        }
        None => Err(Fail::InvalidSeeds),
    }
}
/// Canonical address check; returns the bump.
#[inline(never)]
pub fn bump(program: &Address, account: &AccountView, seeds: &[&[u8]]) -> Res<u8> {
    let mut address = SYSTEM;
    let bump = derive(program, seeds, &mut address)?;
    if !same(key(account), address.as_array()) {
        return Err(Fail::InvalidSeeds);
    }
    Ok(bump)
}
#[inline(never)]
pub fn check_pda(program: &Address, account: &AccountView, seeds: &[&[u8]]) -> Res {
    bump(program, account, seeds)?;
    Ok(())
}
/// Rent-exempt balance of an account with `len` data bytes.
#[inline(always)]
pub fn rent(len: usize) -> Res<u64> {
    let Ok(rent) = Rent::get() else {
        return Err(Fail::UnsupportedSysvar);
    };
    // SAFETY: the sysvar is one `#[repr(C)]` u64, lamports per byte. 128 bytes are the account header.
    Ok(unsafe { transmute::<Rent, u64>(rent) }.wrapping_mul(128 + len as u64))
}
/// Allocates an empty program-owned PDA at its canonical address. Also handles pre-funded
/// addresses, so nobody can block a purchase by sending lamports there first.
#[inline(never)]
pub fn create(
    program: &Address,
    payer: &AccountView,
    target: &mut AccountView,
    len: usize,
    seeds: &[&[u8]],
) -> Res {
    if !empty(target) {
        return Err(Fail::AccountAlreadyInitialized);
    }
    let bump = [bump(program, target, seeds)?];
    let mut all = [bump.as_slice(); MAX_SEEDS];
    all.get_mut(..seeds.len())
        .ok_or(invalid())?
        .copy_from_slice(seeds);
    let signer = all.get(..seeds.len() + 1).ok_or(invalid())?;
    let rent = rent(len)?;
    let mut data = [0u8; 52];
    data[12..20].copy_from_slice(&(len as u64).to_le_bytes());
    data[20..].copy_from_slice(program.as_array());
    let held = target.lamports();
    if held == 0 {
        data[4..12].copy_from_slice(&rent.to_le_bytes());
        return invoke(&SYSTEM, &[payer, target], 0b11, 0b11, &data, signer);
    }
    if rent > held {
        transfer(payer, target, rent - held)?;
    }
    // Allocate { space }, then Assign { owner }.
    data[8] = 8;
    invoke(&SYSTEM, &[target], 1, 1, &data[8..20], signer)?;
    data[16] = 1;
    data[17..20].fill(0);
    invoke(&SYSTEM, &[target], 1, 1, &data[16..], signer)
}
/// Verifies the PDA and either creates it (`true`) or checks the existing account (`false`).
#[inline(never)]
pub fn open(
    program: &Address,
    payer: &AccountView,
    target: &mut AccountView,
    tag: &[u8; 8],
    len: usize,
    seeds: &[&[u8]],
) -> Res<bool> {
    if empty(target) {
        create(program, payer, target, len, seeds)?;
        return Ok(true);
    }
    check_pda(program, target, seeds)?;
    check_data(target, program, tag, len)?;
    Ok(false)
}
#[inline(never)]
pub fn transfer(from: &AccountView, to: &AccountView, lamports: u64) -> Res {
    let mut data = [0u8; 12];
    data[0] = 2;
    data[4..].copy_from_slice(&lamports.to_le_bytes());
    invoke(&SYSTEM, &[from, to], 0b11, 0b01, &data, &[])
}
/// Cross-program call. Bit `i` of `writable` / `signer` describes `accounts[i]`; `seeds` (bump
/// included) sign for one PDA when not empty.
#[inline(never)]
pub fn invoke(
    program: &Address,
    accounts: &[&AccountView],
    writable: u32,
    signer: u32,
    data: &[u8],
    seeds: &[&[u8]],
) -> Res {
    let count = accounts.len();
    let mut metas = [const { MaybeUninit::<InstructionAccount>::uninit() }; MAX_CPI];
    let mut infos = [const { MaybeUninit::<CpiAccount>::uninit() }; MAX_CPI];
    for (i, ((account, meta), info)) in accounts.iter().zip(&mut metas).zip(&mut infos).enumerate()
    {
        meta.write(InstructionAccount::new(
            account.address(),
            writable >> i & 1 == 1,
            signer >> i & 1 == 1,
        ));
        CpiAccount::init_from_account_view(account, info);
    }
    if count > MAX_CPI {
        return Err(invalid());
    }
    // SAFETY: the first `count` entries are initialized. `Seed` is a `#[repr(C)]` pointer and
    // length, the same layout the PDA syscalls already rely on for `&[&[u8]]`. Callers keep no
    // `bytes` slice of an account they pass as writable.
    unsafe {
        let seeds = core::slice::from_raw_parts(seeds.as_ptr().cast::<Seed>(), seeds.len());
        let signers = [Signer::from(seeds)];
        invoke_signed_unchecked(
            &InstructionView {
                program_id: program,
                accounts: core::slice::from_raw_parts(metas.as_ptr().cast(), count),
                data,
            },
            core::slice::from_raw_parts(infos.as_ptr().cast(), count),
            &signers[..(!seeds.is_empty()) as usize],
        );
    }
    Ok(())
}
