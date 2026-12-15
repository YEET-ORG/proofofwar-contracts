//! Cold recovery authority, scoped pauses and revision-bound two-step role changes.
use super::*;

pub const PAUSE_PURCHASES: u8 = 1;
pub const PAUSE_REGISTRAR: u8 = 2;
pub const PAUSE_PUBLISHING: u8 = 4;
pub const PAUSED: Fail = Fail::custom(7300);
pub const TIMELOCKED: Fail = Fail::custom(7301);
/// Wait before a new treasury or recovery key can accept. Registrar and publisher rotate at once,
/// because replacing a leaked operational key cannot wait.
pub const HANDOVER_DELAY_SECONDS: i64 = 48 * 60 * 60;
pub const ROLE_REGISTRAR: u8 = 1;
pub const ROLE_PUBLISHER: u8 = 2;
pub const ROLE_TREASURY: u8 = 3;
pub const ROLE_RECOVERY: u8 = 4;
pub type Config = [u8; CONFIG_LEN];

#[derive(Clone, Copy)]
pub enum ConfigKind {
    Commerce,
    Lootbox,
}
impl ConfigKind {
    pub fn pause_mask(self) -> u8 {
        match self {
            Self::Commerce => 7,
            Self::Lootbox => 5,
        }
    }
    fn role_offset(self, role: u8) -> Res<usize> {
        match (self, role) {
            (_, ROLE_RECOVERY) => Ok(104),
            (Self::Commerce, ROLE_REGISTRAR) => Ok(8),
            (Self::Commerce, ROLE_PUBLISHER) => Ok(40),
            (Self::Commerce, ROLE_TREASURY) => Ok(72),
            (Self::Lootbox, ROLE_PUBLISHER) => Ok(8),
            _ => Err(invalid()),
        }
    }
}

#[inline(always)]
pub fn config<'a>(
    slot: &'a mut Slot<CONFIG_LEN>,
    program: &Address,
    account: &AccountView,
    kind: ConfigKind,
) -> Res<&'a mut Config> {
    check_pda(program, account, &[b"config"])?;
    let d = load(slot, account, program, CONFIG_TAG)?;
    if is_zero(key_at(d, 104)) || d[136] & !kind.pause_mask() != 0 {
        return Err(invalid());
    }
    Ok(d)
}
#[inline(never)]
pub fn enabled(program: &Address, account: &AccountView, kind: ConfigKind, mask: u8) -> Res {
    if config(&mut slot(), program, account, kind)?[136] & mask != 0 {
        return Err(PAUSED);
    }
    Ok(())
}
#[inline(never)]
pub fn authorize(signer: &AccountView, config: &AccountView, d: &Config) -> Res {
    if !signer.is_signer() || !same(key(signer), key_at(d, 104)) {
        return Err(Fail::MissingRequiredSignature);
    }
    if !config.is_writable() {
        return Err(invalid());
    }
    Ok(())
}
#[inline(never)]
pub fn next_revision(d: &Config, expected: u64) -> Res<u64> {
    if u64_at(d, 170) != expected {
        return Err(invalid());
    }
    expected.checked_add(1).ok_or(Fail::ArithmeticOverflow)
}
#[inline(never)]
fn candidate(d: &Config, kind: ConfigKind, role: u8, new: &[u8; 32]) -> Res<usize> {
    let offset = kind.role_offset(role)?;
    if is_zero(new) || same(key_at(d, 104), new) {
        // Also covers proposing the current recovery key for any role.
        return Err(invalid());
    }
    for at in [8, 40, 72] {
        // Recovery stays distinct from every operational key; the rest only from themselves.
        if (role == ROLE_RECOVERY || at == offset) && same(key_at(d, at), new) {
            return Err(invalid());
        }
    }
    Ok(offset)
}
fn delayed(role: u8) -> bool {
    role == ROLE_TREASURY || role == ROLE_RECOVERY
}
/// Nonce = proposal revision in the low 32 bits, unlock time (0 for immediate roles) in the high 32.
fn proposal_nonce(role: u8, revision: u64) -> Res<u64> {
    let revision = u32::try_from(revision).map_err(|_| Fail::ArithmeticOverflow)?;
    let unlock = if delayed(role) {
        let at = now()?
            .checked_add(HANDOVER_DELAY_SECONDS)
            .ok_or(Fail::ArithmeticOverflow)?;
        u32::try_from(at).map_err(|_| Fail::ArithmeticOverflow)?
    } else {
        0
    };
    Ok((unlock as u64) << 32 | revision as u64)
}

/// Accounts `[signer, writable config]`: recovery signs 30, 31 and 33; the proposed key signs 32.
/// 30 pause: mask1, expected revision8. 31 propose: role1, key32, expected revision8.
/// 32 accept: role1, proposal nonce8. 33 cancel: expected revision8.
#[inline(never)]
pub fn govern(
    program: &Address,
    accounts: &mut [AccountView],
    tag: u8,
    args: &[u8],
    kind: ConfigKind,
) -> Res {
    let [signer, account] = accounts else {
        return Err(invalid());
    };
    let mut s = slot();
    let d = config(&mut s, program, account, kind)?;
    if tag != 32 {
        authorize(signer, account, d)?;
    }
    let revision = match tag {
        30 => {
            let args: &[u8; 9] = exact(args)?;
            if args[0] & !kind.pause_mask() != 0 {
                return Err(invalid());
            }
            // Pausing does not cancel a pending handover; its independent nonce stays fixed.
            d[136] = args[0];
            next_revision(d, u64_at(args, 1))?
        }
        31 => {
            let args: &[u8; 41] = exact(args)?;
            let new = key_at(args, 1);
            candidate(d, kind, args[0], new)?;
            let revision = next_revision(d, u64_at(args, 33))?;
            d[137] = args[0];
            d[138..170].copy_from_slice(new);
            d[178..186].copy_from_slice(&proposal_nonce(args[0], revision)?.to_le_bytes());
            revision
        }
        32 => {
            let args: &[u8; 9] = exact(args)?;
            let new = *key_at(d, 138);
            if !signer.is_signer() || !same(key(signer), &new) {
                return Err(Fail::MissingRequiredSignature);
            }
            let nonce = u64_at(d, 178);
            if !account.is_writable()
                || d[137] == 0
                || d[137] != args[0]
                || nonce == 0
                || nonce != u64_at(args, 1)
            {
                return Err(invalid());
            }
            if delayed(d[137]) {
                let unlock = (nonce >> 32) as i64;
                // Zero only in a proposal written before this rule; it must be proposed again.
                if unlock == 0 || now()? < unlock {
                    return Err(TIMELOCKED);
                }
            }
            let offset = candidate(d, kind, args[0], &new)?;
            d.get_mut(offset..offset + 32)
                .ok_or(invalid())?
                .copy_from_slice(&new);
            // No implicit unpause, wallet rebind, asset transfer or rewriting of receipts.
            clear_pending(d);
            next_revision(d, u64_at(d, 170))?
        }
        _ => {
            let args: &[u8; 8] = exact(args)?;
            if d[137] == 0 {
                return Err(invalid());
            }
            clear_pending(d);
            next_revision(d, u64_at(args, 0))?
        }
    };
    d[170..178].copy_from_slice(&revision.to_le_bytes());
    put(account, 0, &[d])
}
fn clear_pending(d: &mut Config) {
    d[137..170].fill(0);
    d[178..186].fill(0);
}
