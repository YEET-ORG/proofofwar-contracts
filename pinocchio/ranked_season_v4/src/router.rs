//! Instruction table. Every check that only depends on which account sits where is made here, once,
//! from data: accounts present, signer, writable, owners, fixed programs, argument length, PDAs.
use super::*;

/// Bit offsets inside `Rules::bits`. Each account index field holds `index + 1`; 0 means no check.
const COUNT: u32 = 0;
const SIGNER: u32 = 4;
const SYSTEM_PROGRAM: u32 = 8;
const TOKEN_PROGRAM: u32 = 12;
const GLOBAL_PDA: u32 = 16;
const SEASON_PDA: u32 = 20;
const RUNTIME_PDA: u32 = 24;
/// Masks over accounts 0..12.
const WRITABLE: u32 = 28;
const PROGRAM_OWNED: u32 = 40;
const TOKEN_OWNED: u32 = 52;

#[derive(Clone, Copy)]
pub struct Rules {
    bits: u64,
    /// Exact argument length, or `ANY`.
    len: u32,
}
const ANY: u32 = u32::MAX;

impl Rules {
    /// At least `count` accounts; more are ignored.
    pub const fn new(count: u32) -> Self {
        Rules { bits: 0, len: ANY }.count(count)
    }
    const fn set(self, shift: u32, value: u32, width: u32) -> Self {
        assert!(value < 1 << width);
        let mask = ((1u64 << width) - 1) << shift;
        Rules {
            bits: self.bits & !mask | (value as u64) << shift,
            len: self.len,
        }
    }
    const fn mask(self, shift: u32, accounts: &[u32]) -> Self {
        let (mut mask, mut i) = (0, 0);
        while i < accounts.len() {
            mask |= 1 << accounts[i];
            i += 1;
        }
        self.set(shift, mask, 12)
    }
    pub const fn count(self, count: u32) -> Self {
        self.set(COUNT, count, 4)
    }
    pub const fn signer(self, account: u32) -> Self {
        self.set(SIGNER, account, 4)
    }
    pub const fn writable(self, accounts: &[u32]) -> Self {
        self.mask(WRITABLE, accounts)
    }
    /// Owned by this program.
    pub const fn program(self, accounts: &[u32]) -> Self {
        self.mask(PROGRAM_OWNED, accounts)
    }
    /// Owned by the SPL Token program.
    pub const fn token(self, accounts: &[u32]) -> Self {
        self.mask(TOKEN_OWNED, accounts)
    }
    /// Is the System program.
    pub const fn system(self, account: u32) -> Self {
        self.set(SYSTEM_PROGRAM, account + 1, 4)
    }
    /// Is the SPL Token program.
    pub const fn token_program(self, account: u32) -> Self {
        self.set(TOKEN_PROGRAM, account + 1, 4)
    }
    /// Is the `GlobalConfig` PDA.
    pub const fn global(self, account: u32) -> Self {
        self.set(GLOBAL_PDA, account + 1, 4)
    }
    /// Is the `SeasonConfig` PDA of the season id that starts the arguments.
    pub const fn season(self, account: u32) -> Self {
        self.set(SEASON_PDA, account + 1, 4)
    }
    /// Is the `SeasonRuntime` PDA of the season id that starts the arguments.
    pub const fn runtime(self, account: u32) -> Self {
        self.set(RUNTIME_PDA, account + 1, 4)
    }
    pub const fn data(self, len: u32) -> Self {
        Rules {
            bits: self.bits,
            len,
        }
    }

    #[inline(always)]
    fn field(&self, shift: u32) -> usize {
        (self.bits >> shift & 15) as usize
    }

    #[inline(never)]
    pub fn check(&self, accounts: &[AccountView], data: &[u8]) -> Res {
        if accounts.len() < self.field(COUNT) {
            return Err(Fail::NotEnoughAccountKeys);
        }
        // Every index below is smaller than the count (`table_is_consistent`).
        let at = |index: usize| accounts.get(index).ok_or(Fail::NotEnoughAccountKeys);
        if !at(self.field(SIGNER))?.is_signer() {
            return Err(Fail::MissingRequiredSignature);
        }
        for shift in [WRITABLE, PROGRAM_OWNED, TOKEN_OWNED] {
            let mut mask = self.bits >> shift & 0xfff;
            for account in accounts {
                if mask & 1 == 1 {
                    if shift == WRITABLE {
                        if !account.is_writable() {
                            return Err(Fail::InvalidAccountData);
                        }
                    } else {
                        let owner = if shift == TOKEN_OWNED {
                            &SPL_TOKEN
                        } else {
                            &PROGRAM
                        };
                        if !account.owned_by(owner) {
                            return Err(Fail::IncorrectProgramId);
                        }
                    }
                }
                mask >>= 1;
            }
        }
        if self.len != ANY && data.len() != self.len as usize {
            return Err(Fail::InvalidInstructionData);
        }
        for shift in [
            SYSTEM_PROGRAM,
            TOKEN_PROGRAM,
            GLOBAL_PDA,
            SEASON_PDA,
            RUNTIME_PDA,
        ] {
            let field = self.field(shift);
            if field == 0 {
                continue;
            }
            let account = at(field - 1)?;
            let (fixed, error) = match shift {
                SYSTEM_PROGRAM => (SYSTEM.as_array(), Fail::IncorrectProgramId),
                TOKEN_PROGRAM => (SPL_TOKEN.as_array(), Fail::InvalidAccountData),
                GLOBAL_PDA => (&GLOBAL, Fail::InvalidSeeds),
                _ => {
                    let name = if shift == SEASON_PDA {
                        SEASON_SEED
                    } else {
                        RUNTIME_SEED
                    };
                    check_pda(&PROGRAM, account, &[name, season_id(data)?])?;
                    continue;
                }
            };
            if !same(key(account), fixed) {
                return Err(error);
            }
        }
        Ok(())
    }
}

macro_rules! routes {
    ($($discriminator:expr => $handler:ident, $rules:expr;)*) => {
        #[allow(non_camel_case_types)]
        #[derive(Clone, Copy)]
        enum Route { $($handler),* }
        const ROUTES: &[(u64, Rules, Route)] = &[
            $((u64::from_le_bytes($discriminator), $rules, Route::$handler)),*
        ];
        #[inline(always)]
        fn route(discriminator: u64, accounts: &[AccountView], data: &[u8]) -> Res {
            for (route, rules, handler) in ROUTES {
                if *route == discriminator {
                    rules.check(accounts, data)?;
                    return match handler { $(Route::$handler => $handler(accounts, data)),* };
                }
            }
            Err(Fail::InvalidInstructionData)
        }
    };
}
pub(crate) use routes;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_consistent() {
        assert_eq!(ROUTES.len(), 40);
        for (i, (discriminator, rules, _)) in ROUTES.iter().enumerate() {
            assert!(ROUTES[..i].iter().all(|r| r.0 != *discriminator));
            let count = rules.field(COUNT);
            assert!(rules.field(SIGNER) < count);
            for shift in (SYSTEM_PROGRAM..WRITABLE).step_by(4) {
                assert!(rules.field(shift) <= count);
            }
            for shift in [WRITABLE, PROGRAM_OWNED, TOKEN_OWNED] {
                assert!(rules.bits >> shift & 0xfff < 1 << count);
            }
            // The PDAs come from the season id, so the arguments must hold one.
            if rules.field(SEASON_PDA) | rules.field(RUNTIME_PDA) != 0 {
                assert!(rules.len != ANY && rules.len >= 8);
            }
        }
    }
}
