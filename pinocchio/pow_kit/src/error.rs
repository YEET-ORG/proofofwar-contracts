//! Program errors as one small nonzero number. `ProgramError` needs two registers, which costs three
//! extra instructions after every fallible call; here `Result<(), _>` is one register compared with
//! zero. `code` expands it on exit to the standard `ProgramError` number, so clients see no change.
use core::num::NonZeroU64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fail(NonZeroU64);
pub type Res<T = ()> = Result<T, Fail>;

#[allow(non_upper_case_globals)]
impl Fail {
    pub const InvalidArgument: Fail = builtin(2);
    pub const InvalidInstructionData: Fail = builtin(3);
    pub const InvalidAccountData: Fail = builtin(4);
    pub const AccountDataTooSmall: Fail = builtin(5);
    pub const InsufficientFunds: Fail = builtin(6);
    pub const IncorrectProgramId: Fail = builtin(7);
    pub const MissingRequiredSignature: Fail = builtin(8);
    pub const AccountAlreadyInitialized: Fail = builtin(9);
    pub const NotEnoughAccountKeys: Fail = builtin(11);
    pub const InvalidSeeds: Fail = builtin(14);
    pub const UnsupportedSysvar: Fail = builtin(17);
    pub const IllegalOwner: Fail = builtin(18);
    pub const InvalidAccountOwner: Fail = builtin(23);
    pub const ArithmeticOverflow: Fail = builtin(24);

    /// Same as `ProgramError::Custom`. Codes below `BUILTIN_LIMIT` are reserved; ours start at 7100.
    #[inline(always)]
    pub const fn custom(code: u32) -> Fail {
        match NonZeroU64::new(code as u64) {
            Some(code) if code.get() >= BUILTIN_LIMIT => Fail(code),
            _ => Fail::InvalidArgument,
        }
    }
    /// The number the runtime expects: built-in errors live in the upper 32 bits.
    #[inline(always)]
    pub const fn code(self) -> u64 {
        match self.0.get() {
            index if index < BUILTIN_LIMIT => index << 32,
            custom => custom,
        }
    }
}
const BUILTIN_LIMIT: u64 = 64;
const fn builtin(index: u64) -> Fail {
    match NonZeroU64::new(index) {
        Some(code) => Fail(code),
        None => panic!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pinocchio::error::ProgramError as P;
    #[test]
    fn codes_match_program_error() {
        for (ours, theirs) in [
            (Fail::InvalidArgument, P::InvalidArgument),
            (Fail::InvalidInstructionData, P::InvalidInstructionData),
            (Fail::InvalidAccountData, P::InvalidAccountData),
            (Fail::AccountDataTooSmall, P::AccountDataTooSmall),
            (Fail::InsufficientFunds, P::InsufficientFunds),
            (Fail::IncorrectProgramId, P::IncorrectProgramId),
            (Fail::MissingRequiredSignature, P::MissingRequiredSignature),
            (
                Fail::AccountAlreadyInitialized,
                P::AccountAlreadyInitialized,
            ),
            (Fail::NotEnoughAccountKeys, P::NotEnoughAccountKeys),
            (Fail::InvalidSeeds, P::InvalidSeeds),
            (Fail::UnsupportedSysvar, P::UnsupportedSysvar),
            (Fail::IllegalOwner, P::IllegalOwner),
            (Fail::InvalidAccountOwner, P::InvalidAccountOwner),
            (Fail::ArithmeticOverflow, P::ArithmeticOverflow),
            (Fail::custom(7100), P::Custom(7100)),
            (Fail::custom(7300), P::Custom(7300)),
            (Fail::custom(u32::MAX), P::Custom(u32::MAX)),
        ] {
            assert_eq!(ours.code(), u64::from(theirs));
        }
    }
}
