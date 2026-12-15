use crate::{Fail, Res};
use core::mem::MaybeUninit;
use pinocchio::{AccountView, Address};

/// Smaller than the framework entrypoint, which unrolls its account loop. `MAX` bounds the
/// accounts of one instruction; every handler here checks its own exact count below that.
///
/// # Safety
/// `input` must be the loader's serialized instruction input.
#[inline(always)]
pub unsafe fn run<const MAX: usize>(
    input: *mut u8,
    process: impl Fn(&Address, &mut [AccountView], &[u8]) -> Res,
) -> u64 {
    use pinocchio::account::{RuntimeAccount, MAX_PERMITTED_DATA_INCREASE, NOT_BORROWED};
    let count = *input.cast::<u64>() as usize;
    if count > MAX {
        return Fail::InvalidArgument.code();
    }
    let mut accounts = [const { MaybeUninit::<AccountView>::uninit() }; MAX];
    let mut cursor = input.add(8);
    for i in 0..count {
        let raw = cursor.cast::<RuntimeAccount>();
        let mark = (*raw).borrow_state;
        // The first eight bytes are either a duplicate marker or the start of the account header.
        cursor = cursor.add(8);
        let view = if mark == NOT_BORROWED {
            // Header, data, spare space for growth, alignment to eight; rent epoch is the eight
            // bytes already skipped above.
            let data = (*raw).data_len as usize;
            let used = size_of::<RuntimeAccount>() + data + MAX_PERMITTED_DATA_INCREASE;
            cursor = cursor.add(used + used.wrapping_neg() % 8);
            AccountView::new_unchecked(raw)
        } else {
            // The loader only marks duplicates of an earlier account.
            accounts.get_unchecked(mark as usize).assume_init_read()
        };
        accounts.get_unchecked_mut(i).write(view);
    }
    let len = *cursor.cast::<u64>() as usize;
    let data = cursor.add(8);
    let program = &*data.add(len).cast::<Address>();
    let accounts = core::slice::from_raw_parts_mut(accounts.as_mut_ptr().cast(), count);
    match process(program, accounts, core::slice::from_raw_parts(data, len)) {
        Ok(()) => 0,
        Err(error) => error.code(),
    }
}
#[macro_export]
macro_rules! small_entrypoint {
    ($process:path, $max:expr) => {
        /// # Safety
        /// Called by the loader with its serialized input.
        #[no_mangle]
        pub unsafe extern "C" fn entrypoint(input: *mut u8) -> u64 {
            $crate::run::<$max>(input, $process)
        }
        // Nothing allocates, and a panic only needs to abort the transaction.
        #[cfg(target_os = "solana")]
        $crate::pinocchio::no_allocator!();
        #[cfg(target_os = "solana")]
        #[panic_handler]
        fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
            unsafe { $crate::pinocchio::syscalls::abort() }
        }
    };
}
