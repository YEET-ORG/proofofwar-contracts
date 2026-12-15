//! Plain-language transaction logs, so explorers show what an instruction did and players can check it
//! themselves. Logs are only a convenience: receipts and balances are the proof.
//! Every byte is paid for as program rent, hence the short texts and one-register arguments.

/// A zero-terminated text.
#[derive(Clone, Copy)]
pub struct Text(*const u8);
impl Text {
    #[inline(always)]
    pub fn new(text: &'static str) -> Self {
        assert!(text.as_bytes().last() == Some(&0));
        Self(text.as_ptr())
    }
    /// A creator code: at most 24 characters in 32 zero-padded bytes.
    #[inline(always)]
    pub fn code(code: &[u8; 32]) -> Self {
        Self(code.as_ptr())
    }
    /// A row of a table whose rows all end in a zero.
    #[inline(always)]
    pub fn row<const N: usize>(row: &'static [u8; N]) -> Self {
        assert!(row[N - 1] == 0);
        Self(row.as_ptr())
    }
}
/// `say!("template", numbers...)` or `say!("template", Text; numbers...)`, at most three numbers.
#[macro_export]
macro_rules! say {
    ($template:literal, $word:expr; $($n:expr),*) => {
        $crate::say!(@ $template, $word, $($n,)* 0, 0, 0)
    };
    ($template:literal $(, $n:expr)*) => {
        // Without a word, the template doubles as one: its address is already in a register.
        $crate::say!(@ $template, $crate::log::Text::new(concat!($template, "\0")), $($n,)* 0, 0, 0)
    };
    (@ $template:literal, $word:expr, $a:expr, $b:expr, $c:expr $(, $rest:literal)*) => {
        $crate::log::say($crate::log::Text::new(concat!($template, "\0")), $word, $a, $b, $c)
    };
}

/// Logs the name of instruction `tag` from a list of zero-terminated names; names nothing past its end.
#[cold] // Measured: smaller callers.
#[inline(never)]
pub fn instruction(names: &'static [u8], mut tag: u8) {
    // Every returned text must end inside the list.
    if names.last() != Some(&0) {
        return;
    }
    for (i, &b) in names.iter().enumerate() {
        if tag == 0 {
            return say!("Instruction: @", Text(names[i..].as_ptr()););
        }
        tag -= (b == 0) as u8;
    }
}
/// Logs an address (or another 32 bytes, as base58) on its own line.
#[inline(always)]
pub fn address(key: &[u8; 32]) {
    #[cfg(target_os = "solana")]
    // SAFETY: 32 readable bytes.
    unsafe {
        pinocchio::syscalls::sol_log_pubkey(key.as_ptr());
    }
    #[cfg(not(target_os = "solana"))]
    let _ = key;
}
/// Logs `template` with `@` replaced by `word`, each `#` by the next of `a`, `b` and `c`, and `$`
/// by `a` as an amount with `c` decimals (at most 18).
#[cold]
#[inline(never)]
pub fn say(template: Text, word: Text, a: u64, b: u64, c: u64) {
    let mut line = Line {
        text: [0; 160],
        len: 0,
    };
    line.write(template, word, [a, b, c]);
    #[cfg(target_os = "solana")]
    // SAFETY: `len` never exceeds the buffer.
    unsafe {
        pinocchio::syscalls::sol_log_(line.text.as_ptr(), line.len as u64);
    }
}

struct Line {
    text: [u8; 160],
    len: usize,
}
impl Line {
    #[inline(always)]
    fn write(&mut self, template: Text, word: Text, [mut a, mut b, c]: [u64; 3]) {
        // SAFETY: every `Text` is zero-terminated.
        unsafe {
            let mut at = template.0;
            while *at != 0 {
                match *at {
                    b'@' => {
                        let mut at = word.0;
                        while *at != 0 {
                            self.push(*at);
                            at = at.add(1);
                        }
                    }
                    b'$' => self.number(a, c),
                    b'#' => {
                        self.number(a, 0);
                        a = b;
                        b = c;
                    }
                    other => self.push(other),
                }
                at = at.add(1);
            }
        }
    }
    /// Text that does not fit is cut off.
    #[inline(never)]
    fn push(&mut self, b: u8) {
        if let Some(slot) = self.text.get_mut(self.len) {
            *slot = b;
            self.len += 1;
        }
    }
    /// Decimal digits with `decimals` of them after the point, without trailing zeros there.
    #[inline(never)]
    fn number(&mut self, mut value: u64, mut decimals: u64) {
        while decimals > 0 && value % 10 == 0 {
            value /= 10;
            decimals -= 1;
        }
        let point = decimals as usize;
        // Up to here every place is written: a lone zero, or one digit before the point.
        let least = if point == 0 { 0 } else { point + 1 };
        // Digits from the end: at most the 20 of a u64 plus the point.
        let mut digits = [0u8; 24];
        let mut len = 0;
        for (i, slot) in digits.iter_mut().enumerate() {
            if value == 0 && i > least {
                break;
            }
            len = i + 1;
            if point != 0 && i == point {
                *slot = b'.';
                continue;
            }
            *slot = b'0' + (value % 10) as u8;
            value /= 10;
        }
        for &b in digits[..len].iter().rev() {
            self.push(b);
        }
    }
}
