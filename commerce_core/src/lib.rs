//! Pure commerce policy. Account ownership, signatures, PDA derivation, persistence
//! and atomic transfers must be enforced by the program adapter, not this library.
#![no_std]

pub const MAX_CREATOR_BPS: u16 = 3000;
pub type Key = [u8; 32];

/// The on-chain program returns `7100 + code`, so codes are permanent. 1 (wallet mismatch) and 6
/// (self referral) are retired: the adapter rejects both from authenticated accounts.
#[derive(Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Error {
    InvalidTerms = 0,
    StaleQuote = 2,
    Unavailable = 3,
    LimitExceeded = 4,
    Overflow = 5,
    AlreadyPurchased = 7,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer<'a> {
    pub id: &'a Key,
    pub revision: u32,
    pub content_hash: &'a Key,
    pub payment_asset: &'a Key,
    pub unit_price: u64,
    pub starts_at: i64,
    pub ends_at: i64,
    pub enabled: bool,
    pub stock: Option<u64>,
    pub per_account_limit: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quote<'a> {
    pub offer: &'a Key,
    pub revision: u32,
    pub content_hash: &'a Key,
    pub payment_asset: &'a Key,
    pub quantity: u64,
    pub max_payment: u64,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counters {
    // Counters belong to the offer identity, shared across all its revisions.
    pub sold: u64,
    pub purchased_by_account: u64,
}

/// `u64::checked_mul` by division: the built-in one links a 128-bit helper into the SBF binary.
/// `black_box` stops the compiler from turning the comparison back into it.
#[inline(never)]
pub fn checked_mul(a: u64, b: u64) -> Option<u64> {
    if a != 0 && b > core::hint::black_box(u64::MAX) / a {
        return None;
    }
    Some(a.wrapping_mul(b))
}

pub fn split_payment(paid: u64, bps: u16) -> Result<(u64, u64), Error> {
    if paid == 0 || bps > MAX_CREATOR_BPS {
        return Err(Error::InvalidTerms);
    }
    // floor(paid * bps / 10_000) without u128 (whose division pulls ~5 KB of
    // compiler builtins into the SBF binary). With paid = q * 10_000 + r this is
    // exactly q * bps + floor(r * bps / 10_000); neither product can overflow u64, so plain
    // wrapping math is exact (a checked multiplication links a 128-bit helper).
    let bps = bps as u64;
    let creator = (paid / 10_000).wrapping_mul(bps) + (paid % 10_000).wrapping_mul(bps) / 10_000;
    Ok((creator, paid - creator))
}

/// Returns the exact payment and next counters without mutating input. The adapter must
/// commit these together with transfers/entitlements in one Solana instruction. Wallet binding,
/// creator terms and holder eligibility are authenticated by the adapter before this call.
#[inline(always)]
pub fn prepare_purchase(
    offer: &Offer,
    quote: &Quote,
    counters: Counters,
    receipt_exists: bool,
    now: i64,
) -> Result<(u64, Counters), Error> {
    if receipt_exists {
        return Err(Error::AlreadyPurchased);
    }
    if offer.revision == 0
        || offer.unit_price == 0
        || quote.quantity == 0
        || offer.starts_at < 0
        || offer.ends_at <= offer.starts_at
        || offer.stock == Some(0)
        || offer.per_account_limit == Some(0)
    {
        return Err(Error::InvalidTerms);
    }
    if quote.offer != offer.id
        || quote.revision != offer.revision
        || quote.content_hash != offer.content_hash
        || quote.payment_asset != offer.payment_asset
    {
        return Err(Error::StaleQuote);
    }
    // Half-open availability: start inclusive, end/quote expiry exclusive.
    if !offer.enabled || now < offer.starts_at || now >= offer.ends_at || now >= quote.expires_at {
        return Err(Error::Unavailable);
    }
    let paid = checked_mul(offer.unit_price, quote.quantity).ok_or(Error::Overflow)?;
    if paid > quote.max_payment {
        return Err(Error::StaleQuote);
    }
    let next = Counters {
        sold: counters
            .sold
            .checked_add(quote.quantity)
            .ok_or(Error::Overflow)?,
        purchased_by_account: counters
            .purchased_by_account
            .checked_add(quote.quantity)
            .ok_or(Error::Overflow)?,
    };
    if offer.stock.is_some_and(|max| next.sold > max)
        || offer
            .per_account_limit
            .is_some_and(|max| next.purchased_by_account > max)
    {
        return Err(Error::LimitExceeded);
    }
    Ok((paid, next))
}
