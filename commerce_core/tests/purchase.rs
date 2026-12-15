use pow_commerce_core::*;

#[derive(Clone)]
struct Fixture {
    offer: Offer<'static>,
    quote: Quote<'static>,
    counters: Counters,
}
impl Fixture {
    fn new() -> Self {
        Self {
            offer: Offer {
                id: &[2; 32],
                revision: 1,
                content_hash: &[3; 32],
                payment_asset: &[4; 32],
                unit_price: 101,
                starts_at: 100,
                ends_at: 200,
                enabled: true,
                stock: Some(10),
                per_account_limit: Some(2),
            },
            quote: Quote {
                offer: &[2; 32],
                revision: 1,
                content_hash: &[3; 32],
                payment_asset: &[4; 32],
                quantity: 1,
                max_payment: 101,
                expires_at: 190,
            },
            counters: Counters {
                sold: 0,
                purchased_by_account: 0,
            },
        }
    }
    fn run(&self, now: i64, exists: bool) -> Result<(u64, Counters), Error> {
        prepare_purchase(&self.offer, &self.quote, self.counters, exists, now)
    }
}

#[test]
fn exact_payment_and_next_counters() {
    let mut f = Fixture::new();
    f.quote.quantity = 2;
    f.quote.max_payment = 500;
    let (paid, counters) = f.run(100, false).unwrap();
    assert_eq!(paid, 202);
    assert_eq!(
        counters,
        Counters {
            sold: 2,
            purchased_by_account: 2
        }
    );
}

#[test]
fn error_codes_are_permanent() {
    for (error, code) in [
        (Error::InvalidTerms, 0),
        (Error::StaleQuote, 2),
        (Error::Unavailable, 3),
        (Error::LimitExceeded, 4),
        (Error::Overflow, 5),
        (Error::AlreadyPurchased, 7),
    ] {
        assert_eq!(error as u32, code);
    }
}

#[test]
fn checked_mul_matches_std() {
    let mut values = vec![
        0,
        1,
        2,
        3,
        u32::MAX as u64,
        1 << 32,
        u64::MAX / 3,
        u64::MAX - 1,
        u64::MAX,
    ];
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    for shift in 0..64 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        values.push(x >> shift);
    }
    for &a in &values {
        for &b in &values {
            assert_eq!(checked_mul(a, b), a.checked_mul(b), "{a} {b}");
        }
    }
}

#[test]
fn invalid_terms_are_rejected() {
    let edits: [fn(&mut Fixture); 7] = [
        |f| f.offer.revision = 0,
        |f| f.offer.unit_price = 0,
        |f| f.quote.quantity = 0,
        |f| f.offer.starts_at = -1,
        |f| f.offer.ends_at = 100,
        |f| f.offer.stock = Some(0),
        |f| f.offer.per_account_limit = Some(0),
    ];
    for edit in edits {
        let mut f = Fixture::new();
        edit(&mut f);
        assert_eq!(f.run(100, false), Err(Error::InvalidTerms));
    }
}

#[test]
fn stale_signed_terms_fail_before_a_receipt_is_produced() {
    let edits: [fn(&mut Fixture); 5] = [
        |f| f.quote.revision = 2,
        |f| f.quote.content_hash = &[7; 32],
        |f| f.quote.payment_asset = &[7; 32],
        |f| f.quote.offer = &[7; 32],
        |f| f.quote.max_payment = 100,
    ];
    for edit in edits {
        let mut f = Fixture::new();
        edit(&mut f);
        assert_eq!(f.run(100, false), Err(Error::StaleQuote));
    }
}

#[test]
fn boundaries_and_pause_are_enforced() {
    let mut f = Fixture::new();
    assert_eq!(f.run(99, false), Err(Error::Unavailable));
    assert!(f.run(100, false).is_ok());
    assert!(f.run(189, false).is_ok());
    assert_eq!(f.run(190, false), Err(Error::Unavailable));
    f.quote.expires_at = 300;
    assert_eq!(f.run(200, false), Err(Error::Unavailable));
    f.offer.enabled = false;
    assert_eq!(f.run(100, false), Err(Error::Unavailable));
}

#[test]
fn exhausted_stock_account_limits_and_replay_are_rejected() {
    let mut f = Fixture::new();
    assert_eq!(f.run(100, true), Err(Error::AlreadyPurchased));
    f.counters.sold = 10;
    assert_eq!(f.run(100, false), Err(Error::LimitExceeded));
    f.counters.sold = 0;
    f.counters.purchased_by_account = 2;
    assert_eq!(f.run(100, false), Err(Error::LimitExceeded));
}

#[test]
fn arithmetic_never_wraps_and_rejections_leave_input_unchanged() {
    let mut f = Fixture::new();
    f.offer.unit_price = u64::MAX;
    f.quote.max_payment = u64::MAX;
    f.quote.quantity = 2;
    let original = f.counters;
    assert_eq!(f.run(100, false), Err(Error::Overflow));
    assert_eq!(f.counters, original);
    // Largest product that fits, and one past it.
    f.offer.unit_price = u64::MAX / 3;
    f.offer.stock = None;
    f.offer.per_account_limit = None;
    f.quote.quantity = 3;
    assert_eq!(f.run(100, false).unwrap().0, u64::MAX);
    f.quote.quantity = 4;
    assert_eq!(f.run(100, false), Err(Error::Overflow));
    f.quote.quantity = 1;
    f.counters.sold = u64::MAX;
    assert_eq!(f.run(100, false), Err(Error::Overflow));
}

#[test]
fn split_conserves_u64_max_and_rounds_down() {
    let (creator, store) = split_payment(u64::MAX, 3000).unwrap();
    assert_eq!(creator as u128, (u64::MAX as u128) * 3000 / 10000);
    assert_eq!(creator.checked_add(store), Some(u64::MAX));
    assert_eq!(split_payment(3, 3000), Ok((0, 3)));
    assert_eq!(split_payment(100, 3001), Err(Error::InvalidTerms));
}

#[test]
fn split_matches_u128_reference_at_every_edge() {
    let mut paid_values = vec![
        1u64,
        2,
        9_999,
        10_000,
        10_001,
        19_999,
        u64::MAX,
        u64::MAX - 1,
    ];
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    for _ in 0..20_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        paid_values.push(x.max(1));
        paid_values.push((x % 1_000_000_000).max(1));
    }
    for paid in paid_values {
        for bps in [0u16, 1, 9, 10, 999, 1000, 1999, 2000, 2999, 3000] {
            let expected = ((paid as u128) * (bps as u128) / 10_000) as u64;
            assert_eq!(
                split_payment(paid, bps),
                Ok((expected, paid - expected)),
                "{paid} {bps}"
            );
        }
    }
}
