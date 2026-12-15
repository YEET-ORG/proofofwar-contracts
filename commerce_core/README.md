# Commerce policy core

Dependency-free `no_std` Rust policy for the new commerce program. This is not a
deployable Solana program and does not move funds or persist receipts yet.

`prepare_purchase` validates signed purchase terms and returns the exact payment
and new counters without mutating inputs. Availability uses `[start, end)` and
quote expiry is exclusive. Counters must remain shared across offer revisions.

The future Pinocchio adapter must enforce:

- Program-owned, correctly derived account and wallet binding PDAs in both
  directions. Creating bindings requires the wallet signer and authenticated game
  account authorization; neither PDA can be reassigned or closed for reuse.
- Authenticated offer, item/product revision, payment asset and creator policy
  accounts; enabled currencies/creators, token holder eligibility and inventory.
- Buyer signature and buyer+nonce receipt uniqueness, using actual account state.
  The `receipt_exists` argument is not proof on its own.
- Atomic exact payment, protected creator accrual, durable receipt and item grants.
- Canonical mint/program/vault accounts, balance deltas, and no unsupported token
  extensions. Gems use the separate database payment path with no commission.
- Serialization with explicit version/discriminator, bounded account allocation
  and checked decoding. These native structs are not yet a wire ABI.

Native tests cover policy and arithmetic only. SVM tests must cover signatures,
PDA substitution, real transfers, persistence, replay and rollback before release.

Run: `NO_DNA=1 cargo test --manifest-path Onchain/commerce_core/Cargo.toml`
