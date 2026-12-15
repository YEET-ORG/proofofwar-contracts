# Dynamic commerce program

Deployed on devnet on 2026-10-19, last upgraded 2026-11-30; no mainnet deployment. See
[`deployment and live evidence`](../../../docs/COMMERCE_DEVNET_DEPLOYMENT_2026-10-19.md).
Use `ServerBun/src/commerce/payments.ts::buildCheckout` for new purchases. Tag 17
pays and grants the committed product atomically. Public receipt-only tags 3, 12
and 15 are retired and reject without charging; their numbers are not reused.
The SDK's `buildPurchase` / `buildBuySol` produce inner payment fragments for the
atomic wrapper, not independently executable transactions. Tag 6 still permits
one-time fulfillment of an already-existing valid receipt.

## Authority and ownership

Initialization verifies the canonical upgradeable-loader ProgramData and current
upgrade authority plus independent recovery consent. Config `[config]` is 186 bytes:
`POWCFG03`, registrar32, catalog publisher32, treasury32, recovery32, then pause
and revision-bound pending-handover state. Registrar authorizes account binding and earned
boxes; publisher manages catalog, currencies, creators and, together with recovery, the
immutable loot bridge registration. Treasury receives sale proceeds directly. There is no
administrator withdrawal of creator liabilities. Recovery can pause purchases,
registrar activity and publication independently, and propose replacements for
registrar/publisher/treasury/recovery. The proposed key must accept (treasury and recovery
only after 48 hours); handover never unpauses. Recovery can switch the loot bridge off and on. Initialization starts fully paused (mask 7). See
[`COMMERCE_SECURITY_CONTROLS.md`](../../../docs/COMMERCE_SECURITY_CONTROLS.md)
for exact offsets, signature requirements and incident procedure.

Binding requires both wallet and registrar signatures. Permanent indexes
`[wallet,wallet]` and `[account,account_u64_le]` enforce one wallet per account.
The registrar must authenticate the actual game account before co-signing.
Entitlements cannot be transferred or closed. They are not NFTs.

## Instruction index

All integers are little endian; listed argument sizes exclude the tag byte.

| Tag | Operation | Arguments |
| --- | --- | --- |
| 0 | Initialize (upgrade + recovery signatures) | registrar32, publisher32, treasury32, recovery32 |
| 1 | Bind account | account u64 |
| 2 | Publish offer | 109 base bytes; optional mint32; optional holder mint32, minimum u64, creator bps u16 |
| 3 | Retired public tag; rejected | SOL payment format remains internal to tag 17 |
| 4 | Define immutable item | item ID32, kind u8 |
| 5 | Define immutable product | count u8, sorted rows of ID32/kind u8/quantity u64 |
| 6 | Fulfill receipt once | none |
| 7 | Redeem resource entitlement | quantity u64, nonce32 |
| 8 | Legacy atomic SOL checkout | purchase132, nine payment accounts then fulfillment accounts |
| 9 | Configure creator | code32, identity32, beneficiary32, bps u16, revision u32, enabled u8 |
| 10 | Select persistent creator | none |
| 11 | Claim SOL commission | none |
| 12 | Retired public tag; rejected | Creator payment format remains internal to tag 17 |
| 13 | Clear creator selection | none |
| 14 | Approve/disable classic SPL mint | enabled u8 |
| 15 | Retired public tag; rejected | Token payment format remains internal to tag 17 |
| 16 | Claim token commission | none |
| 17 | Atomic payment and fulfillment | payment tag u8 (3/12/15), payment account count u8, payment arguments |
| 20 | Register loot program once (publisher + recovery signatures) | program32 |
| 21 | Consume box via authorized loot CPI | nonce32 |
| 22 | Grant selected loot reward via authorized CPI | reward ID32, quantity u64, duplicate resource ID32, quantity u64 |
| 23 | Award earned boxes | account u64, box ID32, quantity u64, global event nonce32 |
| 24 | Grant a debited gem order | account u64, product hash32, quantity u64, paid gems u64, order ID32 |
| 25 | Cancel a gem order before manual refund | same arguments as tag 24 |
| 30 | Recovery: set pause mask | mask u8, expected governance revision u64 |
| 31 | Recovery: propose role | role u8, key32, expected revision u64 |
| 32 | Proposed key: accept role (treasury/recovery after 48 h) | role u8, proposal nonce u64 |
| 33 | Recovery: cancel proposal | expected revision u64 |
| 34 | Recovery: loot bridge on/off | enabled u8, expected revision u64 |

Kinds: 0 gems, 1 gold, 2 elixir, 3 hero skin, 4 scenery skin, 5 lootbox.
Products have 1–8 unique sorted item IDs. Cosmetic quantity must be one.
Product commitment is SHA256 of `pow:commerce:product:v2\0` plus the exact
count-and-rows payload. Definitions are immutable and stored onchain.

## Pricing and receipts

Offer `[offer,id]` is 199 bytes: `POWOFR02`, ID32, revision u32,
content hash32, unit price u64, start/end i64, stock/account cap u64,
enabled u8, sold u64, payment mint32, holder mint32, minimum holding u64,
creator override u16. Zero mint means SOL/no holder gate; zero caps mean unlimited.
Creator override 65535 inherits the creator rate; zero disables commission.
Revisions increment exactly by one; sold and account usage survive updates.
The window is start-inclusive/end-exclusive. Prices are raw currency units.

Purchase132: account u64, offer ID32, revision u32, content hash32, quantity u64,
max payment u64, expiry i64, nonce32. Receipt `[receipt,wallet,nonce]` is
212 bytes: `POWRCP02`, wallet32, purchase132 (actual paid replaces max),
purchase time i64, payment mint32. Receipt/fulfillment/redemption replay keys
are permanent. Checked arithmetic preserves u64 amounts without floating point.

Only approved classic SPL mints are accepted. Token-2022, transfer fees and hooks
are unsupported. Canonical buyer/treasury ATAs and mint owners are verified;
transfer uses TransferChecked and checks the exact destination increase. ATAs must
exist before checkout. Holder gates check the buyer's current canonical ATA balance.
A holder gate proves a balance at purchase, not a long-term holding period.

## Creator accounting

Codes are normalized uppercase ASCII, 3–24 characters. SDK default is 2000 bps;
program maximum is 3000 bps. Checkout pins creator revision, beneficiary and
rate. The persistent selection must match; same-wallet creator identity or payout
self-referrals fail. This does not establish that two wallets belong to different people.
There is no buyer discount. Commissions round down; treasury gets the remainder.

Earnings `[earnings,creator,beneficiary,mint_or_zero]` segregate currencies and
payout revisions. SOL stays in the program account; tokens stay in its canonical
ATA. Only the beneficiary can claim recorded earned-minus-claimed amounts.
Payout changes require both publisher authorization and the immutable creator
identity's signature; pass that identity as the optional fifth configuration
account. They affect future purchases; old buckets retain their beneficiary.
Creator identity cannot change. Rate/enabled changes require publisher authority.

## Inventory and delivery

Inventory `[inventory,account,item]` is 89 bytes: `POWINV01`, wallet32,
account u64, item32, kind u8, balance u64. Fulfillment validates receipt and
immutable product, then writes `[fulfilled,receipt]` once. Atomic checkout rejects
an already-owned cosmetic and rolls back payment; duplicate conversion applies
to loot rewards, not ordinary cosmetic purchases.

Resource redemption decreases the entitlement and creates a permanent 129-byte
`POWRDM01` record at `[redemption,wallet,nonce]`: wallet32, account u64, item32,
kind u8, amount u64, nonce32, time i64. The game ledger must credit that verified
record exactly once, atomically with recording its PDA as processed. The authenticated
confirmation endpoint and database transaction are now implemented locally; see
`docs/COMMERCE_INTEGRATION.md`. The database change is not published, and the
unattended reconciliation worker remains pending. Individual redemptions are
capped at signed-i32 maximum to fit the game ledger. Gameplay resources remain
offchain. Gem-funded orders use tag 24 and a separate `POWGEM01` receipt rather
than the SOL/SPL payment instructions. The configured registrar attests the database
debit; the contract does not independently verify that off-chain deduction.
Accounts are config, account binding, registrar signer/payer, gem receipt,
product, fulfillment marker, System Program, then each product inventory account.
Receipt `[gem_receipt,orderID]` has 128 bytes: tag8, wallet32, account u64,
product hash32, quantity u64, paid gems u64, order ID32. Creation and inventory
grants are atomic; replay cannot grant again. Products that contain gems are refused (7202). No creator commission is generated.
The database outbox, finalized receipt verification and opt-in delivery worker
exist. Player checkout and authenticated admin recovery wiring remain pending.

Manual cancellation uses tag 25 with accounts config, account binding, registrar
signer/payer, receipt, System Program. It creates a `POWGCN01` record at the same
PDA as a grant, with the same 128-byte layout. Cancellation creates no inventory.
Whichever transaction creates that PDA first wins permanently: cancellation cannot
overwrite delivery, and delivery cannot overwrite cancellation. Fulfillment rejects
cancellation records. Only a matching finalized cancellation may authorize the
service's database refund; the automatic worker never cancels or refunds.

Loot grants require the `[commerce_authority]` signer derived under the one
registered loot program. Box locks `[box_lock,wallet,nonce]` are consumed and
settled once. Registrar-only earned awards have globally unique permanent event
nonces; they can grant boxes only, not arbitrary cosmetics or resources.

## Logs and explorer names

Every instruction first logs `Instruction: <Name>`, also when it is then rejected. Purchases, deliveries,
redemptions, loot boxes, gem orders, creator selections and creator claims add plain sentences, for example:

```
Instruction: BuyWithCreator
Account 7, wallet:
<wallet>
Bought 1x offer:
<offer address>
Paid 1.99 of token:
<mint>
Creator YEET earned 0.398
Account 7 received 500 gems, has 500
Buy successful
```

The program knows the game account number, wallet, creator code, item kinds and amounts. Player names and
item titles are not on chain, so they are not logged. Only trust lines between `Program <this program id>
invoke` and `success`: another program can print the same words, and a failed transaction keeps its logs.
Receipts and balances are the proof; nothing may read these logs as data. Texts live in `src/names.rs` and at each call of `say!` (`pow_kit/src/log.rs`); each
byte costs rent, and a purchase uses 6,000 to 12,000 more compute units for them.

Explorers that read Codama IDLs show names, accounts and arguments from
`ServerBun/src/solana/idl/pow-commerce.codama.json` once the upgrade authority uploads it
(about 3 KB compressed, roughly 0.02 SOL of refundable rent). After changing an instruction run
`bun run scripts/build-commerce-idl.ts` in `ServerBun`; `src/commerce/idl.test.ts` compares it with the
dispatcher, the log names and the server's builders. Upload only together with the matching program:

```sh
npx @solana-program/program-metadata@latest write idl <program-id> src/solana/idl/pow-commerce.codama.json
```

## Build and verification

Toolchain (updated 2026-12-01, same binaries as before): Agave CLI 4.4.2 (`cargo-build-sbf` 4.6.0),
platform-tools v1.58, host Rust 1.100, Mollusk 0.18. The build targets SBPF v3 (`cargo-build-sbf`'s default; deployment of v3
is active on devnet and mainnet, and SIMD-0500 will retire v0-v2 deployment). The v3 ELF is
46,792 bytes (on devnet since 2026-11-30), about 4,000 of them for the logs below. Deploy it with an exact `--max-len` (see
`docs/COMMERCE_MAINNET_KEYS_AND_RENT.md`); grow later with `solana program extend`.

Program rent is paid per byte, so the code is written for size. Shared account checks, CPI and the
entrypoint live in `../pow_kit` and stay out of line; the program has no allocator and no `std`; and
the crate is `cdylib` only, because adding `lib` disables link-time optimization.

To compare a new build with an older one, put the older `pow_commerce.so` and `pow_lootbox.so` in a
folder and set `POW_BASELINE_DIR` (and `POW_DIFF_ROUNDS`) when running the harness below. Every
instruction is mutated and run on both; see `ranked_harness/tests/differential/mod.rs`.

```sh
NO_DNA=1 cargo build-sbf --tools-version v1.58
cd ../ranked_harness
NO_DNA=1 RUST_LOG=error cargo test --test commerce_binding --test commerce_checkout
```

Offline source replacement can use an ignored local vendor directory and explicit
Cargo config. No vendor directory is required by the committed manifest.
The default harness uses a VRF stub. Its optional `real-vrf` feature now exercises
the compiled pinned provider's proof verification, fees and scoped callback CPI.
It does not prove hosted oracle delivery or deployed-program equivalence.
See `../pow_lootbox/README.md` for remaining release gates.

Remaining integration: AdminWeb publishing,
live resource reconciliation validation, gem checkout/admin recovery wiring, Unity wiring and real VRF
end-to-end validation.
