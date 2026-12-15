# Separate on-chain lootbox program

Deployed on devnet on 2026-10-19; see
[`deployment and live evidence`](../../../docs/COMMERCE_DEVNET_DEPLOYMENT_2026-10-19.md).
Commerce owns nontransferable box inventory and reward
entitlements; this program owns immutable public weighted tables and opening state.

Initialization requires the canonical ProgramData upgrade authority and independent
recovery consent. Its 186-byte `POWCFG03` config contains publisher32, commerce
program32, VRF queue32, recovery32 plus scoped pause and pending-handover state.
It starts fully paused (mask 5). Recovery may replace publisher/recovery with
two-step acceptance; the commerce program and VRF queue remain immutable.
New openings and publication can pause independently; callback, proof recovery
and deterministic settlement remain available. See
[`COMMERCE_SECURITY_CONTROLS.md`](../../../docs/COMMERCE_SECURITY_CONTROLS.md). The commerce publisher and recovery must register
this program once with commerce tag 20 before opening boxes. Commerce recovery can stop and resume all
openings and settlements with commerce tag 34; opened boxes keep their draw.

Every instruction first logs `Instruction: <Name>`, also when it is then rejected. Tables log their weights,
and an opening can be followed from its logs:

```
Instruction: OpenBox
Draw requested, opening:
<opening address>

Instruction: RecordDraw
Draw recorded, randomness:
<the 32 bytes in base58>

Instruction: SettleBox
Drew 61 of 100
Won reward 2, chance 30 of 100
Account 7 received 1 hero skin, has 1
Open successful
```

The "Account ..." lines come from commerce. The reward number is the row in the published table and the
draw follows from the randomness (below), so anyone can recompute the result. The same limits apply as in
[`pow_commerce`](../pow_commerce/README.md): logs are a convenience, accounts are the proof. The logs add
1,800 compute units to the provider's callback and up to 8,400 to the others. The explorer description is
`ServerBun/src/solana/idl/pow-lootbox.codama.json`, built, tested and uploaded like the commerce one.

The ELF is 40,448 bytes (SBPF v3, `pow_lootbox` v2). Proofs are checked in `src/vrf.rs`, which uses
the curve25519 syscalls; its unit tests compare every decision with the pinned upstream
`solana-vrf-api` verifier, now only a dev-dependency (`cargo test`, about four minutes).

| Tag | Operation | Arguments after tag |
| --- | --- | --- |
| 0 | Initialize (upgrade + recovery signatures) | publisher32, commerce program32, VRF queue32, recovery32 |
| 1 | Publish table | box ID32, revision u32, hero_pity u16, epic_pity u16, count u8 (1–16), compact 23-byte item-indexed rows (`tier u8, weight u32, reward_idx u8, amount u64, fallback_idx u8, fallback_amount u64`) |
| 2 | Open | nonce32 (creates/locks `[pity, wallet, boxID]` so only 1 unsettled opening exists per `(wallet, boxID)`) |
| 3 | Verified-provider callback | randomness32, nonce32 |
| 4 | Permissionless settlement | none (applies dual hard pity + smart unowned-hero pity, grants unowned unique cosmetics via `pow_commerce`, settles resources/duplicates for instant zero-popup server delivery, clears pity lock, closes `opening` and refunds rent to `wallet`) |
| 5 | Original-proof recovery after expiry | output32, base commitment32, hash commitment32, response32 |
| 6 | Read-only original-proof verification | same proof payload as tag 5; readonly opening; no delay or state change |
| 7 | Abandon stuck opening (24h escape hatch) | none (signed by `wallet` or `recovery` when `state == 0` after 24h; clears `pity.active_opening` and closes `opening` refunding rent to `wallet`, with no box refund or pity gain) |
| 30 | Recovery: set pause | mask u8 (bits 1/4 only), expected revision u64 |
| 31 | Recovery: propose role | role u8 (2/4 only), key32, expected revision u64 |
| 32 | Proposed key: accept role (recovery after 48 h) | role u8, proposal nonce u64 |
| 33 | Recovery: cancel proposal | expected revision u64 |

Table `[table,hash]` stores `POWTBL03` plus a palette-compressed payload: `boxID32`, `revision u32`,
`hero_pity u16`, `epic_pity u16`, `item_count u8` (`1–26`), `item_count * (item_id32 + item_kind u8)`,
`row_count u8` (`1–16`), and `row_count * 23`-byte compact rows (`tier u8`, `weight u32`, `reward_idx u8`,
`quantity u64`, `fallback_idx u8`, `fallback_quantity u64`). The hash is SHA256(`pow:loot:table:v3\0` + payload).
`[box,boxID]` stores `POWACT01` (active hash and revision).
Pity `[pity,wallet,boxID]` stores `POWPTY02` (`48` bytes — `wallet` and `boxID` are cryptographically bound
in the PDA seeds): `spins_since_hero u16`, `spins_since_epic u16`, `total_spins u32`, `active_opening32`.
Tables never change; new openings pin the current active table. Existing openings keep their original table
after catalog updates.

Opening `[opening,wallet,nonce]` is 273 bytes (`POWOPN02`): `wallet32`, `nonce32`,
`table address32`, `commerce lock32`, `state u8`, `randomness32`, `original request input32`,
`oracle verification key32`, `request time i64`, `oracle-registration address32`. States are `0` requested,
`1` randomness recorded (and closed on settlement, refunding its rent to `wallet`; replay remains permanently
blocked by `pow_commerce`'s `box_lock` PDA). Open atomically consumes one box, locks `pity.active_opening`,
and requests randomness. No cancellation, refund or reroll instruction exists.

The provider is MagicBlock `Vrf1RNUjXmQGjmQrQLvJHs9SNkvDJEsRVFPkfSQUwGz`.
The adapter uses scoped-request tag 10 with the provider's eight-byte instruction
header (tag plus seven padding bytes), and requires the callback signer
`[identity,loot_program]` derived under that provider. The callback only records
randomness; permissionless settlement computes the weighted result (restricted to `tier == 3` Hero rows
when `pity_threshold > 0 && spins_since_hero + 1 >= pity_threshold`), updates `pity`, grants unowned unique
cosmetics via `pow_commerce` (`tag 22`), settles resources (`0–2`) and duplicate cosmetic fallbacks directly
with structured logs for instant server delivery without double-crediting `pow_commerce` inventory, and
closes `opening` to refund rent back to `wallet`. Selection uses
SHA256(`pow:loot:draw:v1` + randomness + counter_u32_le), its first u64 LE,
and rejection sampling to avoid modulo bias (at most 32 deterministic candidates).

Opening also requires the oracle identity and its canonical provider-owned
registration. The exact original request/input is verified from queue data after
CPI. Normal callbacks include that registration and check its pinned key.
After 128 seconds, tag 5 independently verifies the original proof using the
pinned upstream API, records the same SHA256(output), and enables normal settlement.
Tag 6 verifies the same proof without changing any state, allowing retention before
expiry. It cannot bypass recovery's delay or grant rewards. The optional backend
collector uses only public reads and simulation, and is disabled by default.
No new randomness request is issued. Recovery needs no queue or registration
account and cannot replace a recorded/settled result. See
`docs/LOOTBOX_RECOVERY_DESIGN.md` for the ABI and liveness requirements.

The authenticated backend now provides finalized opening status plus unsigned,
simulated recovery and settlement preparation. It accepts original proof bytes
or retrieves them from bounded finalized transaction history / an optional
durable archive, and simulates before returning an unsigned transaction.
Configure `LOOTBOX_PROGRAM_ID` alongside commerce
only after approved deployment. See `docs/COMMERCE_INTEGRATION.md` for the HTTP
flow. There is no hosted oracle proof-download endpoint integration.

## Validation and release gates

Build with `cargo build-sbf --tools-version v1.58 -- --locked`. The first build
fetches the pinned upstream verifier; later builds can use Cargo's offline cache.
The old commerce-only vendor configuration does not contain this new dependency.
The commerce harness loads
both SBF programs and tests consumption, callback authority/nonce/replay checks,
wrong reward rejection, retry, single settlement and duplicate conversion.
By default the provider is `../vrf_test_stub`: it checks wire shape but supplies
only a synthetic callback boundary. The optional `real-vrf` feature now loads the
actual provider built from pinned commit `4c6c97d150ba0740b7a8f12382654983081db0e0`.
It verifies a Ristretto proof and exercises the real callback, fees and purge path
locally. See `docs/LOOTBOX_VRF_REVIEW_2026-10-19.md` for reproduction and limits.

Before release, pin the provider source/ABI to the deployed cluster version,
validate hosted oracle delivery and deployed-program equivalence to that source.
Local real-provider proof/callback and post-purge original-proof recovery tests
pass. The actual devnet bytecode downloaded on 2026-10-19 also passed these local
tests, and a real failed-transaction proof passes recovery verification. The
initial toolchain mismatch is resolved: the clean pinned source rebuilt directly
in WSL with Agave 3.1.13/platform-tools v1.52 matches devnet code exactly, with
only unused zero padding. Reproduce with `Onchain/scripts/reproduce-lootbox-vrf-wsl.sh`.
The remaining availability dependency is obtaining an original proof
that was never published or retained; history/archive lookup cannot create one.
No automatic reroll or timeout refund exists. Do not enable paid lootboxes until
hosted game-flow proof delivery/retrieval is validated. Recheck provider equivalence
after any upgrade and before release on another cluster.

Primary source inspected: https://github.com/magicblock-labs/solana-vrf
No live transactions or deployment were performed.
