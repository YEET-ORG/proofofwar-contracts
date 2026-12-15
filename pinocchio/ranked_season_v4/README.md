# ranked_season_v4

Ranked seasons: entry, battles on the MagicBlock Ephemeral Rollup, ranking, replay publication and
payouts. A hand-maintained fork of `ranked_season_v3` at `5a735d947`, rewritten on 2026-11-30 to make
the binary small. Nothing here is generated: do not regenerate it from Anchor source. `PORTING.md` and
`anvil-manifest.json` are kept as the history of the v3 port and do not describe this source.

The rewrite changed no discriminator, account list, argument, account layout, event, error code or
check. The IDL in `ServerBun/src/solana/idl/` still applies.

## Where things are

| | |
|---|---|
| `src/lib.rs` | Constants, the routing table and the checks each instruction makes first (`Rules`) |
| `src/router.rs` | Runs those checks |
| `src/state.rs` | Account layouts, read in place; `check` validates tags, lengths, enums and booleans |
| `src/helpers.rs` | PDAs, account creation, SPL Token calls, sessions, Ed25519 introspection |
| `src/economy.rs` | All money and score arithmetic (mirrored in `ServerBun/src/ranked/v4-economy.ts`) |
| `src/instructions/` | Handlers by topic |
| `../pow_kit` | Entrypoint, error type, CPI and PDA helpers shared with the commerce programs |
| `../ranked_v4_harness` | SVM tests (Mollusk) |

## Build

Agave CLI 4.4.2, platform-tools v1.58. Building and testing need WSL or Linux.

```sh
NO_DNA=1 cargo build-sbf --tools-version v1.58             # SBPF v3, the default, on devnet since 2026-11-30
NO_DNA=1 cargo build-sbf --tools-version v1.58 --arch v0   # SBPF v0
```

| Build | Bytes | Rent |
|---|---|---|
| Before the rewrite, v3 | 250,608 | 1.2740 SOL |
| **v3** | **55,296** | **0.2818 SOL** |
| v0 | 58,232 | 0.2967 SOL |

The program also runs on the Ephemeral Rollup, which executes SBPF v3: `ServerBun/scripts/ranked-v4-devnet-e2e.ts`
passed full seasons on the v3 devnet deployment on 2026-11-30 (1796040359, and 1796055533 on the current build). Both builds pass the same tests.

The program builds its own ID, its global PDA, the global bump and its ProgramData address into `src/lib.rs`.
The source builds the mainnet ID, `PowSE4kh3cHeQEdmoLZYQMBg1Qn1R9VdkCuU55xRank`. To build for another address (the devnet
copy is `B8mxY2r6RKqGJchdyBrncAzWDfAGPdYngUAB324Rhe7g`), patch a copy of the crate:
`bun run scripts/set-ranked-program-id.ts <id> --file <copy>/src/lib.rs --write` (from `ServerBun/`). It also updates the
ID test in `src/tests.rs`; the harness pins the ID in `ranked_v4_harness/tests/common/mod.rs` and the IDL address.

Deploy with an exact `--max-len` and grow later with `solana program extend`; see
`docs/COMMERCE_MAINNET_KEYS_AND_RENT.md`.

## Keep it small

Program rent is paid per byte.

- `crate-type` stays `["cdylib"]`: adding `lib` silently turns link-time optimization off.
- No allocator and no `std`. Accounts are read and written in place, never copied into structs.
- Shared checks exist once and stay out of line (`#[inline(never)]`).
- Overflow checks stay on.
- An instruction takes at most 64 accounts.

## Test

```sh
NO_DNA=1 cargo test --lib
cd ../ranked_v4_harness
NO_DNA=1 RUST_LOG=off cargo test
```

To compare a new build with an older one, put the older `ranked_season_v4.so` in a folder and set
`POW_BASELINE_DIR` (and `POW_DIFF_ROUNDS`). Every instruction the tests run is then mutated and run on
both; see `ranked_v4_harness/tests/common/differential.rs`.

## Differences from the build before the rewrite

Success and failure are the same apart from these:

- Lamports sent beforehand to the address of a new vault, delegation buffer or returning account no
  longer block its creation.
- An instruction that breaks several rules may report a different one of them.
- `claim` and `sweep_expired_player` also check that the season belongs to the one global config, as the
  other instructions always did.
- The bump stored in the global config is no longer read: its address is a constant.
