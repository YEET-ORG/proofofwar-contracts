# Proof of War contracts

Source of the Solana programs behind [Proof of War](https://proofofwar.fun), published so anyone can check that the
code running on mainnet is the code in this repository (verified builds).

| Program | Mainnet address | Folder |
|---|---|---|
| Proof of War Shop | `PoWxc8zHf3EqhHQSurazeRj3DMJFbGaiP4TqaATShop` | `pinocchio/pow_commerce` (with `commerce_core`) |
| Proof of War Loot Box | `PowN8zruNzfrgWzfapEoDJ7r8p9UxSbWP13BWNZ9Box` | `pinocchio/pow_lootbox` |
| Proof of War Legion War | `PowDcGth7nCnKtLs8dpzRPp9yj4EUraHUhhenoU1War` | `pinocchio/pow_clan_war` |
| Proof of War Ranked | `PowSE4kh3cHeQEdmoLZYQMBg1Qn1R9VdkCuU55xRank` | `pinocchio/ranked_season_v4` |

`pinocchio/pow_kit` holds the shared entrypoint, account and role helpers. All programs are written with
[Pinocchio](https://github.com/anza-xyz/pinocchio).

## Verify a deployment

Install [solana-verify](https://github.com/solana-foundation/solana-verifiable-build) and Docker, then for example:

```bash
solana-verify verify-from-repo -um --program-id PowN8zruNzfrgWzfapEoDJ7r8p9UxSbWP13BWNZ9Box \
  --library-name pow_lootbox --arch v3 \
  --base-image solanafoundation/solana-verifiable-build:4.4.2 \
  --cargo-build-sbf-args="--tools-version v1.58" \
  https://github.com/YEET-ORG/proofofwar-contracts
```

Use `--library-name pow_commerce` for the shop, `pow_clan_war` for Legion War and `ranked_season_v4` for Ranked, with
that program's address. All four build from the repository root (the Cargo workspace), so leave `--mount-path` unset.

The command builds the program in the reproducible Docker image and compares its hash with the program on chain.
Verification status is also shown on Solana Explorer, Solscan and [verify.osec.io](https://verify.osec.io).

## Security

Report vulnerabilities to **security@proofofwar.fun**. Please do not open public issues for security problems.
