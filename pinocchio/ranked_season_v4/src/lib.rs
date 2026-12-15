//! Ranked season v4: seasons, entries, battles and settlement.
//!
//! Ported from Anchor, so instruction discriminators, account order, account bytes, event bytes and
//! error codes follow the IDL (`ServerBun/src/solana/idl/ranked-season-v4.json`). Account and argument
//! structs are `#[repr(C, packed)]` and equal their wire bytes, so they are used in place, uncopied.
#![cfg_attr(not(test), no_std)]
#![allow(unexpected_cfgs)]
#![deny(clippy::all)]

use pinocchio::{AccountView, Address};
use pow_kit::{
    check_pda, fill, invoke, is_zero, key, now, same, sha, small_entrypoint, transfer, Fail, Res,
};

/// PowSE4kh3cHeQEdmoLZYQMBg1Qn1R9VdkCuU55xRank
pub const ID: [u8; 32] = [
    5, 215, 217, 243, 68, 32, 243, 144, 9, 5, 129, 114, 98, 144, 113, 77, 70, 11, 179, 173,
    109, 66, 134, 93, 172, 224, 148, 122, 230, 245, 167, 49,
];
pub const PROGRAM: Address = Address::new_from_array(ID);
/// The `GlobalConfig` address: `["global"]` at bump `GLOBAL_BUMP`.
pub const GLOBAL: [u8; 32] = [
    199, 216, 164, 165, 70, 235, 249, 34, 173, 183, 17, 239, 97, 151, 131, 235, 149, 196, 93, 136,
    33, 160, 172, 14, 139, 47, 70, 219, 50, 72, 47, 41,
];
pub const GLOBAL_BUMP: u8 = 255;
/// This program's ProgramData account: `[ID]` under the upgradeable loader.
pub const PROGRAM_DATA: [u8; 32] = [
    217, 240, 221, 119, 143, 38, 28, 144, 71, 23, 89, 146, 49, 72, 247, 82, 196, 186, 253, 172,
    104, 141, 68, 84, 21, 0, 123, 77, 156, 192, 46, 80,
];
pub const SYSTEM: Address = Address::new_from_array([0; 32]);
/// TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA
pub const SPL_TOKEN: Address = Address::new_from_array([
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
]);
/// BPFLoaderUpgradeab1e11111111111111111111111
pub const BPF_LOADER_UPGRADEABLE: Address = Address::new_from_array([
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22,
    193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
]);
/// DELeGGvXpWV2fqJUhqcF5ZSYMS4JTLjteaAMARRSaeSh
pub const DELEGATION: Address = Address::new_from_array([
    181, 183, 0, 225, 242, 87, 58, 192, 204, 6, 34, 1, 52, 74, 207, 151, 184, 53, 6, 235, 140, 229,
    25, 152, 204, 98, 126, 24, 147, 128, 167, 62,
]);
/// Magic11111111111111111111111111111111111111
pub const MAGIC: Address = Address::new_from_array([
    5, 69, 180, 36, 176, 218, 112, 149, 236, 185, 214, 222, 195, 119, 215, 40, 145, 182, 231, 142,
    146, 234, 18, 214, 223, 187, 58, 64, 0, 0, 0, 0,
]);
/// MagicContext1111111111111111111111111111111
pub const MAGIC_CONTEXT: Address = Address::new_from_array([
    5, 69, 180, 36, 196, 165, 40, 191, 95, 180, 3, 47, 68, 82, 130, 142, 187, 56, 171, 193, 210,
    220, 151, 247, 63, 139, 148, 84, 128, 0, 0, 0,
]);
/// KeyspM2ssCJbqUhQ4k7sveSiY4WjnYsrXkC8oDbwde5
pub const SESSION_KEYS: Address = Address::new_from_array([
    4, 199, 102, 62, 122, 205, 171, 45, 147, 4, 60, 163, 78, 136, 108, 183, 60, 169, 145, 142, 174,
    255, 137, 190, 131, 177, 160, 119, 240, 149, 183, 134,
]);
/// Sysvar1nstructions1111111111111111111111111
pub const INSTRUCTIONS_SYSVAR: Address = Address::new_from_array([
    6, 167, 213, 23, 24, 123, 209, 102, 53, 218, 212, 4, 85, 253, 194, 192, 193, 36, 198, 143, 33,
    86, 117, 165, 219, 186, 203, 95, 8, 0, 0, 0,
]);
/// Ed25519SigVerify111111111111111111111111111
pub const ED25519: Address = Address::new_from_array([
    3, 125, 70, 214, 124, 147, 251, 190, 18, 249, 66, 143, 131, 141, 64, 255, 5, 112, 116, 73, 39,
    244, 138, 100, 252, 202, 112, 68, 128, 0, 0, 0,
]);

const SEASON_SEED: &[u8] = b"season";
const RUNTIME_SEED: &[u8] = b"runtime";
const VAULT_AUTHORITY_SEED: &[u8] = b"vault_authority";
const SEASON_VAULT_SEED: &[u8] = b"season_vault";
const PLAYER_SEED: &[u8] = b"player";
const REPLAY_LOG_SEED: &[u8] = b"replay_log";

const BATTLE_DOMAIN: &[u8] = b"YEET_RANKED_BATTLE_V4";
const ENTRY_DOMAIN: &[u8] = b"YEET_RANKED_ENTRY_V4";
const DEFENSE_DOMAIN: &[u8] = b"YEET_RANKED_DEFENSE_V4";

const BPS_DENOMINATOR: u16 = 10_000;
const MATCHMAKING_TOLERANCE_BPS: u64 = 1_500;
const MAX_ATTESTATION_LIFETIME_SECONDS: i64 = 5 * 60;
const MAX_CLOCK_SKEW_SECONDS: i64 = 30;
/// Reservation length and defender combat-lock length (3-minute battle plus margin).
const RESERVATION_SECONDS: i64 = 5 * 60;

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct InitializeGlobalArgs {
    pub season_admin: [u8; 32],
    pub treasury_authority: [u8; 32],
    pub battle_signer: [u8; 32],
    pub approved_validator: [u8; 32],
}

/// `create_season` arguments (v4), after the season id; `config_hash` is
/// `sha256(args || season_id_le)`.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct CreateSeasonArgsV4 {
    pub team_treasury: [u8; 32],
    pub economy: economy::EconomyConfig,
    pub min_players: u32,
    pub max_players: u32,
    pub registration_start: i64,
    pub registration_end: i64,
    pub gameplay_start: i64,
    pub gameplay_end: i64,
}

/// Server-signed entry voucher. The battle signer signs `ENTRY_DOMAIN || program id || ticket` in an
/// ed25519 instruction placed directly before `enter_season`.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct EntryTicket {
    pub season_id: u64,
    pub wallet: [u8; 32],
    pub base_strength_score: u64,
    /// The player's initial committed defense layout (`PlayerSeason::defense_layout_hash`).
    pub defense_layout_hash: [u8; 32],
    pub expires_at: i64,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct BattleAttestation {
    pub season_id: u64,
    pub config_hash: [u8; 32],
    pub battle_id: u64,
    pub reservation_id: u64,
    pub attacker: [u8; 32],
    pub defender: [u8; 32],
    pub session_signer: [u8; 32],
    /// The layout the battle was fought on; must equal the defender's committed
    /// `defense_layout_hash` (spec §6.3) and is folded into the attacker's `battle_chain`.
    pub defender_layout_hash: [u8; 32],
    pub army_hash: [u8; 32],
    pub replay_hash: [u8; 32],
    pub stars: u8,
    pub destruction_bps: u16,
    pub army_deployed_bps: u16,
    pub started_at: i64,
    pub completed_at: i64,
    pub expires_at: i64,
    pub nonce: u64,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum SeasonState {
    Draft = 0,
    Registration = 1,
    Active = 2,
    Ending = 3,
    Claimable = 4,
    Closed = 5,
}

pub mod economy;

mod errors;
mod events;
mod helpers;
mod instructions;
mod router;
mod state;

#[cfg(test)]
mod tests;

pub use errors::*;
pub use events::*;
use helpers::*;
use instructions::*;
use router::{routes, Rules};
use state::*;

// The largest instruction, `mark_unqualified`, uses 19 accounts. More are allowed and ignored.
small_entrypoint!(process_instruction, 64);

pub fn process_instruction(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> Res {
    if !same(program_id.as_array(), &ID) {
        return Err(Fail::IncorrectProgramId);
    }
    let Some((discriminator, data)) = data.split_first_chunk::<8>() else {
        return Err(Fail::InvalidInstructionData);
    };
    route(u64::from_le_bytes(*discriminator), accounts, data)
}

const ADMIN: Rules = Rules::new(2).signer(1).writable(&[0]).program(&[0]);
const GLOBAL_ADMIN: Rules = ADMIN.global(0);
const SEASON_STEP: Rules = Rules::new(4)
    .signer(3)
    .writable(&[1, 2])
    .program(&[0, 1, 2])
    .global(0)
    .season(1)
    .runtime(2)
    .data(8);
const SETTLEMENT: Rules = Rules::new(3)
    .signer(2)
    .writable(&[1])
    .program(&[0, 1])
    .global(0)
    .season(1)
    .data(8);
const PUBLISHER: Rules = Rules::new(4)
    .signer(3)
    .writable(&[1])
    .program(&[0, 1])
    .global(0);
const DELEGATE: Rules = Rules::new(10)
    .signer(0)
    .writable(&[0, 3, 4, 5, 6])
    .program(&[1, 2])
    .system(9)
    .global(1)
    .season(2)
    .data(8);
const COMMIT: Rules = Rules::new(5)
    .signer(0)
    .writable(&[0, 2, 4])
    .program(&[1, 2]);
const ATTACK: Rules = Rules::new(5)
    .signer(4)
    .writable(&[1, 2, 4])
    .program(&[0, 1, 2]);

// discriminator (`sha256("global:<name>")[..8]`) => handler, checks made before it runs (`Rules`).
routes! {
    [47, 225, 15, 112, 86, 51, 190, 231] => initialize_global,
        Rules::new(5).signer(0).writable(&[0, 2]).token(&[3]).system(4).global(2).data(128);
    [63, 32, 154, 2, 56, 103, 79, 45] => set_pause, GLOBAL_ADMIN.data(1);
    [36, 57, 62, 157, 55, 60, 5, 43] => set_approved_validator, GLOBAL_ADMIN.data(32);
    [38, 209, 204, 130, 75, 167, 203, 3] => set_battle_signer, GLOBAL_ADMIN.data(32);
    [19, 68, 24, 10, 226, 208, 171, 172] => set_season_admin, GLOBAL_ADMIN.data(32);
    [131, 244, 37, 32, 108, 28, 31, 8] => set_treasury_authority, GLOBAL_ADMIN.data(32);
    [131, 99, 2, 44, 161, 132, 104, 163] => set_skr_mint,
        Rules::new(3).signer(1).writable(&[0]).program(&[0]).token(&[2]).global(0).data(0);
    [38, 108, 29, 127, 60, 126, 101, 3] => create_season,
        Rules::new(10).signer(1).writable(&[1, 2, 3, 7]).program(&[0]).token(&[6])
            .token_program(8).system(9).global(0).data(8 + 187);
    [180, 105, 150, 254, 33, 253, 126, 51] => open_registration, SEASON_STEP;
    [159, 146, 3, 139, 150, 241, 29, 8] => enter_season,
        Rules::new(12).signer(2).writable(&[1, 2, 3, 5, 6, 11]).program(&[0, 1]).token(&[4, 5, 6])
            .system(8).token_program(9).global(0).season(1).data(8 + 88);
    [147, 185, 111, 149, 82, 245, 49, 165] => rebuy,
        Rules::new(9).signer(3).writable(&[1, 2, 4, 5, 6]).program(&[0, 1, 2])
            .token(&[4, 5, 6, 7]).token_program(8).global(0).season(1).data(8);
    [152, 173, 197, 144, 221, 79, 236, 62] => start_season, SEASON_STEP;
    [113, 63, 98, 208, 115, 163, 238, 141] => cancel_underfunded_season, SEASON_STEP;
    [168, 65, 71, 88, 177, 73, 153, 170] => set_season_treasury,
        Rules::new(5).signer(2).writable(&[1]).program(&[0, 1]).token(&[3, 4]).global(0).season(1).data(8);
    [127, 21, 33, 46, 11, 219, 18, 197] => emergency_cancel_season, SEASON_STEP;
    [42, 74, 220, 42, 238, 242, 242, 104] => begin_ending, SETTLEMENT;
    [151, 71, 36, 165, 219, 123, 74, 209] => rank_players, SETTLEMENT.data(8 + 4);
    [176, 129, 77, 237, 34, 136, 244, 109] => reset_ranking, SETTLEMENT;
    [208, 177, 206, 73, 79, 74, 18, 190] => mark_unqualified, SETTLEMENT;
    [45, 155, 203, 79, 254, 137, 158, 7] => publish_replay_chunk, PUBLISHER;
    [57, 112, 240, 28, 25, 52, 142, 113] => rewind_replay_log, PUBLISHER.data(8);
    [87, 117, 93, 194, 50, 85, 27, 33] => mark_claimable,
        Rules::new(8).signer(1).writable(&[2, 3, 6]).program(&[0, 2]).token(&[3, 5, 6])
            .token_program(7).global(0).season(2).data(8);
    [62, 198, 214, 193, 213, 159, 108, 210] => claim,
        Rules::new(9).signer(2).writable(&[0, 1, 2, 4, 6, 8]).program(&[0, 1]).token(&[3, 4, 6])
            .token_program(7).season(0).data(8);
    [195, 152, 148, 156, 12, 156, 156, 130] => sweep_expired_player,
        Rules::new(10).signer(2).writable(&[0, 1, 4, 6, 8, 9]).program(&[0, 1]).token(&[3, 4, 6])
            .token_program(7).season(0).data(8);
    [162, 198, 31, 37, 77, 0, 199, 152] => close_season,
        Rules::new(9).signer(1).writable(&[1, 2, 3, 4, 7]).program(&[0, 2, 3]).token(&[4, 6, 7])
            .token_program(8).global(0).season(2).runtime(3).data(8);
    [34, 105, 105, 140, 2, 20, 32, 239] => close_player_season,
        Rules::new(5).signer(3).writable(&[1, 2, 4]).program(&[0, 1]).season(0).data(8);
    [235, 159, 245, 102, 161, 199, 254, 89] => delegate_player, DELEGATE;
    [109, 141, 105, 139, 4, 55, 131, 140] => delegate_season_runtime, DELEGATE.runtime(6);
    [0, 253, 247, 253, 165, 247, 155, 46] => sync_runtime_authorities,
        Rules::new(3).signer(2).writable(&[1]).program(&[0, 1]).global(0).runtime(1).data(72);
    [51, 141, 177, 148, 13, 200, 87, 156] => set_runtime_pause, ADMIN.data(1);
    [125, 134, 134, 239, 12, 52, 100, 118] => set_runtime_battle_signer, ADMIN.data(32);
    [132, 127, 141, 44, 207, 217, 157, 29] => reserve_attack, ATTACK.data(8 + 32 + 32);
    [176, 105, 197, 80, 34, 167, 231, 41] => complete_battle, ATTACK.count(6).data(285);
    [10, 138, 72, 115, 215, 44, 36, 21] => clear_expired_reservation,
        Rules::new(5).signer(4).writable(&[1, 4]).program(&[0, 1]).data(0);
    [100, 216, 205, 63, 105, 13, 141, 196] => set_defense_layout,
        Rules::new(5).signer(3).writable(&[1, 3]).program(&[0, 1]).data(32);
    [82, 146, 33, 109, 213, 15, 110, 113] => checkpoint_player, COMMIT.data(0);
    [107, 76, 176, 95, 152, 184, 182, 76] => commit_and_undelegate_player,
        Rules::new(6).signer(2).writable(&[0, 2, 4]).program(&[0, 5]).data(0);
    [171, 78, 140, 55, 161, 112, 250, 119] => commit_and_undelegate_player_admin,
        COMMIT.runtime(1).data(8);
    [101, 67, 215, 137, 25, 245, 112, 87] => commit_and_undelegate_runtime,
        Rules::new(4).signer(1).writable(&[0, 1, 3]).program(&[0]).data(0);
    // The delegation program's callback (`EXTERNAL_UNDELEGATE_DISCRIMINATOR`): it returns a committed
    // account with this discriminator, so without this arm nothing could be undelegated.
    [196, 28, 41, 206, 48, 37, 51, 167] => process_undelegation,
        Rules::new(4).signer(1).writable(&[0, 2]).system(3);
}
