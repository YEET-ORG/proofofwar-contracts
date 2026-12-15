//! Event payloads: an 8-byte `sha256("event:<name>")` discriminator, then the fields in order (the
//! `#[event]` layout of the original Anchor program), logged as one `sol_log_data` entry. Events no
//! instruction emits any more stay because the IDL describes them.
#![allow(dead_code)]
use super::*;

pub trait Event {
    const DISCRIMINATOR: [u8; 8];
}

#[repr(C, packed)]
struct Logged<E> {
    discriminator: [u8; 8],
    event: E,
}

#[inline(always)]
pub fn emit<E: Event>(event: E) -> Res {
    let logged = Logged {
        discriminator: E::DISCRIMINATOR,
        event,
    };
    // SAFETY: packed, so every byte of `logged` is initialized.
    log(unsafe { core::slice::from_raw_parts((&raw const logged).cast(), size_of_val(&logged)) });
    Ok(())
}

#[inline(never)]
fn log(data: &[u8]) {
    #[cfg(target_os = "solana")]
    // SAFETY: the syscall reads one (pointer, length) pair.
    unsafe {
        pinocchio::syscalls::sol_log_data([data].as_ptr().cast(), 1)
    };
    #[cfg(not(target_os = "solana"))]
    let _ = data;
}

#[repr(C, packed)]
pub struct GlobalInitialized {
    pub upgrade_authority: [u8; 32],
    pub season_admin: [u8; 32],
    pub treasury_authority: [u8; 32],
    pub battle_signer: [u8; 32],
    pub skr_mint: [u8; 32],
}

impl Event for GlobalInitialized {
    const DISCRIMINATOR: [u8; 8] = [142, 186, 188, 168, 64, 228, 8, 20];
}

#[repr(C, packed)]
pub struct PauseChanged {
    pub paused: bool,
}

impl Event for PauseChanged {
    const DISCRIMINATOR: [u8; 8] = [238, 188, 213, 78, 134, 209, 178, 218];
}

#[repr(C, packed)]
pub struct SeasonCreated {
    pub season_id: u64,
    pub entry_amount: u64,
    pub team_fee_bps: u16,
    pub config_hash: [u8; 32],
}

impl Event for SeasonCreated {
    const DISCRIMINATOR: [u8; 8] = [69, 129, 125, 162, 208, 173, 40, 68];
}

#[repr(C, packed)]
pub struct SeasonStateChanged {
    pub season_id: u64,
    pub state: SeasonState,
}

impl Event for SeasonStateChanged {
    const DISCRIMINATOR: [u8; 8] = [132, 60, 150, 141, 98, 30, 239, 19];
}

#[repr(C, packed)]
pub struct PlayerEntered {
    pub season_id: u64,
    pub wallet: [u8; 32],
    pub entry_amount: u64,
    pub initial_health: u64,
    pub pot_contribution: u64,
}

impl Event for PlayerEntered {
    const DISCRIMINATOR: [u8; 8] = [101, 19, 105, 26, 55, 244, 15, 194];
}

#[repr(C, packed)]
pub struct SeasonClaimable {
    pub season_id: u64,
    pub claim_start: i64,
    pub claim_deadline: i64,
    pub team_fee: u64,
    pub reward_pool: u64,
}

impl Event for SeasonClaimable {
    const DISCRIMINATOR: [u8; 8] = [108, 15, 175, 75, 196, 198, 155, 159];
}

#[repr(C, packed)]
pub struct PlayerClaimed {
    pub season_id: u64,
    pub wallet: [u8; 32],
    pub amount: u64,
}

impl Event for PlayerClaimed {
    const DISCRIMINATOR: [u8; 8] = [84, 252, 177, 88, 186, 183, 100, 175];
}

#[repr(C, packed)]
pub struct PlayerSwept {
    pub season_id: u64,
    pub wallet: [u8; 32],
    pub amount: u64,
}

impl Event for PlayerSwept {
    const DISCRIMINATOR: [u8; 8] = [236, 181, 48, 150, 73, 85, 132, 189];
}

/// Emitted by `mark_claimable`. Discriminator is `sha256("event:SeasonClaimableV4")[..8]`.
/// `team_amount` is what moved to the team treasury:
/// `pool_fee + surplus_paid + (winners == 0 ? pool_net : 0) - shortfall`.
#[repr(C, packed)]
pub struct SeasonClaimableV4 {
    pub season_id: u64,
    pub claim_start: i64,
    pub claim_deadline: i64,
    pub pool_fee: u64,
    pub pool_net: u64,
    pub winners: u32,
    pub surplus_paid: u64,
    pub shortfall: u64,
    pub team_amount: u64,
}

impl Event for SeasonClaimableV4 {
    const DISCRIMINATOR: [u8; 8] = [85, 141, 51, 108, 104, 190, 159, 100];
}

#[repr(C, packed)]
pub struct PlayerDelegated {
    pub season_id: u64,
    pub wallet: [u8; 32],
}

impl Event for PlayerDelegated {
    const DISCRIMINATOR: [u8; 8] = [76, 253, 233, 41, 239, 157, 253, 224];
}

#[repr(C, packed)]
pub struct AttackReserved {
    pub season: [u8; 32],
    pub attacker: [u8; 32],
    pub defender: [u8; 32],
    pub reservation_id: u64,
    pub expires_at: i64,
}

impl Event for AttackReserved {
    const DISCRIMINATOR: [u8; 8] = [95, 14, 103, 197, 56, 12, 57, 177];
}

#[repr(C, packed)]
pub struct BattleCompleted {
    pub season_id: u64,
    pub battle_id: u64,
    pub attacker: [u8; 32],
    pub defender: [u8; 32],
    pub stars: u8,
    pub destruction_bps: u16,
    pub stolen: u64,
    pub replay_hash: [u8; 32],
}

impl Event for BattleCompleted {
    const DISCRIMINATOR: [u8; 8] = [166, 152, 162, 36, 109, 37, 224, 103];
}

#[repr(C, packed)]
pub struct ApprovedValidatorChanged {
    pub validator: [u8; 32],
}

impl Event for ApprovedValidatorChanged {
    const DISCRIMINATOR: [u8; 8] = [31, 22, 72, 88, 177, 30, 173, 182];
}

#[repr(C, packed)]
pub struct BattleSignerChanged {
    pub battle_signer: [u8; 32],
}

impl Event for BattleSignerChanged {
    const DISCRIMINATOR: [u8; 8] = [226, 242, 13, 199, 10, 198, 171, 195];
}

/// Emitted by `complete_battle`. Discriminator is `sha256("event:BattleCompletedV4")[..8]`.
/// Append-only: 190 bytes with the discriminator (158 before `defender_layout_hash`), so publishers
/// read every field the battle chain folds from this one event.
#[repr(C, packed)]
pub struct BattleCompletedV4 {
    pub season_id: u64,
    pub battle_id: u64,
    pub attacker: [u8; 32],
    pub defender: [u8; 32],
    pub stars: u8,
    pub destruction_bps: u16,
    pub army_deployed_bps: u16,
    pub actual_loot: u64,
    pub target_loot: u64,
    pub defended_credit: u64,
    pub shield_until: i64,
    pub eliminated: bool,
    pub replay_hash: [u8; 32],
    pub defender_layout_hash: [u8; 32],
}

impl Event for BattleCompletedV4 {
    const DISCRIMINATOR: [u8; 8] = [153, 241, 148, 105, 194, 251, 234, 190];
}

/// Emitted by `rebuy`. Discriminator is `sha256("event:Rebought")[..8]`.
#[repr(C, packed)]
pub struct Rebought {
    pub wallet: [u8; 32],
    pub nth: u8,
    pub hp: u64,
    pub pool: u64,
    pub fee: u64,
}

impl Event for Rebought {
    const DISCRIMINATOR: [u8; 8] = [164, 175, 144, 77, 124, 190, 127, 184];
}

/// Emitted by `publish_replay_chunk` when a record's last chunk lands. Discriminator is
/// `sha256("event:ReplayPublished")[..8]`.
#[repr(C, packed)]
pub struct ReplayPublished {
    pub season_id: u64,
    pub wallet: [u8; 32],
    pub battle_index: u16,
    pub replay_hash: [u8; 32],
    pub published_chain: [u8; 32],
}

impl Event for ReplayPublished {
    const DISCRIMINATOR: [u8; 8] = [45, 191, 203, 8, 246, 75, 178, 195];
}

/// Emitted by `rewind_replay_log`. Every publication of this wallet before this event is superseded:
/// a verifier replays only the records published after the last rewind. Discriminator is
/// `sha256("event:ReplayLogRewound")[..8]`.
#[repr(C, packed)]
pub struct ReplayLogRewound {
    pub season_id: u64,
    pub wallet: [u8; 32],
    pub previous_count: u16,
    pub previous_chain: [u8; 32],
}

impl Event for ReplayLogRewound {
    const DISCRIMINATOR: [u8; 8] = [160, 190, 217, 113, 237, 169, 212, 111];
}

/// Emitted by `set_defense_layout`. `by_server` is true when the battle signer committed the layout
/// itself (crank path), false for the wallet or session key with a voucher. Discriminator is
/// `sha256("event:DefenseLayoutSet")[..8]`.
#[repr(C, packed)]
pub struct DefenseLayoutSet {
    pub season_id: u64,
    pub wallet: [u8; 32],
    pub layout_hash: [u8; 32],
    pub by_server: bool,
}

impl Event for DefenseLayoutSet {
    const DISCRIMINATOR: [u8; 8] = [226, 8, 127, 208, 175, 188, 135, 218];
}

/// Emitted by `close_season`. `dust_swept` is any leftover SKR tokens moved from the season vault
/// to `team_treasury` before closing the vault and runtime accounts. Discriminator is
/// `sha256("event:SeasonClosed")[..8]`.
#[repr(C, packed)]
pub struct SeasonClosed {
    pub season_id: u64,
    pub dust_swept: u64,
}

impl Event for SeasonClosed {
    const DISCRIMINATOR: [u8; 8] = [15, 224, 143, 189, 201, 13, 168, 149];
}
