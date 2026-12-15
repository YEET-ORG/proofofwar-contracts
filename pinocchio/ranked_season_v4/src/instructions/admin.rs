//! Global configuration and its counterpart on the rollup, `SeasonRuntime`.
use super::*;

/// Creates the `GlobalConfig`. Only the program's upgrade authority can (again, too: it then rewrites
/// every field).
///
/// Accounts: upgrade_authority (signer, w), program_data, global (w), skr_mint, system_program.
/// Data: `InitializeGlobalArgs`.
pub fn initialize_global(accounts: &[AccountView], data: &[u8]) -> Res {
    let [upgrade_authority, program_data, global, mint, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let args: &InitializeGlobalArgs = args(data)?;
    // SAFETY: never written. Tag 3 is `ProgramData`; byte 12 says an upgrade authority follows.
    let program_bytes = unsafe { program_data.borrow_unchecked() };
    let valid = same(key(program_data), &PROGRAM_DATA)
        && program_data.owned_by(&BPF_LOADER_UPGRADEABLE)
        && program_bytes.first_chunk::<45>().is_some_and(|d| {
            pow_kit::u32_at(d, 0) == 3
                && d[12] == 1
                && same(pow_kit::key_at(d, 13), key(upgrade_authority))
        });
    if !valid {
        return Err(Fail::InvalidAccountData);
    }
    for role in [
        &args.season_admin,
        &args.treasury_authority,
        &args.battle_signer,
        &args.approved_validator,
    ] {
        if is_zero(role) {
            return Err(InvalidAuthority.into());
        }
    }
    let was_paused = if global.owned_by(&PROGRAM) {
        open::<GlobalConfig>(global)?.paused
    } else {
        allocate(
            upgrade_authority,
            global,
            GlobalConfig::TOTAL_LEN,
            &PROGRAM,
            &[b"global", &[GLOBAL_BUMP]],
        )?;
        false
    };
    let global = fresh::<GlobalConfig>(global)?;
    global.upgrade_authority = *key(upgrade_authority);
    global.season_admin = args.season_admin;
    global.treasury_authority = args.treasury_authority;
    global.battle_signer = args.battle_signer;
    global.skr_mint = *key(mint);
    global.paused = was_paused;
    global.bump = GLOBAL_BUMP;
    global.approved_validator = args.approved_validator;
    Ok(())
}

/// A boolean argument.
fn flag(data: &[u8]) -> Res<bool> {
    match data {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(Fail::InvalidInstructionData),
    }
}

/// Upgrade authority or season admin. Accounts: global (w), authority (signer). Data: paused (bool).
pub fn set_pause(accounts: &[AccountView], data: &[u8]) -> Res {
    let [global, authority, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let paused = flag(data)?;
    let global = open::<GlobalConfig>(global)?;
    if authorized(authority, &global.upgrade_authority).is_err() {
        authorized(authority, &global.season_admin)?;
    }
    global.paused = paused;
    Ok(())
}

/// The config, for its upgrade authority only, and a new key to store in it.
#[inline(always)]
fn upgrade_authority_call<'a>(
    accounts: &'a [AccountView],
    new_key: &[u8; 32],
) -> Res<&'a mut GlobalConfig> {
    let [global, authority, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let global = open::<GlobalConfig>(global)?;
    authorized(authority, &global.upgrade_authority)?;
    if is_zero(new_key) {
        return Err(InvalidAuthority.into());
    }
    Ok(global)
}

/// Accounts: global (w), upgrade authority (signer). Data: validator key.
pub fn set_approved_validator(accounts: &[AccountView], data: &[u8]) -> Res {
    let validator = arg32(data)?;
    upgrade_authority_call(accounts, validator)?.approved_validator = *validator;
    Ok(())
}

/// Accounts: global (w), upgrade authority (signer). Data: battle signer key.
pub fn set_battle_signer(accounts: &[AccountView], data: &[u8]) -> Res {
    let signer = arg32(data)?;
    upgrade_authority_call(accounts, signer)?.battle_signer = *signer;
    Ok(())
}

/// Accounts: global (w), upgrade authority (signer). Data: season admin key.
pub fn set_season_admin(accounts: &[AccountView], data: &[u8]) -> Res {
    let admin = arg32(data)?;
    upgrade_authority_call(accounts, admin)?.season_admin = *admin;
    Ok(())
}

/// Accounts: global (w), upgrade authority (signer). Data: treasury authority key.
pub fn set_treasury_authority(accounts: &[AccountView], data: &[u8]) -> Res {
    let treasury = arg32(data)?;
    upgrade_authority_call(accounts, treasury)?.treasury_authority = *treasury;
    Ok(())
}

/// Changes the mint of seasons created from now on; a running season keeps the mint it was created
/// with. The upgrade authority decides, since it changes the economic token.
///
/// Accounts: global (w), upgrade authority (signer), new_skr_mint (an SPL mint: an account, so that it
/// can be checked).
pub fn set_skr_mint(accounts: &[AccountView], _data: &[u8]) -> Res {
    let [_, _, mint, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let global = upgrade_authority_call(accounts, key(mint))?;
    if !is_mint(mint) {
        return Err(Fail::InvalidAccountData);
    }
    if same(key(mint), &global.skr_mint) {
        return Err(Fail::InvalidArgument);
    }
    global.skr_mint = *key(mint);
    Ok(())
}

/// The runtime, for its season admin only.
#[inline(always)]
fn runtime_admin_call(accounts: &[AccountView]) -> Res<&mut SeasonRuntime> {
    let [runtime, authority, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let runtime = open::<SeasonRuntime>(runtime)?;
    authorized(authority, &runtime.season_admin)?;
    Ok(runtime)
}

/// Accounts: season_runtime (w), season admin (signer). Data: paused (bool).
pub fn set_runtime_pause(accounts: &[AccountView], data: &[u8]) -> Res {
    let paused = flag(data)?;
    runtime_admin_call(accounts)?.paused = paused;
    Ok(())
}

/// Accounts: season_runtime (w), season admin (signer). Data: battle signer key.
pub fn set_runtime_battle_signer(accounts: &[AccountView], data: &[u8]) -> Res {
    let signer = arg32(data)?;
    let runtime = runtime_admin_call(accounts)?;
    if is_zero(signer) {
        return Err(InvalidAuthority.into());
    }
    runtime.battle_signer = *signer;
    Ok(())
}

/// Pin both intended replacements so a stale global clone cannot silently
/// reinstall old credentials. Called on the runtime's owning layer.
pub fn sync_runtime_authorities(accounts: &[AccountView], data: &[u8]) -> Res {
    let [config, account, signer, ..] = accounts else {
        return Err(Fail::NotEnoughAccountKeys);
    };
    let global = open::<GlobalConfig>(config)?;
    authorized(signer, &global.upgrade_authority)?;
    if !same(pow_kit::key_at(data, 8), &global.season_admin)
        || !same(pow_kit::key_at(data, 40), &global.battle_signer) {
        return Err(InvalidAuthority.into());
    }
    let runtime = open::<SeasonRuntime>(account)?;
    runtime.paused = true;
    runtime.season_admin = global.season_admin;
    runtime.battle_signer = global.battle_signer;
    Ok(())
}
