use anyhow::{Result, anyhow};
use zeroize::Zeroizing;

use crate::crypto::{CharsetFlags, DerivedPassword, derive_password, validate_recipe};
use crate::store::SiteStore;
use crate::yubikey::YubiKeyBackend;

pub fn rotate_site(
    yk: &mut impl YubiKeyBackend,
    store: &mut SiteStore,
    pin: &Zeroizing<String>,
    domain: &str,
    username: &str,
    new_length: u16,
    new_flags: CharsetFlags,
    on_old_ready: impl FnOnce(&DerivedPassword, u32) -> Result<bool>,
    on_new_ready: impl FnOnce(&DerivedPassword, u32) -> Result<bool>,
) -> Result<Option<u32>> {
    validate_recipe(new_length, new_flags)?;

    let entry = store
        .find(domain, username)
        .ok_or_else(|| anyhow!("no saved recipe for {domain} ({username})"))?;
    let old_ver = entry.current_version;
    let old_recipe = entry
        .current_recipe()
        .ok_or_else(|| anyhow!("missing recipe for version {old_ver}"))?
        .clone();
    let next_ver = old_ver
        .checked_add(1)
        .ok_or_else(|| anyhow!("version counter overflow"))?;

    let old_pw = derive_password(
        yk,
        pin,
        domain,
        username,
        old_ver,
        old_recipe.length,
        old_recipe.flags,
    )?;
    let proceed = on_old_ready(&old_pw, old_ver)?;
    drop(old_pw);
    if !proceed {
        return Ok(None);
    }

    let new_pw = derive_password(yk, pin, domain, username, next_ver, new_length, new_flags)?;
    let confirmed = on_new_ready(&new_pw, next_ver)?;
    drop(new_pw);
    if !confirmed {
        return Ok(None);
    }

    let saved_ver = store.add_version(domain, username, new_length, new_flags)?;
    Ok(Some(saved_ver))
}
