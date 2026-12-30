use anyhow::{Result, bail};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::yubikey::YubiKeyBackend;

type HmacSha1 = Hmac<Sha1>;

pub fn run_init(
    yk: &mut impl YubiKeyBackend,
    require_touch: bool,
    confirm_overwrite: impl FnOnce(&str) -> Result<bool>,
    show_paper_backup: impl FnOnce(&Zeroizing<String>) -> Result<()>,
) -> Result<()> {
    if yk.is_slot2_configured()? {
        let token = generate_overwrite_token();
        if !confirm_overwrite(&token)? {
            bail!("aborted: Slot 2 overwrite not confirmed");
        }
    }

    let seed = generate_seed();
    let backup = format_paper_backup(&seed);
    show_paper_backup(&backup)?;
    drop(backup);

    yk.flash_slot2_hmac(&seed, require_touch)?;
    drop(seed);
    Ok(())
}

fn generate_seed() -> Zeroizing<[u8; 20]> {
    let mut seed = Zeroizing::new([0u8; 20]);
    rand::fill(&mut *seed);
    seed
}

/// Random 6-hex-char confirmation code so overwrites cannot be muscle-memoried.
fn generate_overwrite_token() -> String {
    let mut bytes = [0u8; 3];
    rand::fill(&mut bytes);
    format!("OVERWRITE-{}", hex::encode(bytes))
}

fn format_paper_backup(seed: &[u8; 20]) -> Zeroizing<String> {
    let raw = Zeroizing::new(hex::encode(seed));
    let mut out = Zeroizing::new(String::with_capacity(49));
    for (i, chunk) in raw.as_bytes().chunks(4).enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
        }
    }
    out
}

pub fn parse_paper_backup(input: &str) -> Result<Zeroizing<[u8; 20]>> {
    let cleaned = Zeroizing::new(
        input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect::<String>(),
    );
    let bytes = Zeroizing::new(hex::decode(&*cleaned)?);
    if bytes.len() != 20 {
        bail!("expected 20 bytes (40 hex chars), got {} bytes", bytes.len());
    }
    let mut out = Zeroizing::new([0u8; 20]);
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn verify_paper_seed(
    yk: &mut impl YubiKeyBackend,
    typed_seed: &Zeroizing<[u8; 20]>,
) -> Result<bool> {
    let mut nonce = [0u8; 32];
    rand::fill(&mut nonce);

    // Domain-separated so verify challenges can never collide with `shonkpass:v1` site challenges.
    let challenge: [u8; 32] = Sha256::new()
        .chain_update(b"shonkpass:verify:v1")
        .chain_update(nonce)
        .finalize()
        .into();

    let mut mac = HmacSha1::new_from_slice(typed_seed.as_slice())?;
    mac.update(&challenge);
    let local_resp: [u8; 20] = mac.finalize().into_bytes().into();

    let yk_resp = yk.hmac_sha1_slot2(&challenge)?;
    Ok(local_resp.ct_eq(&yk_resp).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yubikey::mock::MockYubiKey;

    #[test]
    fn paper_backup_roundtrip() {
        let seed = generate_seed();
        let formatted = format_paper_backup(&seed);
        assert_eq!(formatted.split(' ').count(), 10);

        let parsed = parse_paper_backup(&formatted.to_uppercase()).unwrap();
        assert_eq!(&*seed, &*parsed);
    }

    #[test]
    fn init_empty_slot2_succeeds_and_verifies() {
        let mut yk = MockYubiKey::default();
        let mut shown_backup = Zeroizing::new(String::new());

        run_init(
            &mut yk,
            true,
            |_| panic!("should not ask for overwrite when Slot 2 is empty"),
            |backup| {
                shown_backup = backup.clone();
                Ok(())
            },
        )
        .unwrap();

        assert!(yk.is_slot2_configured().unwrap());
        assert!(yk.require_touch);

        let parsed = parse_paper_backup(&shown_backup).unwrap();
        assert!(verify_paper_seed(&mut yk, &parsed).unwrap());
    }

    #[test]
    fn init_configured_slot2_aborts_if_unconfirmed() {
        let mut yk = MockYubiKey::default();
        let old_seed = generate_seed();
        yk.flash_slot2_hmac(&old_seed, true).unwrap();

        let mut saw_token = false;
        let res = run_init(
            &mut yk,
            true,
            |token| {
                saw_token = token.starts_with("OVERWRITE-") && token.len() == 16;
                Ok(false)
            },
            |_| panic!("must not generate or show seed when aborted"),
        );

        assert!(res.is_err());
        assert!(saw_token);
        assert!(verify_paper_seed(&mut yk, &old_seed).unwrap());
    }

    #[test]
    fn init_configured_slot2_overwrites_when_confirmed() {
        let mut yk = MockYubiKey::default();
        let old_seed = generate_seed();
        yk.flash_slot2_hmac(&old_seed, true).unwrap();

        let mut new_backup = Zeroizing::new(String::new());
        run_init(
            &mut yk,
            true,
            |_| Ok(true),
            |backup| {
                new_backup = backup.clone();
                Ok(())
            },
        )
        .unwrap();

        let new_seed = parse_paper_backup(&new_backup).unwrap();
        assert!(verify_paper_seed(&mut yk, &new_seed).unwrap());
        assert!(!verify_paper_seed(&mut yk, &old_seed).unwrap());
    }
}
