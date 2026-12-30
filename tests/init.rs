use anyhow::{Result, anyhow, bail};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use shonkpass::init::{parse_paper_backup, run_init, verify_paper_seed};
use shonkpass::yubikey::YubiKeyBackend;
use zeroize::Zeroizing;

type HmacSha1 = Hmac<Sha1>;

#[derive(Default)]
struct MockYubiKey {
    slot2_seed: Option<Zeroizing<[u8; 20]>>,
    require_touch: bool,
}

impl YubiKeyBackend for MockYubiKey {
    fn is_slot2_configured(&mut self) -> Result<bool> {
        Ok(self.slot2_seed.is_some())
    }

    fn flash_slot2_hmac(&mut self, seed: &Zeroizing<[u8; 20]>, require_touch: bool) -> Result<()> {
        self.slot2_seed = Some(seed.clone());
        self.require_touch = require_touch;
        Ok(())
    }

    fn hmac_sha1_slot2(&mut self, challenge: &[u8]) -> Result<[u8; 20]> {
        if challenge.is_empty() || challenge.len() > 64 {
            bail!("YubiKey HMAC-SHA1 challenge must be 1..=64 bytes");
        }
        let seed = self
            .slot2_seed
            .as_ref()
            .ok_or_else(|| anyhow!("Slot 2 is not configured"))?;
        let mut mac = HmacSha1::new_from_slice(seed.as_slice())?;
        mac.update(challenge);
        Ok(mac.finalize().into_bytes().into())
    }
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
    assert_eq!(shown_backup.split(' ').count(), 10);

    let parsed = parse_paper_backup(&shown_backup.to_uppercase()).unwrap();
    assert!(verify_paper_seed(&mut yk, &parsed).unwrap());
}

#[test]
fn init_configured_slot2_aborts_if_unconfirmed() {
    let mut yk = MockYubiKey::default();
    let old_seed = Zeroizing::new([0x33; 20]);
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
    let old_seed = Zeroizing::new([0x44; 20]);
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
