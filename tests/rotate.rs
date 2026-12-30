use anyhow::Result;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use shonkpass::crypto::{CharsetFlags, derive_password};
use shonkpass::rotate::rotate_site;
use shonkpass::store::SiteStore;
use shonkpass::yubikey::YubiKeyBackend;
use zeroize::Zeroizing;

type HmacSha1 = Hmac<Sha1>;

struct MockKey([u8; 20]);

impl YubiKeyBackend for MockKey {
    fn is_slot2_configured(&mut self) -> Result<bool> {
        Ok(true)
    }

    fn flash_slot2_hmac(&mut self, _seed: &Zeroizing<[u8; 20]>, _require_touch: bool) -> Result<()> {
        Ok(())
    }

    fn hmac_sha1_slot2(&mut self, challenge: &[u8]) -> Result<[u8; 20]> {
        let mut mac = HmacSha1::new_from_slice(&self.0)?;
        mac.update(challenge);
        Ok(mac.finalize().into_bytes().into())
    }
}

#[test]
fn rotate_site_bumps_version_only_after_confirmation() {
    let mut yk = MockKey([0x42; 20]);
    let mut store = SiteStore::default();
    let v1_flags = CharsetFlags::default();
    store
        .add_site("github.com", "user@example.com", 16, v1_flags)
        .unwrap();

    let pin = Zeroizing::new("hunter2".to_string());
    let expected_old =
        derive_password(&mut yk, &pin, "github.com", "user@example.com", 1, 16, v1_flags).unwrap();

    let v2_flags = CharsetFlags {
        symbols: false,
        ..Default::default()
    };
    let expected_new =
        derive_password(&mut yk, &pin, "github.com", "user@example.com", 2, 20, v2_flags).unwrap();

    let res = rotate_site(
        &mut yk,
        &mut store,
        &pin,
        "GitHub.com",
        "user@example.com",
        20,
        v2_flags,
        |old_pw, ver| {
            assert_eq!(ver, 1);
            assert_eq!(&*old_pw.password, &*expected_old.password);
            Ok(true)
        },
        |new_pw, ver| {
            assert_eq!(ver, 2);
            assert_eq!(&*new_pw.password, &*expected_new.password);
            Ok(true)
        },
    )
    .unwrap();

    assert_eq!(res, Some(2));
    let entry = store.find("github.com", "user@example.com").unwrap();
    assert_eq!(entry.current_version, 2);
    assert_eq!(entry.versions.len(), 2);
    assert_eq!(entry.version_recipe(1).unwrap().length, 16);
    assert_eq!(entry.version_recipe(2).unwrap().length, 20);
    assert!(!entry.version_recipe(2).unwrap().flags.symbols);
}

#[test]
fn rotate_site_abort_leaves_store_unchanged() {
    let mut yk = MockKey([0x42; 20]);
    let mut store = SiteStore::default();
    store
        .add_site("github.com", "user@example.com", 16, CharsetFlags::default())
        .unwrap();
    let pin = Zeroizing::new("hunter2".to_string());

    // Abort at old step
    let res1 = rotate_site(
        &mut yk,
        &mut store,
        &pin,
        "github.com",
        "user@example.com",
        20,
        CharsetFlags::default(),
        |_, _| Ok(false),
        |_, _| panic!("should not derive new password after abort"),
    )
    .unwrap();
    assert_eq!(res1, None);
    assert_eq!(store.find("github.com", "user@example.com").unwrap().current_version, 1);

    // Abort at new step (after deriving v2, user cancels before saving)
    let res2 = rotate_site(
        &mut yk,
        &mut store,
        &pin,
        "github.com",
        "user@example.com",
        20,
        CharsetFlags::default(),
        |_, _| Ok(true),
        |_, _| Ok(false),
    )
    .unwrap();
    assert_eq!(res2, None);
    let entry = store.find("github.com", "user@example.com").unwrap();
    assert_eq!(entry.current_version, 1);
    assert_eq!(entry.versions.len(), 1);
}

#[test]
fn rotate_site_rejects_unknown_site_and_invalid_recipe() {
    let mut yk = MockKey([0x42; 20]);
    let mut store = SiteStore::default();
    store
        .add_site("github.com", "user@example.com", 16, CharsetFlags::default())
        .unwrap();
    let pin = Zeroizing::new("hunter2".to_string());

    assert!(
        rotate_site(
            &mut yk,
            &mut store,
            &pin,
            "missing.com",
            "user@example.com",
            20,
            CharsetFlags::default(),
            |_, _| Ok(true),
            |_, _| Ok(true),
        )
        .is_err()
    );

    assert!(
        rotate_site(
            &mut yk,
            &mut store,
            &pin,
            "github.com",
            "user@example.com",
            7,
            CharsetFlags::default(),
            |_, _| panic!("must validate recipe before deriving"),
            |_, _| Ok(true),
        )
        .is_err()
    );
}
