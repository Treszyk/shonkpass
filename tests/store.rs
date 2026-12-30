use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use shonkpass::crypto::CharsetFlags;
use shonkpass::store::{SiteStore, default_store_path};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("shonkpass_test_{name}_{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn missing_file_loads_empty_store() {
    let dir = temp_dir("missing");
    let path = dir.join("sites.json");
    let store = SiteStore::load(&path).unwrap();
    assert!(store.sites.is_empty());
}

#[test]
fn add_save_load_and_version_rotation_roundtrip() {
    let dir = temp_dir("roundtrip");
    let path = dir.join("sites.json");

    let mut store = SiteStore::default();
    let v1_flags = CharsetFlags::default();
    store
        .add_site("  GitHub.com ", "user@example.com", 16, v1_flags)
        .unwrap();

    // Duplicate (same normalized domain + username) must fail.
    assert!(
        store
            .add_site("github.com", "user@example.com", 20, v1_flags)
            .is_err()
    );

    // Same domain, different username is allowed.
    store
        .add_site("github.com", "alt@example.com", 20, v1_flags)
        .unwrap();

    let v2_flags = CharsetFlags {
        symbols: false,
        ..Default::default()
    };
    let next = store
        .add_version("GITHUB.COM", "user@example.com", 20, v2_flags)
        .unwrap();
    assert_eq!(next, 2);

    store.save(&path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let loaded = SiteStore::load(&path).unwrap();
    assert_eq!(loaded, store);

    let entry = loaded.find("github.com", "user@example.com").unwrap();
    assert_eq!(entry.current_version, 2);
    assert_eq!(entry.versions.len(), 2);
    assert_eq!(entry.version_recipe(1).unwrap().length, 16);
    assert!(entry.version_recipe(1).unwrap().flags.symbols);
    assert_eq!(entry.current_recipe().unwrap().version, 2);
    assert_eq!(entry.current_recipe().unwrap().length, 20);
    assert!(!entry.current_recipe().unwrap().flags.symbols);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_empty_fields_and_invalid_json() {
    let dir = temp_dir("invalid");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sites.json");

    let mut store = SiteStore::default();
    assert!(
        store
            .add_site("   ", "user@example.com", 20, CharsetFlags::default())
            .is_err()
    );
    assert!(
        store
            .add_site("example.com", "", 20, CharsetFlags::default())
            .is_err()
    );
    assert!(
        store
            .add_version("missing.com", "user@example.com", 20, CharsetFlags::default())
            .is_err()
    );

    fs::write(&path, "{not valid json").unwrap();
    assert!(SiteStore::load(&path).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_un_derivable_recipes_in_store() {
    let mut store = SiteStore::default();
    let none = CharsetFlags {
        upper: false,
        lower: false,
        digits: false,
        symbols: false,
    };

    assert!(store.add_site("example.com", "user", 16, none).is_err());
    assert!(store.add_site("example.com", "user", 7, CharsetFlags::default()).is_err());
    assert!(store.sites.is_empty());

    store.add_site("example.com", "user", 16, CharsetFlags::default()).unwrap();
    assert!(store.add_version("example.com", "user", 7, CharsetFlags::default()).is_err());
    assert!(store.add_version("example.com", "user", 16, none).is_err());
    assert_eq!(store.find("example.com", "user").unwrap().current_version, 1);
}

#[test]
fn multiple_rotations_and_no_leftover_tmp_file() {
    let dir = temp_dir("rotations");
    let path = dir.join("sites.json");

    let mut store = SiteStore::default();
    store.add_site("bank.example", "user@example.com", 16, CharsetFlags::default()).unwrap();
    let v2 = store
        .add_version(
            "bank.example",
            "user@example.com",
            20,
            CharsetFlags { symbols: false, ..Default::default() },
        )
        .unwrap();
    let v3 = store
        .add_version("bank.example", "user@example.com", 24, CharsetFlags::default())
        .unwrap();
    assert_eq!((v2, v3), (2, 3));

    store.save(&path).unwrap();
    assert!(!path.with_extension("json.tmp").exists());

    let loaded = SiteStore::load(&path).unwrap();
    let entry = loaded.find("bank.example", "user@example.com").unwrap();
    assert_eq!(entry.current_version, 3);
    assert_eq!(entry.versions.len(), 3);
    assert_eq!(entry.version_recipe(1).unwrap().length, 16);
    assert_eq!(entry.version_recipe(2).unwrap().length, 20);
    assert_eq!(entry.version_recipe(3).unwrap().length, 24);
    assert!(entry.version_recipe(99).is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn default_store_path_ends_with_sites_json() {
    let p = default_store_path().unwrap();
    assert!(p.ends_with("shonkpass/sites.json") || p.ends_with(r"shonkpass\sites.json"));
}

#[test]
fn remove_site_deletes_matching_entry() {
    let mut store = SiteStore::default();
    store.add_site("github.com", "alice@example.com", 20, CharsetFlags::default()).unwrap();
    store.add_site("github.com", "bob@example.com", 20, CharsetFlags::default()).unwrap();

    assert!(store.remove_site("GitHub.com", "alice@example.com"));
    assert!(!store.remove_site("github.com", "alice@example.com"));
    assert!(store.find("github.com", "alice@example.com").is_none());
    assert!(store.find("github.com", "bob@example.com").is_some());
}
