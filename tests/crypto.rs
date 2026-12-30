use anyhow::Result;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use shonkpass::crypto::{
    CharsetFlags, DIGITS, LOWERCASE, SYMBOLS, UPPERCASE, build_argon2_salt, build_challenge,
    derive_password, derive_stretched_prk, format_password, hkdf_expand_seed, typo_tag,
};
use shonkpass::yubikey::YubiKeyBackend;
use zeroize::Zeroizing;

type HmacSha1 = Hmac<Sha1>;

struct YubiMockKey {
    seed: [u8; 20],
    seen_challenges: Vec<Vec<u8>>,
}

impl YubiMockKey {
    fn new(seed: [u8; 20]) -> Self {
        Self {
            seed,
            seen_challenges: Vec::new(),
        }
    }
}

impl YubiKeyBackend for YubiMockKey {
    fn is_slot2_configured(&mut self) -> Result<bool> {
        Ok(true)
    }

    fn flash_slot2_hmac(&mut self, _seed: &Zeroizing<[u8; 20]>, _require_touch: bool) -> Result<()> {
        Ok(())
    }

    fn hmac_sha1_slot2(&mut self, challenge: &[u8]) -> Result<[u8; 20]> {
        self.seen_challenges.push(challenge.to_vec());
        let mut mac = HmacSha1::new_from_slice(&self.seed)?;
        mac.update(challenge);
        Ok(mac.finalize().into_bytes().into())
    }
}

#[test]
fn challenge_prevents_concatenation_collisions() {
    let pin1 = Zeroizing::new("ab".to_string());
    let pin2 = Zeroizing::new("a".to_string());

    let c1 = build_challenge(&pin1, "c", "user", 1);
    let c2 = build_challenge(&pin2, "bc", "user", 1);
    assert_ne!(&*c1, &*c2);
}

#[test]
fn domain_normalization_is_consistent() {
    let pin = Zeroizing::new("secret".to_string());
    let c1 = build_challenge(&pin, "GitHub.com", "user", 1);
    let c2 = build_challenge(&pin, "  github.com ", "user", 1);
    assert_eq!(&*c1, &*c2);
}

#[test]
fn challenge_and_salt_are_domain_separated() {
    let pin = Zeroizing::new(String::new());
    let c = build_challenge(&pin, "example.com", "user", 1);
    let s = build_argon2_salt("example.com", "user", 1);
    assert_ne!(&*c, &s);
}

#[test]
fn golden_challenge_and_salt_vectors() {
    let pin = Zeroizing::new("hunter2".to_string());
    let c = build_challenge(&pin, "GitHub.com", "user@example.com", 1);
    let s = build_argon2_salt("GitHub.com", "user@example.com", 1);

    assert_eq!(
        hex::encode(&*c),
        "b972a69f1a8a93d374421d2cc6513c8312484e073f624bb3b20bfdc1a41ed741"
    );
    assert_eq!(
        hex::encode(s),
        "ca8ca3545a1948883e5de6495429feeeb9f678eaf88198084a8313c7d4a0a8a9"
    );
}

#[test]
fn version_bump_has_avalanche_effect() {
    let pin = Zeroizing::new("hunter2".to_string());
    let c1 = build_challenge(&pin, "github.com", "user@example.com", 1);
    let c2 = build_challenge(&pin, "github.com", "user@example.com", 2);
    let s1 = build_argon2_salt("github.com", "user@example.com", 1);
    let s2 = build_argon2_salt("github.com", "user@example.com", 2);

    let c_diff_bits: u32 = c1.iter().zip(c2.iter()).map(|(a, b)| (a ^ b).count_ones()).sum();
    let s_diff_bits: u32 = s1.iter().zip(s2.iter()).map(|(a, b)| (a ^ b).count_ones()).sum();

    assert!((90..=166).contains(&c_diff_bits), "challenge flipped {c_diff_bits}/256 bits");
    assert!((90..=166).contains(&s_diff_bits), "salt flipped {s_diff_bits}/256 bits");
}

#[test]
fn concatenation_edge_cases_never_collide() {
    let cases: &[(&str, &str, &str)] = &[
        ("", "ab", "c"),
        ("a", "b", "c"),
        ("ab", "", "c"),
        ("ab", "c", ""),
        ("a:b", "c", "u"),
        ("a", "b:c", "u"),
        ("a\0b", "c", "u"),
        ("a", "b\0c", "u"),
        ("pin", "example.com", "user"),
        ("pin", "example.comu", "ser"),
        ("🐱", "a", "u"),
        ("", "🐱a", "u"),
    ];

    let mut seen = std::collections::HashSet::new();
    for &(pin, dom, user) in cases {
        let p = Zeroizing::new(pin.to_string());
        let c = build_challenge(&p, dom, user, 1);
        assert!(seen.insert(*c), "collision for ({pin:?}, {dom:?}, {user:?})");
    }
}

#[test]
fn charset_flags_bits_are_unique() {
    let mut seen = std::collections::HashSet::new();
    for bits in 0..16u8 {
        let f = CharsetFlags {
            upper: bits & 1 != 0,
            lower: bits & 2 != 0,
            digits: bits & 4 != 0,
            symbols: bits & 8 != 0,
        };
        assert!(seen.insert(f.to_bits()));
        assert_eq!(f.to_bits(), bits);
    }
}

#[test]
fn stretched_prk_and_hkdf_depend_on_all_inputs() {
    let resp1 = Zeroizing::new([0x11; 20]);
    let resp2 = Zeroizing::new([0x12; 20]);
    let salt1 = build_argon2_salt("github.com", "user@example.com", 1);
    let salt2 = build_argon2_salt("github.com", "user@example.com", 2);

    let prk1 = derive_stretched_prk(&resp1, &salt1).unwrap();
    let prk1_again = derive_stretched_prk(&resp1, &salt1).unwrap();
    assert_eq!(&*prk1, &*prk1_again);

    assert_ne!(&*prk1, &*derive_stretched_prk(&resp2, &salt1).unwrap());
    assert_ne!(&*prk1, &*derive_stretched_prk(&resp1, &salt2).unwrap());

    let seed_20_all = hkdf_expand_seed(&prk1, 20, CharsetFlags::default()).unwrap();
    let seed_16_all = hkdf_expand_seed(&prk1, 16, CharsetFlags::default()).unwrap();
    let seed_20_nosym = hkdf_expand_seed(
        &prk1,
        20,
        CharsetFlags {
            symbols: false,
            ..Default::default()
        },
    )
    .unwrap();

    assert_ne!(&*seed_20_all, &*seed_16_all);
    assert_ne!(&*seed_20_all, &*seed_20_nosym);
}

#[test]
fn typo_tag_is_4_hex_chars_and_catches_typos() {
    let prks = [[0x00; 32], [0xaa; 32], [0xab; 32], [0xff; 32]].map(Zeroizing::new);
    let tags: Vec<String> = prks.iter().map(|p| typo_tag(p).unwrap()).collect();

    for t in &tags {
        assert_eq!(t.len(), 4);
        assert!(t.chars().all(|c| c.is_ascii_hexdigit()));
    }
    let unique: std::collections::HashSet<_> = tags.iter().collect();
    assert_eq!(unique.len(), tags.len());
    assert_eq!(typo_tag(&prks[1]).unwrap(), tags[1]);

    let seed = hkdf_expand_seed(&prks[1], 20, CharsetFlags::default()).unwrap();
    assert_ne!(hex::encode(&seed[..2]), tags[1]);
}

#[test]
fn typo_tag_is_derived_after_argon2_and_tracks_pin() {
    let mut yk = YubiMockKey::new([0x11; 20]);
    let pin = Zeroizing::new("hunter2".to_string());
    let typo = Zeroizing::new("hunter3".to_string());
    let f = CharsetFlags::default();

    let d = derive_password(&mut yk, &pin, "github.com", "user@example.com", 1, 20, f).unwrap();
    let d_typo = derive_password(&mut yk, &typo, "github.com", "user@example.com", 1, 20, f).unwrap();
    assert_ne!(d.typo_tag, d_typo.typo_tag);

    let challenge = build_challenge(&pin, "github.com", "user@example.com", 1);
    let resp = Zeroizing::new(yk.hmac_sha1_slot2(&*challenge).unwrap());
    let prk = derive_stretched_prk(&resp, &build_argon2_salt("github.com", "user@example.com", 1)).unwrap();
    assert_eq!(typo_tag(&prk).unwrap(), d.typo_tag);
}

#[test]
fn hkdf_all_flags_and_edge_lengths_are_distinct_with_avalanche() {
    let prk = Zeroizing::new([0x42; 32]);

    let mut seen_flags = std::collections::HashSet::new();
    for bits in 0..16u8 {
        let f = CharsetFlags {
            upper: bits & 1 != 0,
            lower: bits & 2 != 0,
            digits: bits & 4 != 0,
            symbols: bits & 8 != 0,
        };
        let seed = hkdf_expand_seed(&prk, 20, f).unwrap();
        assert!(seen_flags.insert(*seed));
    }

    let s19 = hkdf_expand_seed(&prk, 19, CharsetFlags::default()).unwrap();
    let s20 = hkdf_expand_seed(&prk, 20, CharsetFlags::default()).unwrap();
    let s0 = hkdf_expand_seed(&prk, 0, CharsetFlags::default()).unwrap();
    let smax = hkdf_expand_seed(&prk, u16::MAX, CharsetFlags::default()).unwrap();
    assert_ne!(&*s0, &*s20);
    assert_ne!(&*smax, &*s20);

    let diff_bits: u32 = s19.iter().zip(s20.iter()).map(|(a, b)| (a ^ b).count_ones()).sum();
    assert!((90..=166).contains(&diff_bits), "hkdf flipped {diff_bits}/256 bits");

    let s_nosym = hkdf_expand_seed(
        &prk,
        20,
        CharsetFlags {
            symbols: false,
            ..Default::default()
        },
    )
    .unwrap();
    let flag_diff: u32 = s20.iter().zip(s_nosym.iter()).map(|(a, b)| (a ^ b).count_ones()).sum();
    assert!((90..=166).contains(&flag_diff), "flag toggle flipped {flag_diff}/256 bits");
}

#[test]
fn stretched_prk_avalanche_and_zero_input() {
    let resp_zero = Zeroizing::new([0u8; 20]);
    let resp_one = Zeroizing::new({
        let mut b = [0u8; 20];
        b[0] = 1;
        b
    });
    let salt = build_argon2_salt("github.com", "user@example.com", 1);

    let p0 = derive_stretched_prk(&resp_zero, &salt).unwrap();
    let p1 = derive_stretched_prk(&resp_one, &salt).unwrap();
    let diff_bits: u32 = p0.iter().zip(p1.iter()).map(|(a, b)| (a ^ b).count_ones()).sum();
    assert!((90..=166).contains(&diff_bits), "argon2 flipped {diff_bits}/256 bits");
}

#[test]
fn format_password_rejects_invalid_configs() {
    let seed = Zeroizing::new([0x55; 32]);
    let none = CharsetFlags {
        upper: false,
        lower: false,
        digits: false,
        symbols: false,
    };
    assert!(format_password(&seed, 16, none).is_err());
    assert!(format_password(&seed, 7, CharsetFlags::default()).is_err());
    assert!(format_password(&seed, 8, CharsetFlags::default()).is_ok());
}

#[test]
fn format_password_enforces_min_two_per_enabled_class() {
    let seed = Zeroizing::new([0x77; 32]);

    for bits in 1..16u8 {
        let f = CharsetFlags {
            upper: bits & 1 != 0,
            lower: bits & 2 != 0,
            digits: bits & 4 != 0,
            symbols: bits & 8 != 0,
        };
        let pw = format_password(&seed, 20, f).unwrap();
        assert_eq!(pw.len(), 20);

        let bytes = pw.as_bytes();
        let count_in = |set: &[u8]| bytes.iter().filter(|b| set.contains(b)).count();

        if f.upper {
            assert!(count_in(UPPERCASE) >= 2);
        } else {
            assert_eq!(count_in(UPPERCASE), 0);
        }
        if f.lower {
            assert!(count_in(LOWERCASE) >= 2);
        } else {
            assert_eq!(count_in(LOWERCASE), 0);
        }
        if f.digits {
            assert!(count_in(DIGITS) >= 2);
        } else {
            assert_eq!(count_in(DIGITS), 0);
        }
        if f.symbols {
            assert!(count_in(SYMBOLS) >= 2);
        } else {
            assert_eq!(count_in(SYMBOLS), 0);
        }
    }
}

#[test]
fn format_password_is_deterministic_and_sensitive() {
    let s1 = Zeroizing::new([0x33; 32]);
    let mut s2 = Zeroizing::new([0x33; 32]);
    s2[0] ^= 1;

    let p1a = format_password(&s1, 20, CharsetFlags::default()).unwrap();
    let p1b = format_password(&s1, 20, CharsetFlags::default()).unwrap();
    let p2 = format_password(&s2, 20, CharsetFlags::default()).unwrap();

    assert_eq!(&*p1a, &*p1b);
    assert_ne!(&*p1a, &*p2);
}

#[test]
fn salts_are_never_reused_across_accounts_or_versions() {
    let accounts = [
        ("github.com", "alice@example.com", 1),
        ("github.com", "alice@example.com", 2),
        ("github.com", "bob@example.com", 1),
        ("gist.github.com", "alice@example.com", 1),
        ("gitlab.com", "alice@example.com", 1),
        ("example.com", "user", 1),
        ("example.comu", "ser", 1),
        ("example.com", "user", 2),
    ];
    let mut seen = std::collections::HashSet::new();
    for &(dom, user, ver) in &accounts {
        let salt = build_argon2_salt(dom, user, ver);
        assert!(seen.insert(salt), "salt reused for ({dom}, {user}, {ver})");
    }
}

#[test]
fn format_password_distribution_has_no_skew() {
    let seed = Zeroizing::new([0x99; 32]);
    let flags = CharsetFlags {
        upper: false,
        lower: false,
        digits: true,
        symbols: false,
    };
    let pw = format_password(&seed, 10_000, flags).unwrap();
    let mut counts = [0usize; 10];
    for b in pw.as_bytes() {
        counts[(b - b'0') as usize] += 1;
    }
    for (digit, &count) in counts.iter().enumerate() {
        assert!((850..=1150).contains(&count), "digit {digit} count {count} out of range");
    }
}

#[test]
fn end_to_end_derive_password_pipeline_and_pin_throttling() {
    let mut yk = YubiMockKey::new([0x42; 20]);
    let pin1 = Zeroizing::new("correct-horse-battery".to_string());
    let pin2 = Zeroizing::new("correct-horse-batterz".to_string());

    let d1 = derive_password(&mut yk, &pin1, "GitHub.com", "user@example.com", 1, 20, CharsetFlags::default()).unwrap();
    let d1_repeat = derive_password(&mut yk, &pin1, "github.com", "user@example.com", 1, 20, CharsetFlags::default()).unwrap();
    let d2 = derive_password(&mut yk, &pin2, "github.com", "user@example.com", 1, 20, CharsetFlags::default()).unwrap();

    // Pre-hardware PIN mixing: different PINs MUST send different 32-byte challenges to YubiKey.
    assert_eq!(yk.seen_challenges.len(), 3);
    assert_eq!(yk.seen_challenges[0].len(), 32);
    assert_eq!(yk.seen_challenges[0], yk.seen_challenges[1]);
    assert_ne!(yk.seen_challenges[0], yk.seen_challenges[2]);

    assert_eq!(&*d1.password, &*d1_repeat.password);
    assert_eq!(d1.typo_tag, d1_repeat.typo_tag);
    assert_ne!(&*d1.password, &*d2.password);
    assert_ne!(d1.typo_tag, d2.typo_tag);

    assert_eq!(&*d1.password, "Qa!2!^GES7^.,QsXNfv]");
    assert_eq!(d1.typo_tag, "8622");

    // Different YubiKey seed -> different password & typo tag
    let mut other_yk = YubiMockKey::new([0x43; 20]);
    let d_other_yk = derive_password(&mut other_yk, &pin1, "github.com", "user@example.com", 1, 20, CharsetFlags::default()).unwrap();
    assert_ne!(&*d1.password, &*d_other_yk.password);
    assert_ne!(d1.typo_tag, d_other_yk.typo_tag);

    // Empty PIN (--no-pin) + version bump + flags toggle + username case sensitivity
    let empty_pin = Zeroizing::new(String::new());
    let d_nopin = derive_password(&mut yk, &empty_pin, "github.com", "user@example.com", 1, 20, CharsetFlags::default()).unwrap();
    let d_v2 = derive_password(&mut yk, &pin1, "github.com", "user@example.com", 2, 20, CharsetFlags::default()).unwrap();
    let d_user_case = derive_password(&mut yk, &pin1, "github.com", "User@example.com", 1, 20, CharsetFlags::default()).unwrap();
    let d_nosym = derive_password(
        &mut yk,
        &pin1,
        "github.com",
        "user@example.com",
        1,
        20,
        CharsetFlags { symbols: false, ..Default::default() },
    ).unwrap();

    assert_ne!(&*d1.password, &*d_nopin.password);
    assert_ne!(&*d1.password, &*d_v2.password);
    assert_ne!(&*d1.password, &*d_user_case.password);
    assert_ne!(&*d1.password, &*d_nosym.password);
    assert!(d_nosym.password.chars().all(|c| c.is_ascii_alphanumeric()));

    let prk_g = derive_stretched_prk(&Zeroizing::new([0x11; 20]), &build_argon2_salt("github.com", "user@example.com", 1)).unwrap();
    assert_eq!(hex::encode(&*prk_g), "99a418dcca54afcdcc2953e88929d2e2cabbc8bab7aababef110efa839902a0b");
    let seed_g = hkdf_expand_seed(&prk_g, 20, CharsetFlags::default()).unwrap();
    assert_eq!(hex::encode(&*seed_g), "6012a7f5e2f938bf84bfa3fc996a5e3c58fbaa1fad7c4e74e041c14754a7526b");
    let pw_g = format_password(&Zeroizing::new([0x55; 32]), 20, CharsetFlags::default()).unwrap();
    assert_eq!(&*pw_g, "2pQ#(s+?wz{1OF5-SpYM");

    assert_eq!(&*d_nopin.password, "8$xnhACC9*bnH=4u(,IM");
    assert_eq!(d_nopin.typo_tag, "6492");
    assert_eq!(&*d_v2.password, "g!U!@L.3gON.N?U#095q");
    assert_eq!(d_v2.typo_tag, "1711");
    assert_eq!(&*d_nosym.password, "GzruIrkqs9S0P5ENjtZf");
    assert_eq!(d_nosym.typo_tag, "8622");
}

#[test]
fn symbols_exclude_problematic_chars_and_long_passwords_work() {
    for &forbidden in b"<>\\`'\"|/" {
        assert!(!SYMBOLS.contains(&forbidden), "unexpected forbidden symbol {}", forbidden as char);
    }
    let seed = Zeroizing::new([0xab; 32]);
    let long_pw = format_password(&seed, 100, CharsetFlags::default()).unwrap();
    assert_eq!(long_pw.len(), 100);
    assert!(long_pw.is_ascii());
}
