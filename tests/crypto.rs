use shonkpass::crypto::{
    CharsetFlags, build_argon2_salt, build_challenge, derive_stretched_prk, hkdf_expand_seed,
    typo_tag,
};
use zeroize::Zeroizing;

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
    let resp1 = Zeroizing::new([0xaa; 20]);
    let resp2 = Zeroizing::new([0xab; 20]);

    let t_empty = typo_tag(&Zeroizing::new(String::new()), &resp1);
    let t_space = typo_tag(&Zeroizing::new(" ".to_string()), &resp1);
    let t_unicode = typo_tag(&Zeroizing::new("shonk🦈".to_string()), &resp1);
    let t_pin1 = typo_tag(&Zeroizing::new("hunter2".to_string()), &resp1);
    let t_pin2 = typo_tag(&Zeroizing::new("hunter3".to_string()), &resp1);
    let t_wrong_key = typo_tag(&Zeroizing::new("hunter2".to_string()), &resp2);

    for t in [&t_empty, &t_space, &t_unicode, &t_pin1, &t_pin2, &t_wrong_key] {
        assert_eq!(t.len(), 4);
        assert!(t.chars().all(|c| c.is_ascii_hexdigit()));
    }
    assert_ne!(t_empty, t_space);
    assert_ne!(t_pin1, t_pin2);
    assert_ne!(t_pin1, t_wrong_key);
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
