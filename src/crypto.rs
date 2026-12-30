use anyhow::{Result, anyhow};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
pub const DIGITS: &[u8] = b"0123456789";
pub const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}:,.?";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CharsetFlags {
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for CharsetFlags {
    fn default() -> Self {
        Self {
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
        }
    }
}

impl CharsetFlags {
    pub fn to_bits(self) -> u8 {
        (u8::from(self.upper))
            | (u8::from(self.lower) << 1)
            | (u8::from(self.digits) << 2)
            | (u8::from(self.symbols) << 3)
    }

    pub fn enabled_classes(self) -> Vec<&'static [u8]> {
        let mut classes = Vec::with_capacity(4);
        if self.upper {
            classes.push(UPPERCASE);
        }
        if self.lower {
            classes.push(LOWERCASE);
        }
        if self.digits {
            classes.push(DIGITS);
        }
        if self.symbols {
            classes.push(SYMBOLS);
        }
        classes
    }
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().to_ascii_lowercase()
}

fn write_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = bytes.len() as u32;
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

pub fn build_challenge(
    pin: &Zeroizing<String>,
    domain: &str,
    username: &str,
    version: u32,
) -> Zeroizing<[u8; 32]> {
    let norm_domain = normalize_domain(domain);
    let mut hasher = Sha256::new();
    hasher.update(b"shonkpass:v1");
    write_len_prefixed(&mut hasher, pin.as_bytes());
    write_len_prefixed(&mut hasher, norm_domain.as_bytes());
    write_len_prefixed(&mut hasher, username.as_bytes());
    hasher.update(version.to_be_bytes());

    Zeroizing::new(hasher.finalize().into())
}

pub fn build_argon2_salt(domain: &str, username: &str, version: u32) -> [u8; 32] {
    let norm_domain = normalize_domain(domain);
    let mut hasher = Sha256::new();
    hasher.update(b"shonkpass:argon2");
    write_len_prefixed(&mut hasher, norm_domain.as_bytes());
    write_len_prefixed(&mut hasher, username.as_bytes());
    hasher.update(version.to_be_bytes());

    hasher.finalize().into()
}

pub fn derive_stretched_prk(
    yubikey_resp: &Zeroizing<[u8; 20]>,
    salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(524_288, 3, 1, Some(32))
        .map_err(|e| anyhow!("invalid Argon2id params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut prk = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(&**yubikey_resp, salt, &mut *prk)
        .map_err(|e| anyhow!("Argon2id failed: {e}"))?;
    Ok(prk)
}

pub fn hkdf_expand_seed(
    prk: &Zeroizing<[u8; 32]>,
    length: u16,
    flags: CharsetFlags,
) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::from_prk(&**prk)
        .map_err(|e| anyhow!("invalid PRK for HKDF-Expand: {e}"))?;

    let mut info = Vec::with_capacity(18);
    info.extend_from_slice(b"shonkpass:pw:v1");
    info.extend_from_slice(&length.to_be_bytes());
    info.push(flags.to_bits());

    let mut seed = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *seed)
        .map_err(|e| anyhow!("HKDF-Expand failed: {e}"))?;
    Ok(seed)
}

pub fn typo_tag(pin: &Zeroizing<String>, yubikey_resp: &Zeroizing<[u8; 20]>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"shonkpass:tag:v1");
    write_len_prefixed(&mut hasher, pin.as_bytes());
    hasher.update(&**yubikey_resp);
    let digest: [u8; 32] = hasher.finalize().into();
    hex::encode(&digest[..2])
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // Expect ~50% of 256 bits (~128) to flip on a 1-bit version change.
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
}
