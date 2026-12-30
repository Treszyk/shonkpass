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
}
