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
