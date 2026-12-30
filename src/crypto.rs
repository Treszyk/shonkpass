use anyhow::{Result, anyhow, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::rngs::ChaCha20Rng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::yubikey::YubiKeyBackend;

pub const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
pub const DIGITS: &[u8] = b"0123456789";
pub const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}:,.?";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

pub fn normalize_domain(domain: &str) -> String {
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

// Derived after Argon2id so a visible tag can never shortcut PIN brute-forcing.
pub fn typo_tag(prk: &Zeroizing<[u8; 32]>) -> Result<String> {
    let hk = Hkdf::<Sha256>::from_prk(&**prk)
        .map_err(|e| anyhow!("invalid PRK for typo tag: {e}"))?;
    let mut tag = [0u8; 2];
    hk.expand(b"shonkpass:tag:v2", &mut tag)
        .map_err(|e| anyhow!("HKDF-Expand failed: {e}"))?;
    Ok(hex::encode(tag))
}

pub struct DerivedPassword {
    pub password: Zeroizing<String>,
    pub typo_tag: String,
}

fn sample_index(rng: &mut ChaCha20Rng, bound: usize) -> usize {
    let bound_u32 = bound as u32;
    let zone = (u32::MAX / bound_u32) * bound_u32;
    loop {
        let x = rng.next_u32();
        if x < zone {
            return (x % bound_u32) as usize;
        }
    }
}

pub fn validate_recipe(length: u16, flags: CharsetFlags) -> Result<()> {
    let classes = flags.enabled_classes();
    if classes.is_empty() {
        bail!("at least one character class must be enabled");
    }
    let len = length as usize;
    let min_len = classes.len() * 2;
    if len < min_len {
        bail!("length {len} is too small for {} enabled classes (minimum {min_len})", classes.len());
    }
    Ok(())
}

pub fn format_password(
    seed: &Zeroizing<[u8; 32]>,
    length: u16,
    flags: CharsetFlags,
) -> Result<Zeroizing<String>> {
    validate_recipe(length, flags)?;
    let classes = flags.enabled_classes();
    let len = length as usize;

    let pool: Vec<u8> = classes.iter().flat_map(|c| c.iter().copied()).collect();
    let mut rng = ChaCha20Rng::from_seed(**seed);
    let mut buf = Zeroizing::new(Vec::with_capacity(len));

    for class in &classes {
        for _ in 0..2 {
            let idx = sample_index(&mut rng, class.len());
            buf.push(class[idx]);
        }
    }
    while buf.len() < len {
        let idx = sample_index(&mut rng, pool.len());
        buf.push(pool[idx]);
    }
    for i in (1..buf.len()).rev() {
        let j = sample_index(&mut rng, i + 1);
        buf.swap(i, j);
    }

    let raw = std::mem::take(&mut *buf);
    let pw = String::from_utf8(raw).map_err(|e| anyhow!("non-UTF8 password bytes: {e}"))?;
    Ok(Zeroizing::new(pw))
}

pub fn derive_password(
    yk: &mut impl YubiKeyBackend,
    pin: &Zeroizing<String>,
    domain: &str,
    username: &str,
    version: u32,
    length: u16,
    flags: CharsetFlags,
) -> Result<DerivedPassword> {
    let challenge = build_challenge(pin, domain, username, version);
    let yk_resp = Zeroizing::new(yk.hmac_sha1_slot2(&*challenge)?);
    drop(challenge);

    let salt = build_argon2_salt(domain, username, version);
    let prk = derive_stretched_prk(&yk_resp, &salt)?;
    drop(yk_resp);

    let tag = typo_tag(&prk)?;

    let seed = hkdf_expand_seed(&prk, length, flags)?;
    drop(prk);

    let password = format_password(&seed, length, flags)?;
    drop(seed);

    Ok(DerivedPassword {
        password,
        typo_tag: tag,
    })
}
