use anyhow::{Result, anyhow, bail};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use zeroize::Zeroizing;

use super::YubiKeyBackend;

type HmacSha1 = Hmac<Sha1>;

#[derive(Default)]
pub struct MockYubiKey {
    pub slot2_seed: Option<Zeroizing<[u8; 20]>>,
    pub require_touch: bool,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_flash_and_challenge_response() {
        let mut yk = MockYubiKey::default();
        assert!(!yk.is_slot2_configured().unwrap());

        let seed = Zeroizing::new([0x42; 20]);
        yk.flash_slot2_hmac(&seed, true).unwrap();

        assert!(yk.is_slot2_configured().unwrap());
        assert!(yk.require_touch);

        let r1 = yk.hmac_sha1_slot2(b"test-challenge").unwrap();
        let r2 = yk.hmac_sha1_slot2(b"test-challenge").unwrap();
        assert_eq!(r1, r2);
    }

    #[test]
    fn mock_rejects_invalid_challenge_lengths() {
        let mut yk = MockYubiKey::default();
        yk.flash_slot2_hmac(&Zeroizing::new([0x11; 20]), true)
            .unwrap();

        assert!(yk.hmac_sha1_slot2(b"").is_err());
        assert!(yk.hmac_sha1_slot2(&[0u8; 65]).is_err());
        assert!(yk.hmac_sha1_slot2(&[0u8; 64]).is_ok());
    }
}
