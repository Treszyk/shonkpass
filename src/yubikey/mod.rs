pub mod yubikit;

#[cfg(test)]
pub mod mock;

use anyhow::Result;
use zeroize::Zeroizing;

/// Hardware abstraction for YubiKey Slot 2 (allows mocking in tests).
pub trait YubiKeyBackend {
    fn is_slot2_configured(&mut self) -> Result<bool>;
    // Never touch Slot 1; `require_touch` defaults to true in `init`.
    fn flash_slot2_hmac(&mut self, seed: &Zeroizing<[u8; 20]>, require_touch: bool) -> Result<()>;
    fn hmac_sha1_slot2(&mut self, challenge: &[u8]) -> Result<[u8; 20]>;
}
