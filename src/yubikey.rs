use anyhow::{Context, Result, anyhow, bail};
use yubikit::management::UsbInterface;
use yubikit::platform::device::list_devices;
use yubikit::platform::pcsc::PcscSmartCardConnection;
use yubikit::yubiotp::{HmacKey, Slot, SlotConfiguration, YubiOtpSession};
use zeroize::Zeroizing;

/// Hardware abstraction for YubiKey Slot 2 (allows mocking in tests).
pub trait YubiKeyBackend {
    fn is_slot2_configured(&mut self) -> Result<bool>;
    // Never touch Slot 1; `require_touch` defaults to true in `init`.
    fn flash_slot2_hmac(&mut self, seed: &Zeroizing<[u8; 20]>, require_touch: bool) -> Result<()>;
    fn hmac_sha1_slot2(&mut self, challenge: &[u8]) -> Result<[u8; 20]>;
}

pub struct YubikitBackend {
    session: YubiOtpSession<PcscSmartCardConnection>,
}

impl YubikitBackend {
    pub fn connect() -> Result<Self> {
        let devices = list_devices(UsbInterface::CCID)
            .map_err(|e| anyhow!("failed to enumerate YubiKey devices: {e}"))?;
        let dev = devices
            .first()
            .context("no YubiKey found (is it plugged in and pcscd running?)")?;
        let conn = dev
            .open_smartcard()
            .map_err(|e| anyhow!("failed to open YubiKey smartcard connection: {e}"))?;
        let session = YubiOtpSession::new(conn)
            .map_err(|(e, _)| anyhow!("failed to open YubiOTP session: {e}"))?;
        Ok(Self { session })
    }
}

impl YubiKeyBackend for YubikitBackend {
    fn is_slot2_configured(&mut self) -> Result<bool> {
        self.session
            .get_config_state()
            .is_configured(Slot::Two)
            .map_err(|e| anyhow!("failed to read Slot 2 state: {e}"))
    }

    fn flash_slot2_hmac(&mut self, seed: &Zeroizing<[u8; 20]>, require_touch: bool) -> Result<()> {
        let key = HmacKey::new(seed.as_slice())
            .map_err(|e| anyhow!("invalid 20-byte HMAC key: {e}"))?;
        let config = SlotConfiguration::hmac_sha1(&key)
            .map_err(|e| anyhow!("failed to build HMAC-SHA1 slot config: {e}"))?
            .require_touch(require_touch);

        self.session
            .put_configuration(Slot::Two, &config, None, None)
            .map_err(|e| anyhow!("failed to flash YubiKey Slot 2: {e}"))?;
        Ok(())
    }

    fn hmac_sha1_slot2(&mut self, challenge: &[u8]) -> Result<[u8; 20]> {
        if challenge.is_empty() || challenge.len() > 64 {
            bail!("YubiKey HMAC-SHA1 challenge must be 1..=64 bytes");
        }
        let resp = self
            .session
            .calculate_hmac_sha1(Slot::Two, challenge)
            .map_err(|e| anyhow!("YubiKey HMAC-SHA1 challenge-response failed: {e}"))?;
        let out: [u8; 20] = resp
            .try_into()
            .map_err(|v: Vec<u8>| anyhow!("unexpected YubiKey response length: {}", v.len()))?;
        Ok(out)
    }
}
