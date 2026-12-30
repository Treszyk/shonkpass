use anyhow::{Result, anyhow};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub trait ClipboardBackend {
    fn set_secret_text(&mut self, text: &Zeroizing<String>) -> Result<()>;
    fn get_text(&mut self) -> Result<Zeroizing<String>>;
    fn clear(&mut self) -> Result<()>;
}

pub struct ArboardClipboard {
    inner: arboard::Clipboard,
}

impl ArboardClipboard {
    pub fn new() -> Result<Self> {
        let inner =
            arboard::Clipboard::new().map_err(|e| anyhow!("failed to open clipboard: {e}"))?;
        Ok(Self { inner })
    }
}

impl ClipboardBackend for ArboardClipboard {
    fn set_secret_text(&mut self, text: &Zeroizing<String>) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            use arboard::SetExtLinux;
            self.inner
                .set()
                .exclude_from_history()
                .text(text.as_str())
                .map_err(|e| anyhow!("failed to copy to clipboard: {e}"))?;
            return Ok(());
        }

        #[cfg(target_os = "windows")]
        {
            use arboard::SetExtWindows;
            self.inner
                .set()
                .exclude_from_history()
                .text(text.as_str())
                .map_err(|e| anyhow!("failed to copy to clipboard: {e}"))?;
            return Ok(());
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            self.inner
                .set_text(text.as_str())
                .map_err(|e| anyhow!("failed to copy to clipboard: {e}"))?;
            Ok(())
        }
    }

    fn get_text(&mut self) -> Result<Zeroizing<String>> {
        let text = self
            .inner
            .get_text()
            .map_err(|e| anyhow!("failed to read clipboard: {e}"))?;
        Ok(Zeroizing::new(text))
    }

    fn clear(&mut self) -> Result<()> {
        self.inner
            .clear()
            .map_err(|e| anyhow!("failed to clear clipboard: {e}"))?;
        Ok(())
    }
}

/// Tracks only the SHA-256 digest of the copied secret so plaintext is not kept
/// in RAM during the auto-clear countdown, and wipes on Drop.
pub struct ClipboardGuard<B: ClipboardBackend> {
    backend: B,
    copied_digest: Option<[u8; 32]>,
}

impl<B: ClipboardBackend> ClipboardGuard<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            copied_digest: None,
        }
    }

    pub fn copy_secret(&mut self, secret: &Zeroizing<String>) -> Result<()> {
        self.backend.set_secret_text(secret)?;
        let digest: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
        self.copied_digest = Some(digest);
        Ok(())
    }

    pub fn has_pending_secret(&self) -> bool {
        self.copied_digest.is_some()
    }

    pub fn clear_if_unchanged(&mut self) -> Result<bool> {
        let Some(expected) = self.copied_digest else {
            return Ok(false);
        };
        self.copied_digest = None;

        let Ok(current) = self.backend.get_text() else {
            return Ok(false);
        };
        let current_digest: [u8; 32] = Sha256::digest(current.as_bytes()).into();
        if bool::from(current_digest.ct_eq(&expected)) {
            self.backend.clear()?;
            return Ok(true);
        }
        Ok(false)
    }
}

impl<B: ClipboardBackend> Drop for ClipboardGuard<B> {
    fn drop(&mut self) {
        let _ = self.clear_if_unchanged();
    }
}
