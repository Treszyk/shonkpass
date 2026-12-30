use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Result;
use zeroize::Zeroizing;

use super::theme::Theme;
use crate::clipboard::{ArboardClipboard, ClipboardGuard};
use crate::crypto::{CharsetFlags, derive_password, validate_recipe};
use crate::init::{parse_paper_backup, run_init, verify_paper_seed};
use crate::store::{SiteStore, default_store_path};
use crate::yubikey::YubiKeyBackend;
use crate::yubikey::yubikit::YubikitBackend;

pub const CLIPBOARD_TTL: Duration = Duration::from_secs(20);
pub const PIN_TTL: Duration = Duration::from_secs(180);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Sites,
    PinPrompt,
    NewSite,
    RotateConfig,
    RotateConfirmNew,
    InitMenu,
    InitOverwrite,
    InitBackup,
    VerifyPrompt,
    ConfirmDelete,
    Help,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingAction {
    DeriveSelected,
    CreateSite,
    StartRotate,
}

#[derive(Debug, Clone)]
pub struct NewSiteForm {
    pub domain: String,
    pub username: String,
    pub length: String,
    pub flags: CharsetFlags,
    pub field: usize,
}

impl Default for NewSiteForm {
    fn default() -> Self {
        Self {
            domain: String::new(),
            username: String::new(),
            length: "20".to_string(),
            flags: CharsetFlags::default(),
            field: 0,
        }
    }
}

pub struct App {
    pub screen: Screen,
    pub theme: Theme,
    pub store_path: PathBuf,
    pub store: SiteStore,
    pub selected: usize,
    pub pin: Option<Zeroizing<String>>,
    pub pin_expires_at: Option<Instant>,
    pub pin_input: Zeroizing<String>,
    pub pin_confirm: Zeroizing<String>,
    pub pin_field: usize,
    pub pending_action: Option<PendingAction>,
    pub form: NewSiteForm,
    pub clipboard: ClipboardGuard<ArboardClipboard>,
    pub clip_expires_at: Option<Instant>,
    pub status: String,
    pub status_is_err: bool,
    pub waiting_for_tap: bool,
    pub last_tag: Option<String>,
    pub overwrite_token: String,
    pub overwrite_input: String,
    pub paper_backup: Option<Zeroizing<String>>,
    pub verify_input: Zeroizing<String>,
    pub rotate_old_ver: Option<u32>,
    pub tick: u64,
    pub should_quit: bool,
}

impl App {
    pub fn new() -> Result<Self> {
        let store_path = default_store_path()?;
        let theme = Theme::load_or_default(&store_path);
        let store = SiteStore::load(&store_path)?;
        let clipboard = ClipboardGuard::new(ArboardClipboard::new()?);

        Ok(Self {
            screen: Screen::Sites,
            theme,
            store_path,
            store,
            selected: 0,
            pin: None,
            pin_expires_at: None,
            pin_input: Zeroizing::new(String::new()),
            pin_confirm: Zeroizing::new(String::new()),
            pin_field: 0,
            pending_action: None,
            form: NewSiteForm::default(),
            clipboard,
            clip_expires_at: None,
            status: "Ready. Select a site and press Enter to derive, or 'n' for new.".into(),
            status_is_err: false,
            waiting_for_tap: false,
            last_tag: None,
            overwrite_token: String::new(),
            overwrite_input: String::new(),
            paper_backup: None,
            verify_input: Zeroizing::new(String::new()),
            rotate_old_ver: None,
            tick: 0,
            should_quit: false,
        })
    }

    pub fn set_status(&mut self, msg: impl Into<String>) {
        self.status = msg.into();
        self.status_is_err = false;
    }

    pub fn set_error(&mut self, msg: impl Into<String>) {
        self.status = msg.into();
        self.status_is_err = true;
    }

    pub fn lock_pin(&mut self) {
        self.pin = None;
        self.pin_expires_at = None;
        self.pin_input = Zeroizing::new(String::new());
        self.pin_confirm = Zeroizing::new(String::new());
        self.pin_field = 0;
    }

    pub fn clear_clipboard_now(&mut self) {
        match self.clipboard.clear_if_unchanged() {
            Ok(true) => self.set_status("Clipboard cleared."),
            Ok(false) => {}
            Err(e) => self.set_error(format!("Clipboard clear error: {e}")),
        }
        self.clip_expires_at = None;
    }

    pub fn on_tick(&mut self) {
        self.tick = self.tick.wrapping_add(1);
        let now = Instant::now();

        if let Some(exp) = self.clip_expires_at
            && now >= exp
        {
            self.clear_clipboard_now();
        }
        if let Some(exp) = self.pin_expires_at
            && now >= exp
        {
            self.lock_pin();
            self.set_status("Master PIN auto-locked after idle timeout.");
        }
    }

    pub fn pin_remaining_secs(&self) -> Option<u64> {
        self.pin_expires_at
            .map(|exp| exp.saturating_duration_since(Instant::now()).as_secs())
    }

    pub fn clip_remaining_secs(&self) -> Option<u64> {
        self.clip_expires_at
            .map(|exp| exp.saturating_duration_since(Instant::now()).as_secs())
    }

    pub fn ensure_pin_or_prompt(&mut self, action: PendingAction) -> bool {
        if self.pin.is_some() {
            self.pin_expires_at = Some(Instant::now() + PIN_TTL);
            return true;
        }
        self.pending_action = Some(action);
        self.pin_input = Zeroizing::new(String::new());
        self.pin_confirm = Zeroizing::new(String::new());
        self.pin_field = 0;
        self.screen = Screen::PinPrompt;
        false
    }

    pub fn submit_pin(&mut self) -> bool {
        if *self.pin_input != *self.pin_confirm {
            self.set_error("PINs do not match! Re-enter both fields.");
            self.pin_input = Zeroizing::new(String::new());
            self.pin_confirm = Zeroizing::new(String::new());
            self.pin_field = 0;
            return false;
        }
        let entered = std::mem::replace(&mut self.pin_input, Zeroizing::new(String::new()));
        self.pin_confirm = Zeroizing::new(String::new());
        self.pin_field = 0;
        self.pin = Some(entered);
        self.pin_expires_at = Some(Instant::now() + PIN_TTL);
        self.screen = Screen::Sites;
        true
    }

    fn derive_and_copy(
        &mut self,
        domain: &str,
        username: &str,
        version: u32,
        length: u16,
        flags: CharsetFlags,
        tap_msg: String,
        draw_waiting: &mut dyn FnMut(&mut Self),
    ) -> Result<String> {
        let pin = self.pin.clone().ok_or_else(|| anyhow::anyhow!("PIN locked"))?;
        self.waiting_for_tap = true;
        self.set_status(tap_msg);
        draw_waiting(self);

        let res = (|| -> Result<String> {
            let mut yk = YubikitBackend::connect()?;
            let derived = derive_password(&mut yk, &pin, domain, username, version, length, flags)?;
            self.clipboard.copy_secret(&derived.password)?;
            self.last_tag = Some(derived.typo_tag.clone());
            self.clip_expires_at = Some(Instant::now() + CLIPBOARD_TTL);
            Ok(derived.typo_tag)
        })();

        self.waiting_for_tap = false;
        res
    }

    pub fn derive_selected(&mut self, draw_waiting: &mut dyn FnMut(&mut Self)) {
        let Some(entry) = self.store.sites.get(self.selected).cloned() else {
            return self.set_error("No site selected.");
        };
        let Some(recipe) = entry.current_recipe().cloned() else {
            return self.set_error("Selected site has no active version recipe.");
        };

        let msg = format!("Tap your YubiKey for {} ({}, v{})...", entry.domain, entry.username, recipe.version);
        match self.derive_and_copy(&entry.domain, &entry.username, recipe.version, recipe.length, recipe.flags, msg, draw_waiting) {
            Ok(tag) => self.set_status(format!("[{tag}] Copied {} (v{})! Auto-clear in {}s.", entry.domain, recipe.version, CLIPBOARD_TTL.as_secs())),
            Err(e) => self.set_error(format!("{e}")),
        }
    }

    pub fn create_and_derive(&mut self, draw_waiting: &mut dyn FnMut(&mut Self)) {
        let Ok(length) = self.form.length.trim().parse::<u16>() else {
            self.set_error("Length must be a valid number.");
            self.screen = Screen::NewSite;
            return;
        };
        if let Err(e) = validate_recipe(length, self.form.flags) {
            self.set_error(format!("{e}"));
            self.screen = Screen::NewSite;
            return;
        }
        let (domain, username, flags) = (self.form.domain.clone(), self.form.username.clone(), self.form.flags);
        if let Err(e) = self.store.add_site(&domain, &username, length, flags) {
            return self.set_error(format!("{e}"));
        }

        let msg = format!("Tap your YubiKey to derive & save {domain}...");
        match self.derive_and_copy(&domain, &username, 1, length, flags, msg, draw_waiting) {
            Ok(tag) => {
                if let Err(e) = self.store.save(&self.store_path) {
                    return self.set_error(format!("{e}"));
                }
                self.selected = self.store.sites.len().saturating_sub(1);
                self.form = NewSiteForm::default();
                self.screen = Screen::Sites;
                self.set_status(format!("[{tag}] Saved & copied {domain} (v1)! Auto-clear in {}s.", CLIPBOARD_TTL.as_secs()));
            }
            Err(e) => {
                self.store.sites.pop();
                self.set_error(format!("{e}"));
            }
        }
    }

    pub fn start_rotate_old(&mut self, draw_waiting: &mut dyn FnMut(&mut Self)) {
        let Some(entry) = self.store.sites.get(self.selected).cloned() else {
            self.screen = Screen::Sites;
            return self.set_error("No site selected.");
        };
        let Some(old_recipe) = entry.current_recipe().cloned() else {
            self.screen = Screen::Sites;
            return self.set_error("Selected site has no active version.");
        };

        let msg = format!("Tap YubiKey for OLD {} (v{})...", entry.domain, old_recipe.version);
        match self.derive_and_copy(&entry.domain, &entry.username, old_recipe.version, old_recipe.length, old_recipe.flags, msg, draw_waiting) {
            Ok(tag) => {
                self.rotate_old_ver = Some(old_recipe.version);
                self.screen = Screen::RotateConfirmNew;
                self.set_status(format!("[{tag}] Copied OLD v{}. Paste it, then press Enter to derive NEW v{}.", old_recipe.version, old_recipe.version + 1));
            }
            Err(e) => {
                self.screen = Screen::Sites;
                self.set_error(format!("{e}"));
            }
        }
    }

    pub fn finish_rotate_new(&mut self, draw_waiting: &mut dyn FnMut(&mut Self)) {
        let Some(entry) = self.store.sites.get(self.selected).cloned() else {
            self.screen = Screen::Sites;
            return;
        };
        let Ok(new_len) = self.form.length.trim().parse::<u16>() else {
            self.set_error("Length must be a valid number.");
            self.screen = Screen::RotateConfig;
            return;
        };
        if let Err(e) = validate_recipe(new_len, self.form.flags) {
            self.set_error(format!("{e}"));
            self.screen = Screen::RotateConfig;
            return;
        }
        let next_ver = entry.current_version + 1;
        let new_flags = self.form.flags;
        let msg = format!("Tap YubiKey for NEW {} (v{next_ver})...", entry.domain);

        let res = self.derive_and_copy(&entry.domain, &entry.username, next_ver, new_len, new_flags, msg, draw_waiting)
            .and_then(|tag| {
                self.store.add_version(&entry.domain, &entry.username, new_len, new_flags)?;
                self.store.save(&self.store_path)?;
                Ok(tag)
            });

        self.rotate_old_ver = None;
        self.screen = Screen::Sites;
        match res {
            Ok(tag) => self.set_status(format!("[{tag}] Rotated {} to v{next_ver} and copied NEW! Auto-clear in {}s.", entry.domain, CLIPBOARD_TTL.as_secs())),
            Err(e) => self.set_error(format!("{e}")),
        }
    }

    pub fn try_init_slot2(&mut self, typed_overwrite: Option<&str>) {
        let res = (|| -> Result<()> {
            let mut yk = YubikitBackend::connect()?;
            if yk.is_slot2_configured()? && typed_overwrite.is_none() {
                // Ask for overwrite token first via UI before generating seed.
                let mut token_bytes = [0u8; 3];
                rand::fill(&mut token_bytes);
                self.overwrite_token = format!("OVERWRITE-{}", hex::encode(token_bytes));
                self.overwrite_input.clear();
                self.screen = Screen::InitOverwrite;
                return Ok(());
            }

            let mut backup_copy: Option<Zeroizing<String>> = None;
            let expected = self.overwrite_token.clone();
            run_init(
                &mut yk,
                true,
                |_| Ok(typed_overwrite == Some(expected.as_str())),
                |backup| {
                    backup_copy = Some(backup.clone());
                    Ok(())
                },
            )?;
            self.paper_backup = backup_copy;
            self.screen = Screen::InitBackup;
            self.set_status("Slot 2 flashed (Touch Required)! Write down your paper backup.");
            Ok(())
        })();

        if let Err(e) = res {
            self.set_error(format!("{e}"));
            self.screen = Screen::Sites;
        }
    }

    pub fn delete_selected(&mut self) {
        let Some(entry) = self.store.sites.get(self.selected).cloned() else {
            self.screen = Screen::Sites;
            return;
        };
        if self.store.remove_site(&entry.domain, &entry.username) {
            if let Err(e) = self.store.save(&self.store_path) {
                return self.set_error(format!("{e}"));
            }
            if !self.store.sites.is_empty() {
                self.selected = self.selected.min(self.store.sites.len() - 1);
            } else {
                self.selected = 0;
            }
            self.set_status(format!("Deleted {} ({}).", entry.domain, entry.username));
        }
        self.screen = Screen::Sites;
    }

    pub fn run_verify(&mut self, draw_waiting: &mut dyn FnMut(&mut Self)) {
        let parsed = match parse_paper_backup(&self.verify_input) {
            Ok(p) => p,
            Err(e) => {
                self.set_error(format!("Invalid paper backup: {e}"));
                return;
            }
        };
        self.verify_input = Zeroizing::new(String::new());

        self.waiting_for_tap = true;
        self.set_status("Tap your YubiKey to verify paper backup...");
        draw_waiting(self);

        let res = (|| -> Result<bool> {
            let mut yk = YubikitBackend::connect()?;
            verify_paper_seed(&mut yk, &parsed)
        })();

        self.waiting_for_tap = false;
        self.screen = Screen::Sites;
        match res {
            Ok(true) => self.set_status("Verified! Paper backup matches YubiKey Slot 2."),
            Ok(false) => self.set_error("Mismatch! Paper backup does NOT match YubiKey Slot 2."),
            Err(e) => self.set_error(format!("{e}")),
        }
    }
}
