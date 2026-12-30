use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::crypto::{CharsetFlags, normalize_domain, validate_recipe};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteVersion {
    pub version: u32,
    pub length: u16,
    pub flags: CharsetFlags,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteEntry {
    pub domain: String,
    pub username: String,
    pub current_version: u32,
    pub versions: Vec<SiteVersion>,
}

impl SiteEntry {
    pub fn current_recipe(&self) -> Option<&SiteVersion> {
        self.versions
            .iter()
            .find(|v| v.version == self.current_version)
    }

    pub fn version_recipe(&self, version: u32) -> Option<&SiteVersion> {
        self.versions.iter().find(|v| v.version == version)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteStore {
    pub sites: Vec<SiteEntry>,
}

impl SiteStore {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read store at {}", path.display()))?;
        let store: Self = serde_json::from_str(&raw)
            .with_context(|| format!("invalid JSON in store at {}", path.display()))?;
        Ok(store)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| anyhow!("store path has no parent directory: {}", path.display()))?;
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }

        let json = serde_json::to_string_pretty(self)?;
        let tmp_path = path.with_extension("json.tmp");

        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("failed to open temp store {}", tmp_path.display()))?;
        file.write_all(json.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp_path, path)
            .with_context(|| format!("failed to replace store at {}", path.display()))?;
        Ok(())
    }

    pub fn find(&self, domain: &str, username: &str) -> Option<&SiteEntry> {
        let norm = normalize_domain(domain);
        self.sites
            .iter()
            .find(|s| s.domain == norm && s.username == username)
    }

    pub fn add_site(
        &mut self,
        domain: &str,
        username: &str,
        length: u16,
        flags: CharsetFlags,
    ) -> Result<&SiteEntry> {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            bail!("domain cannot be empty");
        }
        if username.is_empty() {
            bail!("username cannot be empty");
        }
        validate_recipe(length, flags)?;
        if self.find(&norm, username).is_some() {
            bail!("entry already exists for {norm} ({username})");
        }

        self.sites.push(SiteEntry {
            domain: norm,
            username: username.to_string(),
            current_version: 1,
            versions: vec![SiteVersion {
                version: 1,
                length,
                flags,
            }],
        });
        Ok(self.sites.last().expect("just pushed"))
    }

    pub fn add_version(
        &mut self,
        domain: &str,
        username: &str,
        length: u16,
        flags: CharsetFlags,
    ) -> Result<u32> {
        validate_recipe(length, flags)?;
        let norm = normalize_domain(domain);
        let entry = self
            .sites
            .iter_mut()
            .find(|s| s.domain == norm && s.username == username)
            .ok_or_else(|| anyhow!("no entry found for {norm} ({username})"))?;

        let next_ver = entry
            .versions
            .iter()
            .map(|v| v.version)
            .max()
            .unwrap_or(entry.current_version)
            .checked_add(1)
            .ok_or_else(|| anyhow!("version counter overflow"))?;

        entry.versions.push(SiteVersion {
            version: next_ver,
            length,
            flags,
        });
        entry.current_version = next_ver;
        Ok(next_ver)
    }

    pub fn remove_site(&mut self, domain: &str, username: &str) -> bool {
        let norm = normalize_domain(domain);
        let before = self.sites.len();
        self.sites
            .retain(|s| !(s.domain == norm && s.username == username));
        self.sites.len() != before
    }
}

pub fn default_store_path() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("APPDATA")
            .ok_or_else(|| anyhow!("APPDATA environment variable is not set"))?;
        return Ok(PathBuf::from(base).join("shonkpass").join("sites.json"));
    }

    #[cfg(not(windows))]
    {
        let base = if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            PathBuf::from(xdg)
        } else {
            let home = std::env::var_os("HOME")
                .ok_or_else(|| anyhow!("HOME environment variable is not set"))?;
            PathBuf::from(home).join(".config")
        };
        Ok(base.join("shonkpass").join("sites.json"))
    }
}
