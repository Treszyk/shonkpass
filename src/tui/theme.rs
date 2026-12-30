use std::fs;
use std::path::PathBuf;

use ratatui::style::Color;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Theme {
    pub primary: [u8; 3],
    pub accent: [u8; 3],
    pub waiting: [u8; 3],
    pub success: [u8; 3],
    pub danger: [u8; 3],
    pub muted: [u8; 3],
    pub highlight_bg: [u8; 3],
    pub border_sites: [u8; 3],
    pub border_clipboard: [u8; 3],
}

impl Default for Theme {
    fn default() -> Self {
        Self {
            primary: [0, 136, 204],
            accent: [86, 204, 242],
            waiting: [255, 193, 7],
            success: [76, 217, 100],
            danger: [255, 95, 86],
            muted: [130, 145, 165],
            highlight_bg: [16, 48, 72],
            border_sites: [0, 136, 204],
            border_clipboard: [80, 90, 105],
        }
    }
}

impl Theme {
    pub fn load_or_default(store_path: &std::path::Path) -> Self {
        let Some(dir) = store_path.parent() else {
            return Self::default();
        };
        let theme_path: PathBuf = dir.join("theme.json");
        let Ok(raw) = fs::read_to_string(theme_path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn primary(&self) -> Color {
        Color::Rgb(self.primary[0], self.primary[1], self.primary[2])
    }
    pub fn accent(&self) -> Color {
        Color::Rgb(self.accent[0], self.accent[1], self.accent[2])
    }
    pub fn waiting(&self) -> Color {
        Color::Rgb(self.waiting[0], self.waiting[1], self.waiting[2])
    }
    pub fn success(&self) -> Color {
        Color::Rgb(self.success[0], self.success[1], self.success[2])
    }
    pub fn danger(&self) -> Color {
        Color::Rgb(self.danger[0], self.danger[1], self.danger[2])
    }
    pub fn muted(&self) -> Color {
        Color::Rgb(self.muted[0], self.muted[1], self.muted[2])
    }
    pub fn highlight_bg(&self) -> Color {
        Color::Rgb(self.highlight_bg[0], self.highlight_bg[1], self.highlight_bg[2])
    }
    pub fn border_sites(&self) -> Color {
        Color::Rgb(self.border_sites[0], self.border_sites[1], self.border_sites[2])
    }
    pub fn border_clipboard(&self) -> Color {
        Color::Rgb(
            self.border_clipboard[0],
            self.border_clipboard[1],
            self.border_clipboard[2],
        )
    }
}
