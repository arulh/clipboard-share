use std::{fs, io::ErrorKind, path::Path};

use anyhow::{Context, Result};
use serde::Deserialize;

/// `~/.config/clipshare/config.toml`. Every setting is optional.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub port: u16,
    /// Show the start of the copied text in the notification. Off by default because
    /// clipboards often hold passwords, and notifications can appear on the lock screen.
    pub show_preview: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: 8443,
            show_preview: false,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => {
                toml::from_str(&text).with_context(|| format!("reading {}", path.display()))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }
}
