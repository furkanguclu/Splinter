//! `splinter.toml`, stored next to splinter.exe.

use anyhow::{Context, Result};
use splinter_core::Strategy;
use std::path::PathBuf;

pub const FILE_NAME: &str = "splinter.toml";

/// Directory that holds splinter.exe (and WinDivert, the config and the log).
pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn path() -> PathBuf {
    exe_dir().join(FILE_NAME)
}

/// Loads the saved strategy, if any.
pub fn load() -> Result<Option<Strategy>> {
    let p = path();
    if !p.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
    let s = toml::from_str(&text).with_context(|| format!("parsing {}", p.display()))?;
    Ok(Some(s))
}

/// The saved strategy, or the `turkey` preset.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn load_or_default() -> Strategy {
    match load() {
        Ok(Some(s)) => s,
        Ok(None) => Strategy::preset("turkey").expect("built-in preset"),
        Err(e) => {
            log::warn!("{e:#}; using the turkey preset");
            Strategy::preset("turkey").expect("built-in preset")
        }
    }
}

pub fn save(s: &Strategy, note: &str) -> Result<PathBuf> {
    let p = path();
    let body = toml::to_string_pretty(s)?;
    let text = format!("# Splinter settings. {note}\n# Delete this file to go back to the `turkey` preset.\n\n{body}");
    std::fs::write(&p, text).with_context(|| format!("writing {}", p.display()))?;
    Ok(p)
}
