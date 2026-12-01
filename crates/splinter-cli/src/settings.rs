//! App preferences (`splinter-app.toml`), per-network strategy profiles
//! (`splinter-networks.toml`) and the small status file the service writes
//! for the app (`splinter-status.txt`). All live next to splinter.exe.

#![cfg_attr(not(windows), allow(dead_code))]

use crate::config;
use crate::netwatch::NetId;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use splinter_core::Strategy;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const APP_FILE: &str = "splinter-app.toml";
pub const NETWORKS_FILE: &str = "splinter-networks.toml";
pub const STATUS_FILE: &str = "splinter-status.txt";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    En,
    Tr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    Dark,
    Light,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    /// UI language. Unset: follow the Windows display language.
    pub language: Option<Lang>,
    pub theme: Theme,
    /// Restart the engine (and the service) by itself after a failure.
    pub auto_reconnect: bool,
    /// When the computer joins a network without a saved profile, run the
    /// strategy finder for it automatically.
    pub auto_find_on_network_change: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            language: None,
            theme: Theme::Dark,
            auto_reconnect: true,
            auto_find_on_network_change: true,
        }
    }
}

fn app_path() -> PathBuf {
    config::exe_dir().join(APP_FILE)
}

/// Loads the app settings; missing or broken files give the defaults.
pub fn load() -> AppSettings {
    std::fs::read_to_string(app_path())
        .ok()
        .and_then(|t| match toml::from_str(&t) {
            Ok(s) => Some(s),
            Err(e) => {
                log::warn!("{APP_FILE}: {e}; using defaults");
                None
            }
        })
        .unwrap_or_default()
}

pub fn save(s: &AppSettings) -> Result<()> {
    let p = app_path();
    let body = toml::to_string_pretty(s)?;
    std::fs::write(&p, format!("# Splinter app preferences.\n\n{body}"))
        .with_context(|| format!("writing {}", p.display()))
}

// ---- per-network profiles ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkProfile {
    /// Human-readable network name (Wi-Fi name or adapter).
    #[serde(default)]
    pub label: String,
    /// How the strategy was chosen.
    #[serde(default)]
    pub note: String,
    pub strategy: Strategy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Profiles {
    pub networks: BTreeMap<String, NetworkProfile>,
}

fn networks_path() -> PathBuf {
    config::exe_dir().join(NETWORKS_FILE)
}

pub fn load_profiles() -> Profiles {
    std::fs::read_to_string(networks_path())
        .ok()
        .and_then(|t| match toml::from_str(&t) {
            Ok(p) => Some(p),
            Err(e) => {
                log::warn!("{NETWORKS_FILE}: {e}; ignoring saved networks");
                None
            }
        })
        .unwrap_or_default()
}

fn save_profiles(p: &Profiles) -> Result<()> {
    let path = networks_path();
    let body = toml::to_string_pretty(p)?;
    let text = format!(
        "# Settings Splinter found for each network it has seen.\n\
         # Delete an entry (or the file) to make Splinter search again on that network.\n\n{body}"
    );
    std::fs::write(&path, text).with_context(|| format!("writing {}", path.display()))
}

/// The saved strategy for a network, if any.
pub fn profile_for(net: &NetId) -> Option<NetworkProfile> {
    load_profiles().networks.remove(&net.key)
}

/// Remembers `strategy` as the one to use on `net`.
pub fn save_profile(net: &NetId, strategy: &Strategy, note: &str) -> Result<()> {
    let mut p = load_profiles();
    p.networks.insert(
        net.key.clone(),
        NetworkProfile {
            label: net.label.clone(),
            note: note.to_string(),
            strategy: strategy.clone(),
        },
    );
    save_profiles(&p)
}

/// Forgets every saved network. Returns how many there were.
pub fn forget_profiles() -> Result<usize> {
    let n = load_profiles().networks.len();
    let p = networks_path();
    if p.exists() {
        std::fs::remove_file(&p).with_context(|| format!("removing {}", p.display()))?;
    }
    Ok(n)
}

/// The strategy to run on `net`: its profile, else splinter.toml, else `turkey`.
pub fn strategy_for(net: Option<&NetId>) -> (Strategy, String) {
    if let Some(prof) = net.and_then(profile_for) {
        let label = if prof.label.is_empty() {
            "this network".to_string()
        } else {
            prof.label.clone()
        };
        return (prof.strategy, format!("saved profile for {label}"));
    }
    let source = if config::path().exists() {
        config::FILE_NAME.to_string()
    } else {
        "turkey preset".to_string()
    };
    (config::load_or_default(), source)
}

// ---- status written by the service ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SvcPhase {
    /// No status (never ran, or unreadable).
    #[default]
    Unknown,
    Running,
    /// Searching settings for a new network.
    Finding,
    /// Stopped on request (not a crash).
    Stopped,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SvcStatus {
    pub phase: SvcPhase,
    pub network: String,
}

fn status_path() -> PathBuf {
    config::exe_dir().join(STATUS_FILE)
}

pub fn write_status(phase: SvcPhase, network: &str) {
    let word = match phase {
        SvcPhase::Unknown => "unknown",
        SvcPhase::Running => "running",
        SvcPhase::Finding => "finding",
        SvcPhase::Stopped => "stopped",
    };
    let _ = std::fs::write(
        status_path(),
        format!("phase={word}\nnetwork={}\n", network.replace('\n', " ")),
    );
}

pub fn parse_status(text: &str) -> SvcStatus {
    let mut st = SvcStatus::default();
    for line in text.lines() {
        match line.split_once('=') {
            Some(("phase", v)) => {
                st.phase = match v.trim() {
                    "running" => SvcPhase::Running,
                    "finding" => SvcPhase::Finding,
                    "stopped" => SvcPhase::Stopped,
                    _ => SvcPhase::Unknown,
                }
            }
            Some(("network", v)) => st.network = v.trim().to_string(),
            _ => {}
        }
    }
    st
}

pub fn read_status() -> SvcStatus {
    std::fs::read_to_string(status_path())
        .map(|t| parse_status(&t))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_roundtrip_and_defaults() {
        let s = AppSettings {
            language: Some(Lang::Tr),
            theme: Theme::Light,
            auto_reconnect: false,
            auto_find_on_network_change: true,
        };
        let text = toml::to_string_pretty(&s).unwrap();
        assert!(text.contains("language = \"tr\""), "{text}");
        assert!(text.contains("theme = \"light\""), "{text}");
        assert_eq!(toml::from_str::<AppSettings>(&text).unwrap(), s);
        let d: AppSettings = toml::from_str("").unwrap();
        assert_eq!(d, AppSettings::default());
        assert!(d.auto_reconnect && d.auto_find_on_network_change);
    }

    #[test]
    fn profiles_roundtrip() {
        let mut p = Profiles::default();
        p.networks.insert(
            "if12-192.168.1-Home".into(),
            NetworkProfile {
                label: "Home".into(),
                note: "found".into(),
                strategy: Strategy::preset("chain").unwrap(),
            },
        );
        let text = toml::to_string_pretty(&p).unwrap();
        assert_eq!(toml::from_str::<Profiles>(&text).unwrap(), p);
    }

    #[test]
    fn status_parsing() {
        let st = parse_status("phase=finding\nnetwork=Home Wi-Fi\n");
        assert_eq!(st.phase, SvcPhase::Finding);
        assert_eq!(st.network, "Home Wi-Fi");
        assert_eq!(parse_status("garbage").phase, SvcPhase::Unknown);
    }
}
