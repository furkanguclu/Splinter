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
    /// "Connect when Windows starts", chosen before the service exists.
    /// Used when the service is installed on the first connect.
    pub start_with_windows: Option<bool>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            language: None,
            theme: Theme::Dark,
            auto_reconnect: true,
            auto_find_on_network_change: true,
            start_with_windows: None,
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
    /// When it was saved (Unix seconds; 0 for entries from older versions).
    /// A `splinter.toml` edited after this wins over the profile.
    #[serde(default)]
    pub saved_at: u64,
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
            saved_at: unix_now(),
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

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Last modification of `splinter.toml` (Unix seconds), if it exists.
fn config_mtime() -> Option<u64> {
    let m = std::fs::metadata(config::path()).ok()?.modified().ok()?;
    Some(
        m.duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    )
}

/// Where the running settings come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Source {
    /// The built-in `turkey` preset.
    #[default]
    Default,
    /// `splinter.toml`.
    Custom,
    /// The profile saved for the current network.
    Network,
}

impl Source {
    fn word(self) -> &'static str {
        match self {
            Source::Default => "default",
            Source::Custom => "custom",
            Source::Network => "network",
        }
    }

    fn parse(w: &str) -> Self {
        match w {
            "custom" => Source::Custom,
            "network" => Source::Network,
            _ => Source::Default,
        }
    }
}

/// Picks the source from the profile's save time and `splinter.toml`'s
/// modification time: the more recent one wins (a profile wins a tie, since
/// `splinter find` writes both, the file first).
pub fn choose_source(profile_saved: Option<u64>, config_modified: Option<u64>) -> Source {
    match (profile_saved, config_modified) {
        (Some(p), Some(c)) if c > p => Source::Custom,
        (Some(_), _) => Source::Network,
        (None, Some(_)) => Source::Custom,
        (None, None) => Source::Default,
    }
}

/// The strategy to run on `net` and a description of where it came from:
/// the network's profile or `splinter.toml`, whichever is newer, else the
/// `turkey` preset.
pub fn strategy_for(net: Option<&NetId>) -> (Strategy, String, Source) {
    let profile = net.and_then(profile_for);
    match choose_source(profile.as_ref().map(|p| p.saved_at), config_mtime()) {
        Source::Network => {
            let prof = profile.expect("chosen only when present");
            let label = if prof.label.is_empty() {
                "this network".to_string()
            } else {
                prof.label.clone()
            };
            (
                prof.strategy,
                format!("saved profile for {label}"),
                Source::Network,
            )
        }
        Source::Custom => (
            config::load_or_default(),
            config::FILE_NAME.to_string(),
            Source::Custom,
        ),
        Source::Default => (
            config::load_or_default(),
            "turkey preset".to_string(),
            Source::Default,
        ),
    }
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
    /// Where the service's running settings came from.
    pub source: Source,
}

fn status_path() -> PathBuf {
    config::exe_dir().join(STATUS_FILE)
}

pub fn write_status(phase: SvcPhase, network: &str, source: Source) {
    let word = match phase {
        SvcPhase::Unknown => "unknown",
        SvcPhase::Running => "running",
        SvcPhase::Finding => "finding",
        SvcPhase::Stopped => "stopped",
    };
    let _ = std::fs::write(
        status_path(),
        format!(
            "phase={word}\nnetwork={}\nsource={}\n",
            network.replace('\n', " "),
            source.word()
        ),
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
            Some(("source", v)) => st.source = Source::parse(v.trim()),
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
            start_with_windows: Some(false),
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
                saved_at: 1_800_000_000,
                strategy: Strategy::preset("chain").unwrap(),
            },
        );
        let text = toml::to_string_pretty(&p).unwrap();
        assert_eq!(toml::from_str::<Profiles>(&text).unwrap(), p);
    }

    #[test]
    fn newer_settings_win() {
        assert_eq!(choose_source(None, None), Source::Default);
        assert_eq!(choose_source(None, Some(5)), Source::Custom);
        assert_eq!(choose_source(Some(10), None), Source::Network);
        assert_eq!(choose_source(Some(10), Some(10)), Source::Network, "tie");
        assert_eq!(
            choose_source(Some(10), Some(11)),
            Source::Custom,
            "edited later"
        );
        assert_eq!(
            choose_source(Some(0), Some(1)),
            Source::Custom,
            "old profile"
        );
    }

    #[test]
    fn status_parsing() {
        let st = parse_status("phase=finding\nnetwork=Home Wi-Fi\nsource=network\n");
        assert_eq!(st.phase, SvcPhase::Finding);
        assert_eq!(st.network, "Home Wi-Fi");
        assert_eq!(st.source, Source::Network);
        assert_eq!(parse_status("garbage").phase, SvcPhase::Unknown);
    }
}
