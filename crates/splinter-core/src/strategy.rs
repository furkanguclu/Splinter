//! Strategy configuration and built-in presets.

use serde::{Deserialize, Serialize};
use std::net::{SocketAddrV4, SocketAddrV6};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsRedirect {
    pub v4: Option<SocketAddrV4>,
    pub v6: Option<SocketAddrV6>,
}

impl DnsRedirect {
    pub fn enabled(&self) -> bool {
        self.v4.is_some() || self.v6.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Strategy {
    /// Handle TLS ClientHello on port 443.
    pub https: bool,
    /// Handle plain HTTP requests on port 80.
    pub http: bool,
    /// Split the first data segment after this many bytes (0 = no split).
    pub split_at: usize,
    /// Split inside the TLS SNI host name instead of at a fixed offset
    /// (falls back to `split_at` when no SNI is found).
    pub split_at_sni: bool,
    /// Send the second part of the split first.
    pub reverse: bool,
    /// Send a decoy request with this TTL before the real one.
    pub fake_ttl: Option<u8>,
    /// Host name used in decoy requests.
    pub fake_host: String,
    /// Drop QUIC (HTTP/3) Initial packets so browsers fall back to TCP.
    pub block_quic: bool,
    /// Send a low-TTL decoy before QUIC Initial packets and Discord voice
    /// "IP discovery" packets (needs `fake_ttl`).
    pub udp_fake: bool,
    pub dns: DnsRedirect,
    /// DNS-over-HTTPS resolvers (tried in order). When set, every DNS query
    /// of the system is answered over HTTPS; `dns` is only used as fallback.
    pub doh: Vec<String>,
}

impl Default for Strategy {
    fn default() -> Self {
        Self {
            https: true,
            http: true,
            split_at: 0,
            split_at_sni: false,
            reverse: false,
            fake_ttl: None,
            fake_host: "www.w3.org".to_string(),
            block_quic: false,
            udp_fake: false,
            dns: DnsRedirect::default(),
            doh: Vec::new(),
        }
    }
}

/// Yandex DNS on its alternative port, as used by the GoodbyeDPI Turkey scripts.
pub fn yandex_dns_1253() -> DnsRedirect {
    DnsRedirect {
        v4: Some(SocketAddrV4::new([77, 88, 8, 8].into(), 1253)),
        v6: Some(SocketAddrV6::new(
            "2a02:6b8::feed:ff".parse().unwrap(),
            1253,
            0,
            0,
        )),
    }
}

/// Default DoH resolvers. IP-literal URLs need no bootstrap DNS and send no
/// SNI, so they cannot be blocked by name. Three independent operators.
pub fn default_doh() -> Vec<String> {
    [
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query",
        "https://9.9.9.9/dns-query",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

pub struct PresetInfo {
    pub name: &'static str,
    pub summary: &'static str,
}

pub const PRESETS: &[PresetInfo] = &[
    PresetInfo {
        name: "turkey",
        summary: "2-byte reverse split + TTL 5 decoys + encrypted DNS (DoH, falls back to 77.88.8.8:1253) (default)",
    },
    PresetInfo {
        name: "turkey-nofake",
        summary: "Like turkey but without the decoy packet (try if some sites get slow)",
    },
    PresetInfo {
        name: "turkey-plaindns",
        summary: "Like turkey but plain DNS redirect to 77.88.8.8:1253 instead of DoH",
    },
    PresetInfo {
        name: "dns-only",
        summary: "Only DNS redirection to 77.88.8.8:1253, no TCP tricks",
    },
];

impl Strategy {
    pub fn preset(name: &str) -> Option<Strategy> {
        let turkey = Strategy {
            split_at: 2,
            reverse: true,
            fake_ttl: Some(5),
            udp_fake: true,
            dns: yandex_dns_1253(),
            doh: default_doh(),
            ..Strategy::default()
        };
        match name {
            "turkey" => Some(turkey),
            "turkey-plaindns" => Some(Strategy {
                doh: Vec::new(),
                ..turkey
            }),
            "turkey-nofake" => Some(Strategy {
                fake_ttl: None,
                ..turkey
            }),
            "dns-only" => Some(Strategy {
                https: false,
                http: false,
                dns: yandex_dns_1253(),
                doh: default_doh(),
                ..Strategy::default()
            }),
            _ => None,
        }
    }

    /// True if DNS queries are intercepted at all (DoH or redirect).
    pub fn dns_enabled(&self) -> bool {
        !self.doh.is_empty() || self.dns.enabled()
    }

    /// True if UDP decoys will actually be sent.
    pub fn udp_fake_enabled(&self) -> bool {
        self.udp_fake && self.fake_ttl.is_some()
    }

    /// True if any TCP manipulation is active.
    pub fn tcp_enabled(&self) -> bool {
        (self.https || self.http)
            && (self.split_at > 0 || self.split_at_sni || self.fake_ttl.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_presets_resolve() {
        for p in PRESETS {
            assert!(Strategy::preset(p.name).is_some(), "{}", p.name);
        }
        assert!(Strategy::preset("nope").is_none());
    }

    #[test]
    fn turkey_matches_goodbyedpi_turkey_service() {
        let s = Strategy::preset("turkey").unwrap();
        assert_eq!(s.split_at, 2);
        assert!(s.reverse);
        assert_eq!(s.fake_ttl, Some(5));
        assert_eq!(s.dns.v4.unwrap().to_string(), "77.88.8.8:1253");
        assert_eq!(s.dns.v6.unwrap().to_string(), "[2a02:6b8::feed:ff]:1253");
        assert!(!s.block_quic);
        assert!(s.udp_fake_enabled());
        assert_eq!(s.doh.len(), 3);
    }

    #[test]
    fn toml_roundtrip() {
        let s = Strategy::preset("turkey").unwrap();
        let text = toml::to_string(&s).unwrap();
        assert!(text.contains("77.88.8.8:1253"), "{text}");
        let back: Strategy = toml::from_str(&text).unwrap();
        assert_eq!(back, s);
        // Missing fields fall back to defaults.
        let partial: Strategy = toml::from_str("split_at = 3").unwrap();
        assert_eq!(partial.split_at, 3);
        assert!(partial.https);
    }
}
