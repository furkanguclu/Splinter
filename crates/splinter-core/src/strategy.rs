//! Strategy configuration and built-in presets.
//!
//! A [`Strategy`] holds one *base* TCP desync profile (the flat fields) and an
//! optional [`chain`](Strategy::chain) of [`ChainRule`]s. Like zapret's
//! `--new` profiles, the first rule whose host/port/protocol conditions match
//! a connection decides how that connection is desynced; connections that
//! match no rule use the base profile.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
use std::str::FromStr;

/// Where to cut the first TLS/HTTP segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marker {
    /// Fixed byte offset from the start of the payload.
    Abs(usize),
    /// First byte of the host name (TLS SNI or HTTP `Host`).
    Host,
    /// Middle of the host name.
    MidHost,
    /// Byte after the end of the host name.
    EndHost,
    /// First byte of the second-level domain (`example` in `www.example.com`).
    Sld,
    /// Middle of the second-level domain.
    MidSld,
}

/// A split position: a [`Marker`] plus a signed byte offset.
///
/// Text form (used in `splinter.toml` and on the command line): `2`, `host`,
/// `midhost`, `endhost`, `sld`, `midsld`, optionally followed by `+N` or `-N`,
/// e.g. `midsld+1`. `sni`, `midsni` and `endsni` are accepted as aliases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SplitPos {
    pub marker: Marker,
    pub offset: i32,
}

impl SplitPos {
    pub const fn abs(n: usize) -> Self {
        Self {
            marker: Marker::Abs(n),
            offset: 0,
        }
    }

    pub const fn at(marker: Marker) -> Self {
        Self { marker, offset: 0 }
    }

    /// Resolves the position inside a payload. `host` is the byte range of
    /// the host name in the payload, if one was found. Returns `None` when
    /// the marker needs a host name that is not there, or the result is not
    /// strictly inside the payload.
    pub fn resolve(&self, len: usize, host: Option<(usize, &str)>) -> Option<usize> {
        let base = match self.marker {
            Marker::Abs(n) => n,
            m => {
                let (start, name) = host?;
                match m {
                    Marker::Host => start,
                    Marker::MidHost => start + name.len() / 2,
                    Marker::EndHost => start + name.len(),
                    Marker::Sld | Marker::MidSld => {
                        let (s, l) = sld_range(name);
                        if m == Marker::Sld {
                            start + s
                        } else {
                            start + s + l / 2
                        }
                    }
                    Marker::Abs(_) => unreachable!(),
                }
            }
        };
        let pos = i64::try_from(base).ok()? + i64::from(self.offset);
        let pos = usize::try_from(pos).ok()?;
        (pos > 0 && pos < len).then_some(pos)
    }
}

/// Byte range (start, length) of the second-level domain inside `name`.
/// For `www.example.com` that is `example`; for a bare `localhost` the whole name.
fn sld_range(name: &str) -> (usize, usize) {
    let name = name.trim_end_matches('.');
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return (0, name.len());
    }
    let sld = labels[labels.len() - 2];
    let start: usize = labels[..labels.len() - 2].iter().map(|l| l.len() + 1).sum();
    (start, sld.len())
}

impl fmt::Display for SplitPos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.marker {
            Marker::Abs(n) => write!(f, "{n}")?,
            Marker::Host => f.write_str("host")?,
            Marker::MidHost => f.write_str("midhost")?,
            Marker::EndHost => f.write_str("endhost")?,
            Marker::Sld => f.write_str("sld")?,
            Marker::MidSld => f.write_str("midsld")?,
        }
        match self.offset {
            0 => Ok(()),
            o if o > 0 => write!(f, "+{o}"),
            o => write!(f, "{o}"),
        }
    }
}

impl FromStr for SplitPos {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let t = s.trim().to_ascii_lowercase();
        let (head, offset) = match t.find(['+', '-']) {
            Some(i) if i > 0 => {
                let o: i32 = t[i..]
                    .trim_start_matches('+')
                    .parse()
                    .map_err(|_| format!("bad offset in split position `{s}`"))?;
                (&t[..i], o)
            }
            _ => (t.as_str(), 0),
        };
        let marker = match head {
            "host" | "sni" => Marker::Host,
            "midhost" | "midsni" => Marker::MidHost,
            "endhost" | "endsni" => Marker::EndHost,
            "sld" => Marker::Sld,
            "midsld" => Marker::MidSld,
            n => Marker::Abs(n.parse().map_err(|_| {
                format!("unknown split position `{s}` (use a number, host, midhost, endhost, sld or midsld)")
            })?),
        };
        Ok(SplitPos { marker, offset })
    }
}

impl TryFrom<String> for SplitPos {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<SplitPos> for String {
    fn from(p: SplitPos) -> String {
        p.to_string()
    }
}

/// Extra ways to make decoy packets reach the DPI box but not the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Fooling {
    /// Wrong TCP checksum: the server's OS drops the decoy.
    BadSum,
    /// Sequence number far behind the window: the server ignores the decoy.
    BadSeq,
    /// No ACK flag: servers drop data segments without ACK.
    NoAck,
}

impl FromStr for Fooling {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "badsum" | "bad-sum" => Ok(Fooling::BadSum),
            "badseq" | "bad-seq" => Ok(Fooling::BadSeq),
            "noack" | "no-ack" | "datanoack" => Ok(Fooling::NoAck),
            _ => Err(format!(
                "unknown fooling `{s}` (use badsum, badseq or noack)"
            )),
        }
    }
}

impl fmt::Display for Fooling {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Fooling::BadSum => "badsum",
            Fooling::BadSeq => "badseq",
            Fooling::NoAck => "noack",
        })
    }
}

/// Application protocol of a connection, for [`ChainRule`] matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum L7 {
    Tls,
    Http,
    /// QUIC Initial packets (UDP 443). Their server name is encrypted, so
    /// only rules without `hosts` can match them.
    Quic,
    /// Other UDP traffic Splinter handles (Discord voice discovery).
    Udp,
}

/// How the first TLS ClientHello / HTTP request of a connection is reshaped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Desync {
    /// Split after this many bytes (0 = no split). Ignored if `split_pos` is set.
    pub split_at: usize,
    /// Split inside the host name instead of at `split_at`. Ignored if `split_pos` is set.
    pub split_at_sni: bool,
    /// Several split positions (zapret `multisplit`). Overrides the two above.
    pub split_pos: Vec<SplitPos>,
    /// Send the parts last-to-first (`disorder` / `multidisorder`).
    pub reverse: bool,
    /// TTL (hop limit) of decoy packets.
    pub fake_ttl: Option<u8>,
    /// Pick the decoy TTL per server: hops to the server (learned from its
    /// SYN-ACK) minus this value. Falls back to `fake_ttl` while unknown.
    pub auto_ttl: Option<u8>,
    /// Extra decoy fooling methods.
    pub fooling: Vec<Fooling>,
    /// How many times each decoy is sent (0 and 1 both mean once).
    pub fake_repeats: u8,
    /// Precede every split part with a fooled decoy of the same size (zapret `fakedsplit`).
    pub fake_split: bool,
    /// HTTP: write the header name as `hoSt:` instead of `Host:`.
    pub host_case: bool,
    /// HTTP: mix the case of the host name (`ExAmPlE.cOm`).
    pub host_mix: bool,
    /// TLS: split the ClientHello's TLS record into several records at these
    /// positions (zapret `tlsrec`). Numbers count from the start of the
    /// record body (after the 5-byte record header); markers such as
    /// `midsld` point into the host name as usual.
    pub tlsrec_pos: Vec<SplitPos>,
}

impl Default for Desync {
    fn default() -> Self {
        Self {
            split_at: 0,
            split_at_sni: false,
            split_pos: Vec::new(),
            reverse: false,
            fake_ttl: None,
            auto_ttl: None,
            fooling: Vec::new(),
            fake_repeats: 1,
            fake_split: false,
            host_case: false,
            host_mix: false,
            tlsrec_pos: Vec::new(),
        }
    }
}

impl Desync {
    /// True if decoy packets are sent.
    pub fn sends_decoys(&self) -> bool {
        self.fake_ttl.is_some() || self.auto_ttl.is_some() || !self.fooling.is_empty()
    }

    /// True if the payload is split at all.
    pub fn splits(&self) -> bool {
        !self.split_pos.is_empty() || self.split_at > 0 || self.split_at_sni
    }

    /// True if UDP decoys can be fooled: by TTL, or by a wrong checksum.
    /// (Sequence and ACK fooling do not exist for UDP.)
    pub fn udp_decoys(&self) -> bool {
        self.fake_ttl.is_some()
            || self.auto_ttl.is_some()
            || self.fooling.contains(&Fooling::BadSum)
    }

    /// True if this profile changes anything.
    pub fn active(&self) -> bool {
        self.splits() || self.sends_decoys() || self.host_case || self.host_mix || self.tlsrec()
    }

    /// True if TLS records are split.
    pub fn tlsrec(&self) -> bool {
        !self.tlsrec_pos.is_empty()
    }

    /// Offsets in a TLS payload of `len` bytes where a new record starts,
    /// ascending and unique. `host` is the SNI and its offset in the payload.
    /// Numeric positions count from the record body (`1` = after its first
    /// byte); only cuts strictly inside the body are returned.
    pub fn tlsrec_points(&self, len: usize, host: Option<(usize, &str)>) -> Vec<usize> {
        let h = crate::tls::RECORD_HEADER;
        let mut v: Vec<usize> = self
            .tlsrec_pos
            .iter()
            .filter_map(|p| {
                let p = match p.marker {
                    Marker::Abs(n) => SplitPos {
                        marker: Marker::Abs(n.saturating_add(h)),
                        offset: p.offset,
                    },
                    _ => *p,
                };
                p.resolve(len, host)
            })
            .filter(|&c| c > h)
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Byte offsets where a payload of `len` bytes is cut, strictly inside
    /// it, ascending and unique. `host` is the host name and its offset.
    pub fn cut_points(&self, len: usize, host: Option<(usize, &str)>) -> Vec<usize> {
        let mut v: Vec<usize> = if !self.split_pos.is_empty() {
            self.split_pos
                .iter()
                .filter_map(|p| p.resolve(len, host))
                .collect()
        } else if self.split_at_sni {
            // Inside the host name, else at the fixed offset.
            SplitPos::at(Marker::MidHost)
                .resolve(len, host)
                .or_else(|| SplitPos::abs(self.split_at).resolve(len, host))
                .into_iter()
                .collect()
        } else {
            SplitPos::abs(self.split_at)
                .resolve(len, host)
                .into_iter()
                .collect()
        };
        v.sort_unstable();
        v.dedup();
        v
    }
}

/// One link of a strategy chain: a desync profile for matching connections.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChainRule {
    /// Free-form label shown in logs.
    pub name: String,
    /// Host names (suffix match: `discord.com` also matches `cdn.discord.com`).
    /// Empty: any host.
    pub hosts: Vec<String>,
    /// Destination TCP ports. Empty: any port the strategy handles.
    pub ports: Vec<u16>,
    /// `tls` and/or `http`. Empty: both.
    pub protocols: Vec<L7>,
    /// What to do with matching connections.
    pub desync: Desync,
}

/// True if `host` is `pattern` or a subdomain of it (case-insensitive).
pub fn host_matches(host: &str, pattern: &str) -> bool {
    let host = host.trim_end_matches('.');
    let pattern = pattern.trim_start_matches("*.").trim_end_matches('.');
    if pattern.is_empty() {
        return false;
    }
    if host.len() == pattern.len() {
        return host.eq_ignore_ascii_case(pattern);
    }
    host.len() > pattern.len()
        && host.as_bytes()[host.len() - pattern.len() - 1] == b'.'
        && host[host.len() - pattern.len()..].eq_ignore_ascii_case(pattern)
}

impl ChainRule {
    pub fn matches(&self, proto: L7, port: u16, host: Option<&str>) -> bool {
        if !self.protocols.is_empty() && !self.protocols.contains(&proto) {
            return false;
        }
        if !self.ports.is_empty() && !self.ports.contains(&port) {
            return false;
        }
        if self.hosts.is_empty() {
            return true;
        }
        host.is_some_and(|h| self.hosts.iter().any(|p| host_matches(h, p)))
    }
}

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
    /// Several split positions (zapret `multisplit`), e.g. `["1", "midsld"]`.
    /// Overrides `split_at` / `split_at_sni`.
    pub split_pos: Vec<SplitPos>,
    /// Decoy TTL = hops to the server minus this value (zapret `autottl`).
    pub auto_ttl: Option<u8>,
    /// Extra decoy fooling: `badsum`, `badseq`, `noack`.
    pub fooling: Vec<Fooling>,
    /// Send each decoy this many times.
    pub fake_repeats: u8,
    /// Precede every split part with a decoy of the same size (zapret `fakedsplit`).
    pub fake_split: bool,
    /// HTTP: `hoSt:` header name.
    pub host_case: bool,
    /// HTTP: mixed-case host name.
    pub host_mix: bool,
    /// TLS record split positions (zapret `tlsrec`), e.g. `["midsld"]`.
    /// Numbers count from the start of the record body.
    pub tlsrec_pos: Vec<SplitPos>,
    /// Extra TCP ports treated like 443 (TLS). Ports of chain rules are added automatically.
    pub extra_tls_ports: Vec<u16>,
    /// Drop QUIC (HTTP/3) Initial packets so browsers fall back to TCP.
    pub block_quic: bool,
    /// Send a low-TTL decoy before QUIC Initial packets and Discord voice
    /// "IP discovery" packets (needs `fake_ttl`).
    pub udp_fake: bool,
    pub dns: DnsRedirect,
    /// DNS-over-HTTPS resolvers (tried in order). When set, every DNS query
    /// of the system is answered over HTTPS; `dns` is only used as fallback.
    pub doh: Vec<String>,
    /// Per-host / per-port desync profiles, checked in order before the base
    /// profile (the flat fields above).
    pub chain: Vec<ChainRule>,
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
            split_pos: Vec::new(),
            auto_ttl: None,
            fooling: Vec::new(),
            fake_repeats: 1,
            fake_split: false,
            host_case: false,
            host_mix: false,
            tlsrec_pos: Vec::new(),
            extra_tls_ports: Vec::new(),
            block_quic: false,
            udp_fake: false,
            dns: DnsRedirect::default(),
            doh: Vec::new(),
            chain: Vec::new(),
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
/// SNI, so they cannot be blocked by name. Three independent operators over
/// IPv4, then Cloudflare and Google over IPv6 (used when IPv4 ones fail, e.g.
/// on IPv6-only or IPv4-filtered networks).
pub fn default_doh() -> Vec<String> {
    [
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query",
        "https://9.9.9.9/dns-query",
        "https://[2606:4700:4700::1111]/dns-query",
        "https://[2001:4860:4860::8888]/dns-query",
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
        name: "multidisorder",
        summary: "Split at byte 1 and in the middle of the domain, parts sent last-to-first, no decoys",
    },
    PresetInfo {
        name: "fake-badseq",
        summary: "2-byte reverse split + decoys with a wrong sequence number (no TTL tuning needed)",
    },
    PresetInfo {
        name: "autottl",
        summary: "2-byte reverse split + decoys whose TTL is picked per server from its hop count",
    },
    PresetInfo {
        name: "chain",
        summary: "turkey for most sites, heavier fake + multidisorder chain for Discord and Roblox (experimental)",
    },
    PresetInfo {
        name: "tlsrec",
        summary: "Split the TLS record in the middle of the domain + encrypted DNS; no decoys, no reordering",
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
            "multidisorder" => Some(Strategy {
                split_at: 0,
                split_pos: vec![SplitPos::abs(1), SplitPos::at(Marker::MidSld)],
                fake_ttl: None,
                ..turkey
            }),
            "fake-badseq" => Some(Strategy {
                fake_ttl: None,
                fooling: vec![Fooling::BadSeq],
                ..turkey
            }),
            "autottl" => Some(Strategy {
                auto_ttl: Some(1),
                ..turkey
            }),
            "chain" => Some(Strategy {
                chain: vec![ChainRule {
                    name: "discord-roblox".into(),
                    hosts: [
                        "discord.com",
                        "discord.gg",
                        "discordapp.com",
                        "discordapp.net",
                        "discord.media",
                        "roblox.com",
                        "rbxcdn.com",
                    ]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                    ports: Vec::new(),
                    protocols: vec![L7::Tls],
                    desync: Desync {
                        split_pos: vec![SplitPos::abs(1), SplitPos::at(Marker::MidSld)],
                        reverse: true,
                        fake_ttl: Some(5),
                        fooling: vec![Fooling::BadSeq],
                        fake_repeats: 2,
                        ..Desync::default()
                    },
                }],
                ..turkey
            }),
            "tlsrec" => Some(Strategy {
                split_at: 0,
                reverse: false,
                fake_ttl: None,
                udp_fake: false,
                tlsrec_pos: vec![SplitPos::at(Marker::MidSld)],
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

    /// Plain-DNS servers to fall back to when every DoH resolver fails:
    /// the redirect targets, then Yandex on port 1253, IPv6 last.
    ///
    /// While DoH is active, servers on port 53 are left out: the main filter
    /// captures every outbound UDP 53 packet, so Splinter's own fallback
    /// query would be captured and handed back to DoH, looping forever.
    pub fn plain_dns_fallback(&self) -> Vec<SocketAddr> {
        let mut v: Vec<SocketAddr> = self.dns.v4.map(SocketAddr::V4).into_iter().collect();
        v.push(SocketAddr::from(([77, 88, 8, 1], 1253)));
        v.extend(self.dns.v6.map(SocketAddr::V6));
        if !self.doh.is_empty() {
            v.retain(|a| a.port() != crate::dns::DNS_PORT);
        }
        let mut seen = Vec::with_capacity(v.len());
        v.retain(|a| {
            let new = !seen.contains(a);
            seen.push(*a);
            new
        });
        v
    }

    /// True if UDP decoys will actually be sent.
    pub fn udp_fake_enabled(&self) -> bool {
        self.udp_fake
            && (self.desync().udp_decoys()
                || self.chain.iter().any(|r| {
                    let udp = r.protocols.is_empty()
                        || r.protocols.contains(&L7::Quic)
                        || r.protocols.contains(&L7::Udp);
                    udp && r.hosts.is_empty() && r.desync.udp_decoys()
                }))
    }

    /// The base desync profile (used for connections no chain rule matches).
    pub fn desync(&self) -> Desync {
        Desync {
            split_at: self.split_at,
            split_at_sni: self.split_at_sni,
            split_pos: self.split_pos.clone(),
            reverse: self.reverse,
            fake_ttl: self.fake_ttl,
            auto_ttl: self.auto_ttl,
            fooling: self.fooling.clone(),
            fake_repeats: self.fake_repeats,
            fake_split: self.fake_split,
            host_case: self.host_case,
            host_mix: self.host_mix,
            tlsrec_pos: self.tlsrec_pos.clone(),
        }
    }

    /// Profiles that can apply: the base one and every chain rule's.
    fn all_desyncs(&self) -> impl Iterator<Item = Desync> + '_ {
        std::iter::once(self.desync()).chain(self.chain.iter().map(|r| r.desync.clone()))
    }

    /// True if any TCP manipulation is active.
    pub fn tcp_enabled(&self) -> bool {
        (self.https || self.http) && self.all_desyncs().any(|d| d.active())
    }

    /// True if any profile learns hop counts from SYN-ACKs.
    /// (UDP decoys can use learned hop counts too, but never trigger learning.)
    pub fn needs_syn_ack(&self) -> bool {
        self.tcp_enabled() && self.all_desyncs().any(|d| d.auto_ttl.is_some())
    }

    /// True if any profile splits TLS records. Such connections change
    /// length on the wire, so every later packet of them (both ways) must go
    /// through the engine to have its sequence/ACK numbers translated.
    pub fn tracks_flows(&self) -> bool {
        self.https && self.all_desyncs().any(|d| d.tlsrec())
    }

    /// TCP ports on which TLS ClientHellos are handled: 443, `extra_tls_ports`
    /// and the ports of chain rules (except 80), sorted and deduplicated.
    pub fn tls_ports(&self) -> Vec<u16> {
        let mut v = vec![443];
        v.extend(&self.extra_tls_ports);
        v.extend(
            self.chain
                .iter()
                .filter(|r| r.protocols.is_empty() || r.protocols.contains(&L7::Tls))
                .flat_map(|r| r.ports.iter().copied()),
        );
        v.retain(|&p| p != 80 && p != 0);
        v.sort_unstable();
        v.dedup();
        v
    }

    /// The desync profile for one connection: the first matching chain
    /// rule, else the base profile. Returns the rule name too ("" for base).
    pub fn desync_for(&self, proto: L7, port: u16, host: Option<&str>) -> (Desync, &str) {
        match self.chain.iter().find(|r| r.matches(proto, port, host)) {
            Some(r) => (r.desync.clone(), r.name.as_str()),
            None => (self.desync(), ""),
        }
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
        assert_eq!(s.doh.len(), 5);
        assert!(s.doh[3].contains("2606:4700"), "IPv6 DoH after IPv4 ones");
    }

    #[test]
    fn split_pos_text_form() {
        for (text, want) in [
            ("2", SplitPos::abs(2)),
            ("host", SplitPos::at(Marker::Host)),
            ("sni", SplitPos::at(Marker::Host)),
            ("midsni", SplitPos::at(Marker::MidHost)),
            ("EndHost", SplitPos::at(Marker::EndHost)),
            ("sld", SplitPos::at(Marker::Sld)),
            (
                "midsld+1",
                SplitPos {
                    marker: Marker::MidSld,
                    offset: 1,
                },
            ),
            (
                "endhost-2",
                SplitPos {
                    marker: Marker::EndHost,
                    offset: -2,
                },
            ),
        ] {
            let p: SplitPos = text.parse().unwrap();
            assert_eq!(p, want, "{text}");
            assert_eq!(p.to_string().parse::<SplitPos>().unwrap(), p);
        }
        assert!("nope".parse::<SplitPos>().is_err());
        assert!("midsld+x".parse::<SplitPos>().is_err());
        assert!("-1".parse::<SplitPos>().is_err());
    }

    #[test]
    fn split_pos_resolution() {
        // "....www.example.com...." with the name at offset 4.
        let host = Some((4usize, "www.example.com"));
        let len = 40;
        let r = |t: &str| t.parse::<SplitPos>().unwrap().resolve(len, host);
        assert_eq!(r("2"), Some(2));
        assert_eq!(r("host"), Some(4));
        assert_eq!(r("midhost"), Some(4 + 7));
        assert_eq!(r("endhost"), Some(4 + 15));
        assert_eq!(r("sld"), Some(4 + 4));
        assert_eq!(r("midsld"), Some(4 + 4 + 3));
        assert_eq!(r("midsld+1"), Some(4 + 4 + 4));
        assert_eq!(r("0"), None, "split at 0 is no split");
        assert_eq!(r("40"), None, "split at the end is no split");
        assert_eq!(SplitPos::at(Marker::Host).resolve(len, None), None);
        assert_eq!(sld_range("localhost"), (0, 9));
        assert_eq!(sld_range("discord.com"), (0, 7));
        assert_eq!(sld_range("a.b.discord.com."), (4, 7));
    }

    #[test]
    fn fooling_parse() {
        assert_eq!("badseq".parse::<Fooling>().unwrap(), Fooling::BadSeq);
        assert_eq!("BADSUM".parse::<Fooling>().unwrap(), Fooling::BadSum);
        assert_eq!("datanoack".parse::<Fooling>().unwrap(), Fooling::NoAck);
        assert!("md5".parse::<Fooling>().is_err());
    }

    #[test]
    fn host_matching() {
        assert!(host_matches("discord.com", "discord.com"));
        assert!(host_matches("cdn.Discord.com", "discord.com"));
        assert!(host_matches("a.discord.com", "*.discord.com"));
        assert!(!host_matches("notdiscord.com", "discord.com"));
        assert!(!host_matches("discord.com.evil", "discord.com"));
        assert!(!host_matches("discord.com", ""));
    }

    #[test]
    fn chain_selects_first_matching_rule() {
        let s = Strategy::preset("chain").unwrap();
        let (d, name) = s.desync_for(L7::Tls, 443, Some("gateway.discord.gg"));
        assert_eq!(name, "discord-roblox");
        assert_eq!(d.fooling, vec![Fooling::BadSeq]);
        let (d, name) = s.desync_for(L7::Tls, 443, Some("example.com"));
        assert_eq!(name, "");
        assert_eq!(d, s.desync());
        // Rule is TLS-only.
        assert_eq!(s.desync_for(L7::Http, 80, Some("discord.com")).1, "");
        // No host: a rule with hosts never matches.
        assert_eq!(s.desync_for(L7::Tls, 443, None).1, "");
    }

    #[test]
    fn plain_fallback_never_uses_port_53_with_doh() {
        let mut s = Strategy::preset("turkey").unwrap();
        s.dns.v4 = Some("1.1.1.1:53".parse().unwrap());
        s.dns.v6 = Some("[2606:4700:4700::1111]:53".parse().unwrap());
        let fb = s.plain_dns_fallback();
        assert!(fb.iter().all(|a| a.port() != 53), "{fb:?}");
        assert_eq!(fb, vec!["77.88.8.1:1253".parse().unwrap()]);
        // Without DoH, port 53 is fine: queries go out unprocessed.
        s.doh.clear();
        assert_eq!(s.plain_dns_fallback().len(), 3);
        // Duplicates are dropped.
        s.dns.v4 = Some("77.88.8.1:1253".parse().unwrap());
        s.dns.v6 = None;
        assert_eq!(s.plain_dns_fallback().len(), 1);
    }

    #[test]
    fn udp_rules_and_ports() {
        let s = Strategy {
            fake_ttl: None,
            udp_fake: true,
            chain: vec![ChainRule {
                ports: vec![8443],
                protocols: vec![L7::Quic],
                desync: Desync {
                    fake_ttl: Some(4),
                    ..Desync::default()
                },
                ..ChainRule::default()
            }],
            ..Strategy::preset("turkey").unwrap()
        };
        assert!(s.udp_fake_enabled(), "a QUIC rule enables UDP decoys");
        assert_eq!(
            s.tls_ports(),
            vec![443],
            "QUIC-only rule ports are not TCP ports"
        );
        assert_eq!(s.desync_for(L7::Quic, 443, None).1, "");
        let mut no = s.clone();
        no.chain[0].hosts = vec!["x.com".into()];
        assert!(!no.udp_fake_enabled(), "host rules never match QUIC");
    }

    #[test]
    fn tcp_enabled_by_chain_only() {
        let s = Strategy {
            chain: vec![ChainRule {
                ports: vec![8443, 80],
                desync: Desync {
                    split_at: 1,
                    ..Desync::default()
                },
                ..ChainRule::default()
            }],
            ..Strategy::default()
        };
        assert!(s.tcp_enabled());
        assert!(!s.needs_syn_ack());
        assert_eq!(s.tls_ports(), vec![443, 8443]);
        assert!(!Strategy::default().tcp_enabled());
        assert!(Strategy::preset("autottl").unwrap().needs_syn_ack());
    }

    #[test]
    fn desync_cut_points() {
        let host = Some((10usize, "www.example.com"));
        let d = Desync {
            split_at: 2,
            split_at_sni: true,
            ..Desync::default()
        };
        assert_eq!(d.cut_points(50, host), vec![10 + 7]);
        assert_eq!(d.cut_points(50, None), vec![2], "falls back to split_at");
        let d = Desync {
            split_at: 2,
            split_pos: vec![
                SplitPos::at(Marker::MidSld),
                SplitPos::abs(1),
                SplitPos::abs(1),
                SplitPos::abs(99),
            ],
            ..Desync::default()
        };
        assert_eq!(d.cut_points(50, host), vec![1, 10 + 4 + 3]);
        assert_eq!(d.cut_points(50, None), vec![1]);
        assert!(Desync::default().cut_points(50, host).is_empty());
        assert!(!Desync::default().active());
        assert!(Desync {
            fooling: vec![Fooling::BadSum],
            ..Desync::default()
        }
        .sends_decoys());
    }

    #[test]
    fn toml_roundtrip() {
        let s = Strategy::preset("turkey").unwrap();
        let text = toml::to_string(&s).unwrap();
        assert!(text.contains("77.88.8.8:1253"), "{text}");
        let back: Strategy = toml::from_str(&text).unwrap();
        assert_eq!(back, s);
        // Chains and new fields survive a roundtrip too.
        let c = Strategy::preset("chain").unwrap();
        let text = toml::to_string_pretty(&c).unwrap();
        assert!(text.contains("midsld"), "{text}");
        assert!(text.contains("badseq"), "{text}");
        assert_eq!(toml::from_str::<Strategy>(&text).unwrap(), c);
        let hand: Strategy = toml::from_str(
            "split_pos = [\"1\", \"midsld+1\"]\nfooling = [\"badsum\"]\n\n[[chain]]\nhosts = [\"x.com\"]\n[chain.desync]\nsplit_at = 3\n",
        )
        .unwrap();
        assert_eq!(hand.split_pos.len(), 2);
        assert_eq!(hand.chain[0].desync.split_at, 3);
        assert_eq!(hand.chain[0].desync.fake_repeats, 1);
        // Missing fields fall back to defaults.
        let partial: Strategy = toml::from_str("split_at = 3").unwrap();
        assert_eq!(partial.split_at, 3);
        assert!(partial.https);
    }

    #[test]
    fn tlsrec_positions() {
        let d = Desync {
            tlsrec_pos: vec![
                "1".parse().unwrap(),
                "midsld".parse().unwrap(),
                "sni+1".parse().unwrap(),
            ],
            ..Desync::default()
        };
        assert!(d.active() && d.tlsrec());
        assert!(!d.splits() && !d.sends_decoys());
        // Host "www.example.com" at offset 100 of a 300-byte payload.
        let host = Some((100, "www.example.com"));
        // 1 → after the first body byte (5 + 1); midsld → 100 + 4 + 3; sni+1 → 101.
        assert_eq!(d.tlsrec_points(300, host), vec![6, 101, 107]);
        // Without a host only the numeric position is left.
        assert_eq!(d.tlsrec_points(300, None), vec![6]);
        // Positions inside the record header or past the end are dropped.
        let d = Desync {
            tlsrec_pos: vec![
                "0".parse().unwrap(),
                "host-200".parse().unwrap(),
                "500".parse().unwrap(),
            ],
            ..Desync::default()
        };
        assert!(d.tlsrec_points(300, host).is_empty());
    }

    #[test]
    fn tlsrec_preset_and_flow_tracking() {
        let s = Strategy::preset("tlsrec").unwrap();
        assert_eq!(s.tlsrec_pos, vec![SplitPos::at(Marker::MidSld)]);
        assert!(s.fake_ttl.is_none() && s.auto_ttl.is_none() && s.fooling.is_empty());
        assert!(!s.reverse && s.split_pos.is_empty() && s.split_at == 0);
        assert!(!s.doh.is_empty());
        assert!(s.tcp_enabled() && s.tracks_flows());
        assert_eq!(s.desync().tlsrec_pos, s.tlsrec_pos);
        assert!(!Strategy::preset("turkey").unwrap().tracks_flows());
        // A chain rule alone can turn it on.
        let c = Strategy {
            chain: vec![ChainRule {
                hosts: vec!["x.com".into()],
                desync: Desync {
                    tlsrec_pos: vec![SplitPos::abs(1)],
                    ..Desync::default()
                },
                ..ChainRule::default()
            }],
            ..Strategy::preset("dns-only").unwrap()
        };
        assert!(!c.tracks_flows(), "https off");
        assert!(Strategy { https: true, ..c }.tracks_flows());
    }
}
