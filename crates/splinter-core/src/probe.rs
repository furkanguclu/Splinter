//! Reachability checks used by `splinter test` and `splinter find`.
//!
//! A site is probed by resolving it through a clean resolver (so ISP DNS
//! poisoning does not hide the result), opening a TCP connection to port 443
//! and sending a TLS ClientHello with the site's name. If a ServerHello (or
//! a TLS alert from the server) comes back, the site is reachable. A reset,
//! a timeout or a silent close right after the ClientHello is the typical
//! sign of SNI-based DPI blocking.
//!
//! No TLS library is needed: the handshake is never completed.

use crate::fake;
use crate::rng::XorShift;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

/// Sites tried by default. The first entries are known-good controls used
/// to tell "blocked" apart from "no internet".
pub const CONTROL_SITES: &[&str] = &["www.google.com", "www.cloudflare.com"];

/// Sites that are, or have been, blocked by DPI in Turkey and elsewhere.
pub const DEFAULT_SITES: &[&str] = &[
    "discord.com",
    "gateway.discord.gg",
    "cdn.discordapp.com",
    "discord.gg",
    "www.roblox.com",
    "www.wattpad.com",
    "imgur.com",
    "pastebin.com",
    "archive.org",
    // Outer SNI used by Cloudflare's Encrypted Client Hello. If this one is
    // blocked, the ISP blocks ECH itself.
    "cloudflare-ech.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The server answered the ClientHello.
    Ok { ms: u64 },
    /// Connection reset right after the ClientHello.
    Reset,
    /// No answer within the timeout.
    Timeout,
    /// Connection closed without an answer.
    Closed,
    /// Something answered, but not with TLS (often an ISP block page).
    Unexpected,
    /// TCP connection to the IP failed (IP-level blocking or no internet).
    ConnectFailed(String),
    /// The name could not be resolved.
    DnsFailed(String),
}

impl Outcome {
    pub fn is_ok(&self) -> bool {
        matches!(self, Outcome::Ok { .. })
    }

    pub fn label(&self) -> String {
        match self {
            Outcome::Ok { ms } => format!("OK ({ms} ms)"),
            Outcome::Reset => "BLOCKED (reset)".into(),
            Outcome::Timeout => "BLOCKED (timeout)".into(),
            Outcome::Closed => "BLOCKED (closed)".into(),
            Outcome::Unexpected => "BLOCKED (not TLS)".into(),
            Outcome::ConnectFailed(e) => format!("NO CONNECTION ({e})"),
            Outcome::DnsFailed(e) => format!("DNS FAILED ({e})"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SiteResult {
    pub host: String,
    pub ip: Option<IpAddr>,
    pub outcome: Outcome,
}

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub timeout: Duration,
    /// Clean resolvers, tried in order.
    pub resolvers: Vec<SocketAddr>,
    /// Probe over IPv6 (AAAA records) instead of IPv4.
    pub ipv6: bool,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            resolvers: vec![
                SocketAddr::from(([77, 88, 8, 8], 1253)),
                SocketAddr::from(([77, 88, 8, 1], 1253)),
                SocketAddr::from(([1, 1, 1, 1], 53)),
            ],
            ipv6: false,
        }
    }
}

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;

/// Builds a DNS query for an A record.
pub fn build_query(host: &str, txid: u16) -> Vec<u8> {
    build_query_type(host, txid, TYPE_A)
}

/// Builds a DNS query for `qtype` (A or AAAA).
pub fn build_query_type(host: &str, txid: u16, qtype: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(32 + host.len());
    q.extend_from_slice(&txid.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    q
}

fn skip_name(p: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *p.get(i)?;
        if len & 0xc0 == 0xc0 {
            return Some(i + 2);
        }
        if len == 0 {
            return Some(i + 1);
        }
        i += 1 + usize::from(len);
    }
}

/// Extracts A records from a DNS response with the given transaction id.
pub fn parse_a_records(p: &[u8], txid: u16) -> Option<Vec<Ipv4Addr>> {
    parse_records(p, txid).map(|v| {
        v.into_iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(a) => Some(a),
                IpAddr::V6(_) => None,
            })
            .collect()
    })
}

/// Extracts A and AAAA records from a DNS response with the given transaction id.
pub fn parse_records(p: &[u8], txid: u16) -> Option<Vec<IpAddr>> {
    if p.len() < 12 || u16::from_be_bytes([p[0], p[1]]) != txid || p[2] & 0x80 == 0 {
        return None;
    }
    let qd = u16::from_be_bytes([p[4], p[5]]);
    let an = u16::from_be_bytes([p[6], p[7]]);
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(p, i)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        i = skip_name(p, i)?;
        let hdr = p.get(i..i + 10)?;
        let ty = u16::from_be_bytes([hdr[0], hdr[1]]);
        let len = usize::from(u16::from_be_bytes([hdr[8], hdr[9]]));
        i += 10;
        let data = p.get(i..i + len)?;
        if ty == TYPE_A && len == 4 {
            out.push(IpAddr::V4(Ipv4Addr::new(
                data[0], data[1], data[2], data[3],
            )));
        } else if ty == TYPE_AAAA && len == 16 {
            let mut a = [0u8; 16];
            a.copy_from_slice(data);
            out.push(IpAddr::V6(Ipv6Addr::from(a)));
        }
        i += len;
    }
    Some(out)
}

/// Resolves `host` to IPv4 addresses using a specific resolver.
pub fn resolve_with(
    host: &str,
    resolver: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<Ipv4Addr>> {
    resolve_type_with(host, resolver, timeout, TYPE_A).map(|v| {
        v.into_iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(a) => Some(a),
                IpAddr::V6(_) => None,
            })
            .collect()
    })
}

/// Resolves `host` to addresses of `qtype` (A or AAAA) using a specific resolver.
pub fn resolve_type_with(
    host: &str,
    resolver: SocketAddr,
    timeout: Duration,
    qtype: u16,
) -> io::Result<Vec<IpAddr>> {
    let bind: SocketAddr = if resolver.is_ipv6() {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let sock = UdpSocket::bind(bind)?;
    sock.set_read_timeout(Some(timeout))?;
    let txid = (XorShift::from_time().next_u64() & 0xffff) as u16;
    sock.send_to(&build_query_type(host, txid, qtype), resolver)?;
    let mut buf = [0u8; 1500];
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let (n, from) = sock.recv_from(&mut buf)?;
        if from != resolver {
            continue;
        }
        if let Some(mut ips) = parse_records(&buf[..n], txid) {
            ips.retain(|ip| ip.is_ipv6() == (qtype == TYPE_AAAA));
            return if ips.is_empty() {
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    if qtype == TYPE_AAAA {
                        "no AAAA record"
                    } else {
                        "no A record"
                    },
                ))
            } else {
                Ok(ips)
            };
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "DNS timeout"))
}

/// Resolves to an IPv6 address through the configured clean resolvers
/// (AAAA queries, sent over whatever transport the resolver uses).
pub fn resolve_v6(host: &str, cfg: &ProbeConfig) -> Result<Ipv6Addr, String> {
    let mut last = String::from("no resolver");
    for r in &cfg.resolvers {
        match resolve_type_with(host, *r, Duration::from_secs(2), TYPE_AAAA) {
            Ok(ips) => {
                if let Some(IpAddr::V6(a)) = ips.first() {
                    return Ok(*a);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(e.to_string()),
            Err(e) => last = e.to_string(),
        }
    }
    use std::net::ToSocketAddrs;
    if let Ok(mut addrs) = (host, 443).to_socket_addrs() {
        if let Some(IpAddr::V6(a)) = addrs.find(|a| a.is_ipv6()).map(|a| a.ip()) {
            return Ok(a);
        }
    }
    Err(last)
}

/// Resolves to an address of the family selected by `cfg.ipv6`.
pub fn resolve_any(host: &str, cfg: &ProbeConfig) -> Result<IpAddr, String> {
    if cfg.ipv6 {
        resolve_v6(host, cfg).map(IpAddr::V6)
    } else {
        resolve(host, cfg).map(IpAddr::V4)
    }
}

/// True if this machine has a route to the IPv6 internet. Sends nothing:
/// connecting a UDP socket only picks a source address.
pub fn has_ipv6() -> bool {
    let target: SocketAddr = (
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
        53,
    )
        .into();
    UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
        .and_then(|s| {
            s.connect(target)?;
            s.local_addr()
        })
        .is_ok_and(|a| match a.ip() {
            IpAddr::V6(v6) => is_global_v6(v6),
            IpAddr::V4(_) => false,
        })
}

/// Global unicast (2000::/3), which excludes link-local, ULA and loopback.
pub fn is_global_v6(a: Ipv6Addr) -> bool {
    a.segments()[0] & 0xe000 == 0x2000
}

/// Resolves through the configured clean resolvers.
pub fn resolve(host: &str, cfg: &ProbeConfig) -> Result<Ipv4Addr, String> {
    let mut last = String::from("no resolver");
    for r in &cfg.resolvers {
        match resolve_with(host, *r, Duration::from_secs(2)) {
            Ok(ips) => return Ok(ips[0]),
            Err(e) => last = e.to_string(),
        }
    }
    // Last resort: the system resolver (may be poisoned, but better than nothing).
    use std::net::ToSocketAddrs;
    if let Ok(mut addrs) = (host, 443).to_socket_addrs() {
        let found = addrs.find_map(|a| match a.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        });
        if let Some(ip) = found {
            return Ok(ip);
        }
    }
    Err(last)
}

fn classify_read_error(e: &io::Error) -> Outcome {
    match e.kind() {
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => Outcome::Reset,
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Outcome::Timeout,
        _ => Outcome::Closed,
    }
}

/// Classifies the first bytes the server sent back.
pub fn classify_answer(first: &[u8]) -> Outcome {
    match first {
        // Handshake record carrying ServerHello (type 2).
        [0x16, 0x03, _, _, _, 0x02, ..] => Outcome::Ok { ms: 0 },
        // Alert record: the real server answered, it just did not like our hello.
        [0x15, 0x03, ..] => Outcome::Ok { ms: 0 },
        [] => Outcome::Closed,
        _ => Outcome::Unexpected,
    }
}

/// Sends a ClientHello for `host` to `ip:443` and classifies the answer.
pub fn probe_tls(host: &str, ip: IpAddr, timeout: Duration) -> Outcome {
    let start = Instant::now();
    let mut stream = match TcpStream::connect_timeout(&SocketAddr::new(ip, 443), timeout) {
        Ok(s) => s,
        Err(e) => return Outcome::ConnectFailed(e.kind().to_string()),
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_nodelay(true);
    let hello = fake::client_hello(host, &mut XorShift::from_time());
    if let Err(e) = stream.write_all(&hello) {
        return classify_read_error(&e);
    }
    let mut buf = [0u8; 6];
    let mut got = 0;
    while got < buf.len() {
        match stream.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if got == 0 => return classify_read_error(&e),
            Err(_) => break,
        }
    }
    match classify_answer(&buf[..got]) {
        Outcome::Ok { .. } => Outcome::Ok {
            ms: start.elapsed().as_millis() as u64,
        },
        other => other,
    }
}

/// Resolves and probes one site (over IPv6 if `cfg.ipv6`).
pub fn probe_site(host: &str, cfg: &ProbeConfig) -> SiteResult {
    match resolve_any(host, cfg) {
        Ok(ip) => SiteResult {
            host: host.to_string(),
            ip: Some(ip),
            outcome: probe_tls(host, ip, cfg.timeout),
        },
        Err(e) => SiteResult {
            host: host.to_string(),
            ip: None,
            outcome: Outcome::DnsFailed(e),
        },
    }
}

/// Probes several sites in parallel. Results keep the input order.
pub fn probe_many(hosts: &[String], cfg: &ProbeConfig) -> Vec<SiteResult> {
    std::thread::scope(|s| {
        let handles: Vec<_> = hosts
            .iter()
            .map(|h| s.spawn(move || probe_site(h, cfg)))
            .collect();
        handles
            .into_iter()
            .zip(hosts)
            .map(|(j, h)| {
                j.join().unwrap_or_else(|_| SiteResult {
                    host: h.clone(),
                    ip: None,
                    outcome: Outcome::Closed,
                })
            })
            .collect()
    })
}

/// Probes sites whose IPs are already known (used by the strategy finder so
/// every round tests the same addresses).
pub fn probe_known(sites: &[(String, IpAddr)], timeout: Duration) -> Vec<Outcome> {
    std::thread::scope(|s| {
        let handles: Vec<_> = sites
            .iter()
            .map(|(h, ip)| s.spawn(move || probe_tls(h, *ip, timeout)))
            .collect();
        handles
            .into_iter()
            .map(|j| j.join().unwrap_or(Outcome::Closed))
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_shape() {
        let q = build_query("discord.com", 0x1234);
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(&q[12..], b"\x07discord\x03com\x00\x00\x01\x00\x01");
        assert!(crate::dns::looks_like_query(&q));
    }

    #[test]
    fn parses_answers_with_cname() {
        let mut r = build_query("www.example.com", 7);
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 2; // two answers
                  // CNAME -> example.com (pointer-based name)
        r.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x10]);
        // A 93.184.216.34
        r.extend_from_slice(&[0xc0, 0x10, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        assert_eq!(
            parse_a_records(&r, 7).unwrap(),
            vec![Ipv4Addr::new(93, 184, 216, 34)]
        );
        assert!(parse_a_records(&r, 8).is_none(), "wrong txid");
        assert!(parse_a_records(&r[..r.len() - 3], 7).is_none(), "truncated");
    }

    #[test]
    fn parses_aaaa_records() {
        let q = build_query_type("v6.example", 9, TYPE_AAAA);
        assert_eq!(&q[q.len() - 4..], &[0, 28, 0, 1]);
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 2;
        r.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        r.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        let all = parse_records(&r, 9).unwrap();
        assert_eq!(
            all,
            vec![
                "2001:db8::1".parse::<IpAddr>().unwrap(),
                "1.2.3.4".parse::<IpAddr>().unwrap()
            ]
        );
        assert_eq!(
            parse_a_records(&r, 9).unwrap(),
            vec![Ipv4Addr::new(1, 2, 3, 4)]
        );
    }

    #[test]
    fn global_v6() {
        assert!(is_global_v6("2a02:6b8::feed:ff".parse().unwrap()));
        assert!(!is_global_v6("fe80::1".parse().unwrap()));
        assert!(!is_global_v6("fd00::1".parse().unwrap()));
        assert!(!is_global_v6("::1".parse().unwrap()));
    }

    #[test]
    fn classifies_answers() {
        assert!(classify_answer(&[0x16, 0x03, 0x03, 0x00, 0x7a, 0x02]).is_ok());
        assert!(classify_answer(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02]).is_ok());
        assert_eq!(classify_answer(b"HTTP/1"), Outcome::Unexpected);
        assert_eq!(classify_answer(&[]), Outcome::Closed);
    }
}
