//! UDP DNS redirection with a small NAT table, and the message helpers a
//! DNS answer cache needs.
//!
//! Outgoing queries to port 53 are rewritten to a configured resolver on a
//! non-standard port (for example Yandex DNS on 1253), which ISP-level port
//! 53 interception does not touch. Replies are rewritten back so the OS sees
//! them as coming from the resolver it originally asked.
//!
//! The cache helpers ([`CacheKey`], [`cache_ttl`], [`cached_reply`]) parse
//! DNS messages by hand (no extra dependency) and never panic on malformed
//! input.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

pub const DNS_PORT: u16 = 53;

pub fn txid(p: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes([*p.first()?, *p.get(1)?]))
}

/// Standard query: QR = 0, opcode = 0, at least one question.
pub fn looks_like_query(p: &[u8]) -> bool {
    p.len() >= 12
        && p[2] & 0x80 == 0
        && (p[2] >> 3) & 0x0f == 0
        && u16::from_be_bytes([p[4], p[5]]) >= 1
}

/// Any response: QR = 1.
pub fn looks_like_response(p: &[u8]) -> bool {
    p.len() >= 12 && p[2] & 0x80 != 0
}

// ---- answer cache helpers ----

/// Shortest time a positive answer is cached (even if its TTL is lower).
pub const CACHE_MIN_TTL: u32 = 5;
/// Longest time a positive answer is cached.
pub const CACHE_MAX_TTL: u32 = 3600;
/// How long NXDOMAIN / NODATA answers are cached.
pub const CACHE_NEGATIVE_TTL: u32 = 15;

const TYPE_OPT: u16 = 41;
const RCODE_NXDOMAIN: u8 = 3;
/// Upper bound on labels / compression jumps, against malicious loops.
const MAX_LABELS: usize = 128;

fn be16(p: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*p.get(at)?, *p.get(at + 1)?]))
}

fn count(p: &[u8], at: usize) -> Option<usize> {
    be16(p, at).map(usize::from)
}

/// Position after the (possibly compressed) name starting at `pos`.
fn skip_name(p: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..MAX_LABELS {
        let len = *p.get(pos)?;
        match len & 0xc0 {
            0xc0 => {
                p.get(pos + 1)?;
                return Some(pos + 2);
            }
            0x00 => {
                pos += 1;
                if len == 0 {
                    return Some(pos);
                }
                pos += usize::from(len);
                if pos > p.len() {
                    return None;
                }
            }
            _ => return None, // reserved label types
        }
    }
    None
}

/// What a cached answer is stored under: the question, with the name
/// lowercased (DNS names are case-insensitive).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Wire-format name (length-prefixed labels), ASCII-lowercased.
    pub name: Vec<u8>,
    pub qtype: u16,
    pub qclass: u16,
}

impl CacheKey {
    /// The key of a query or response with exactly one, uncompressed question.
    pub fn of(msg: &[u8]) -> Option<CacheKey> {
        if msg.len() < 12 || count(msg, 4)? != 1 {
            return None;
        }
        let mut pos = 12;
        let mut name = Vec::new();
        for _ in 0..MAX_LABELS {
            let len = *msg.get(pos)?;
            if len & 0xc0 != 0 {
                return None; // questions are not compressed in practice
            }
            let end = pos + 1 + usize::from(len);
            name.extend_from_slice(msg.get(pos..end)?);
            pos = end;
            if len == 0 {
                let qtype = be16(msg, pos)?;
                let qclass = be16(msg, pos + 2)?;
                name.make_ascii_lowercase();
                return Some(CacheKey {
                    name,
                    qtype,
                    qclass,
                });
            }
        }
        None
    }
}

/// End of the question section (start of the answer records).
fn question_end(msg: &[u8]) -> Option<usize> {
    if count(msg, 4)? != 1 {
        return None;
    }
    let end = skip_name(msg, 12)? + 4;
    (end <= msg.len()).then_some(end)
}

/// Visits every resource record after the question: `f(section, type, ttl_offset)`
/// where section is 0 = answer, 1 = authority, 2 = additional.
/// Returns `None` if the message is malformed.
fn for_each_record(msg: &[u8], mut f: impl FnMut(usize, u16, usize)) -> Option<()> {
    let counts = [count(msg, 6)?, count(msg, 8)?, count(msg, 10)?];
    let mut pos = question_end(msg)?;
    for (section, &n) in counts.iter().enumerate() {
        for _ in 0..n {
            pos = skip_name(msg, pos)?;
            let rtype = be16(msg, pos)?;
            let ttl_at = pos + 4;
            let rdlen = count(msg, pos + 8)?;
            pos += 10 + rdlen;
            if pos > msg.len() {
                return None;
            }
            f(section, rtype, ttl_at);
        }
    }
    Some(())
}

fn ttl_at(msg: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([msg[at], msg[at + 1], msg[at + 2], msg[at + 3]])
}

/// How long `answer` may be cached, or `None` if it must not be:
/// truncated (TC), SERVFAIL / REFUSED / other errors, malformed messages,
/// or anything but one question.
///
/// Positive answers: the lowest record TTL, clamped to
/// [`CACHE_MIN_TTL`]..=[`CACHE_MAX_TTL`]. NXDOMAIN and NODATA:
/// [`CACHE_NEGATIVE_TTL`].
pub fn cache_ttl(answer: &[u8]) -> Option<u32> {
    if !looks_like_response(answer) || answer[2] & 0x02 != 0 {
        return None; // not a response, or truncated
    }
    let rcode = answer[3] & 0x0f;
    let mut min: Option<u32> = None;
    for_each_record(answer, |section, rtype, at| {
        if section < 2 && rtype != TYPE_OPT {
            let t = ttl_at(answer, at);
            min = Some(min.map_or(t, |m| m.min(t)));
        }
    })?;
    match rcode {
        RCODE_NXDOMAIN => Some(CACHE_NEGATIVE_TTL),
        0 if count(answer, 6)? == 0 => Some(CACHE_NEGATIVE_TTL), // NODATA
        0 => Some(min?.clamp(CACHE_MIN_TTL, CACHE_MAX_TTL)),
        _ => None,
    }
}

/// Builds the reply to `query` from a cached `answer` stored `elapsed_secs`
/// ago: transaction id and question bytes (including the asker's letter
/// case) are taken from the query, and every record TTL is lowered by the
/// time spent in the cache (never below zero). OPT records are left alone.
pub fn cached_reply(answer: &[u8], query: &[u8], elapsed_secs: u32) -> Option<Vec<u8>> {
    let q_end = question_end(query)?;
    let a_end = question_end(answer)?;
    if q_end != a_end || CacheKey::of(query)? != CacheKey::of(answer)? {
        return None;
    }
    let mut out = answer.to_vec();
    out[..2].copy_from_slice(query.get(..2)?);
    out[12..q_end].copy_from_slice(&query[12..q_end]);
    let mut ttls = Vec::new();
    for_each_record(&out, |_, rtype, at| {
        if rtype != TYPE_OPT {
            ttls.push(at);
        }
    })?;
    for at in ttls {
        let t = ttl_at(&out, at).saturating_sub(elapsed_secs);
        out[at..at + 4].copy_from_slice(&t.to_be_bytes());
    }
    Some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    local: SocketAddr,
    txid: u16,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    original_server: SocketAddr,
    seen: Instant,
}

/// Maps (local socket, transaction id) to the resolver the OS meant to ask.
pub struct DnsNat {
    table: HashMap<Key, Entry>,
    timeout: Duration,
    last_sweep: Option<Instant>,
}

impl Default for DnsNat {
    fn default() -> Self {
        Self::new(Duration::from_secs(30))
    }
}

impl DnsNat {
    pub fn new(timeout: Duration) -> Self {
        Self {
            table: HashMap::new(),
            timeout,
            last_sweep: None,
        }
    }

    pub fn len(&self) -> usize {
        self.table.len()
    }

    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    fn sweep(&mut self, now: Instant) {
        match self.last_sweep {
            Some(t) if now.duration_since(t) < self.timeout => {}
            _ => {
                let timeout = self.timeout;
                self.table
                    .retain(|_, e| now.duration_since(e.seen) < timeout);
                self.last_sweep = Some(now);
            }
        }
    }

    pub fn track(
        &mut self,
        local: SocketAddr,
        original_server: SocketAddr,
        txid: u16,
        now: Instant,
    ) {
        self.sweep(now);
        self.table.insert(
            Key { local, txid },
            Entry {
                original_server,
                seen: now,
            },
        );
    }

    /// Returns the original resolver for a reply arriving at `local`.
    pub fn lookup(&mut self, local: SocketAddr, txid: u16, now: Instant) -> Option<SocketAddr> {
        self.sweep(now);
        self.table
            .get(&Key { local, txid })
            .filter(|e| now.duration_since(e.seen) < self.timeout)
            .map(|e| e.original_server)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{dns_query, dns_response};

    #[test]
    fn classifies_packets() {
        assert!(looks_like_query(&dns_query(1)));
        assert!(!looks_like_response(&dns_query(1)));
        assert!(looks_like_response(&dns_response(1)));
        assert!(!looks_like_query(&dns_response(1)));
        assert!(!looks_like_query(&[0; 5]));
    }

    /// Response to `dns_query` with `records` as (type, ttl, rdata) in the
    /// answer section, plus an OPT record in the additional section.
    fn response(txid: u16, rcode: u8, records: &[(u16, u32, &[u8])]) -> Vec<u8> {
        let mut r = dns_query(txid);
        r[2] = 0x81;
        r[3] = 0x80 | rcode;
        r[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        r[10..12].copy_from_slice(&1u16.to_be_bytes()); // arcount: OPT
        for (ty, ttl, data) in records {
            r.extend_from_slice(&[0xc0, 0x0c]);
            r.extend_from_slice(&ty.to_be_bytes());
            r.extend_from_slice(&[0, 1]);
            r.extend_from_slice(&ttl.to_be_bytes());
            r.extend_from_slice(&(data.len() as u16).to_be_bytes());
            r.extend_from_slice(data);
        }
        // OPT: root name, type 41, class = UDP size, "TTL" = flags.
        r.extend_from_slice(&[0, 0, 41, 0x10, 0x00, 0, 0, 0x80, 0, 0, 0]);
        r
    }

    #[test]
    fn cache_key_ignores_case_and_txid() {
        let a = dns_query(1);
        let mut b = dns_query(2);
        b[13..20].copy_from_slice(b"ExAmPlE");
        assert_eq!(CacheKey::of(&a), CacheKey::of(&b));
        let k = CacheKey::of(&a).unwrap();
        assert_eq!(k.name, b"\x07example\x03com\x00");
        assert_eq!((k.qtype, k.qclass), (1, 1));
        // AAAA is a different key.
        let mut aaaa = dns_query(1);
        let n = aaaa.len();
        aaaa[n - 3] = 28;
        assert_ne!(CacheKey::of(&aaaa), CacheKey::of(&a));
        assert!(CacheKey::of(&a[..15]).is_none());
        assert!(CacheKey::of(&[0; 12]).is_none(), "no question");
    }

    #[test]
    fn ttl_policy() {
        let ip: &[u8] = &[1, 2, 3, 4];
        assert_eq!(
            cache_ttl(&response(1, 0, &[(1, 300, ip), (1, 120, ip)])),
            Some(120)
        );
        assert_eq!(
            cache_ttl(&response(1, 0, &[(1, 0, ip)])),
            Some(CACHE_MIN_TTL)
        );
        assert_eq!(
            cache_ttl(&response(1, 0, &[(1, 86_400, ip)])),
            Some(CACHE_MAX_TTL)
        );
        assert_eq!(
            cache_ttl(&response(1, 3, &[])),
            Some(CACHE_NEGATIVE_TTL),
            "NXDOMAIN"
        );
        assert_eq!(
            cache_ttl(&response(1, 0, &[])),
            Some(CACHE_NEGATIVE_TTL),
            "NODATA"
        );
        assert_eq!(cache_ttl(&response(1, 2, &[])), None, "SERVFAIL");
        assert_eq!(cache_ttl(&response(1, 5, &[])), None, "REFUSED");
        let mut tc = response(1, 0, &[(1, 300, ip)]);
        tc[2] |= 0x02;
        assert_eq!(cache_ttl(&tc), None, "truncated");
        assert_eq!(cache_ttl(&dns_query(1)), None, "a query");
        let good = response(1, 0, &[(1, 300, ip)]);
        assert_eq!(cache_ttl(&good[..good.len() - 3]), None, "cut short");
        // Fuzz: never panics.
        for i in 0..good.len() {
            let _ = cache_ttl(&good[..i]);
        }
    }

    #[test]
    fn cached_reply_ages_ttls_and_takes_query_identity() {
        let ip: &[u8] = &[1, 2, 3, 4];
        let stored = response(7, 0, &[(1, 300, ip), (1, 10, ip)]);
        let mut query = dns_query(0x4242);
        query[13..20].copy_from_slice(b"EXAMPLE");
        let out = cached_reply(&stored, &query, 25).unwrap();
        assert_eq!(txid(&out), Some(0x4242));
        assert_eq!(&out[13..20], b"EXAMPLE", "question echoes the asker's case");
        let mut ttls = Vec::new();
        for_each_record(&out, |_, ty, at| ttls.push((ty, ttl_at(&out, at)))).unwrap();
        assert_eq!(
            ttls,
            vec![(1, 275), (1, 0), (TYPE_OPT, 0x8000)],
            "OPT untouched"
        );
        // A different question is refused.
        let mut other = dns_query(1);
        other[14] = b'z';
        assert!(cached_reply(&stored, &other, 0).is_none());
    }

    #[test]
    fn nat_roundtrip_and_expiry() {
        let mut nat = DnsNat::new(Duration::from_secs(30));
        let local: SocketAddr = "192.168.1.10:50000".parse().unwrap();
        let orig: SocketAddr = "192.168.1.1:53".parse().unwrap();
        let t0 = Instant::now();
        nat.track(local, orig, 0xabcd, t0);
        assert_eq!(nat.lookup(local, 0xabcd, t0), Some(orig));
        assert_eq!(nat.lookup(local, 0x1111, t0), None);
        let later = t0 + Duration::from_secs(31);
        assert_eq!(nat.lookup(local, 0xabcd, later), None);
        assert!(nat.is_empty());
    }
}
