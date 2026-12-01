//! UDP DNS redirection with a small NAT table.
//!
//! Outgoing queries to port 53 are rewritten to a configured resolver on a
//! non-standard port (for example Yandex DNS on 1253), which ISP-level port
//! 53 interception does not touch. Replies are rewritten back so the OS sees
//! them as coming from the resolver it originally asked.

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
