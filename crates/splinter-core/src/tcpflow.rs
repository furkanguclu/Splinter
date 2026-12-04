//! Keeps TCP connections consistent after their byte stream was changed.
//!
//! TLS record splitting (`tlsrec`) inserts 5-byte record headers into the
//! first data a client sends, so from then on the client's TCP stack and the
//! server count bytes differently. A [`Rewrite`] remembers what was changed;
//! for every later packet of that connection:
//! - outbound: the sequence number is moved forward by the bytes inserted
//!   before it, and a retransmission of the changed region gets the same
//!   changes again;
//! - inbound: acknowledgment numbers (and SACK blocks) are moved back, so the
//!   client's stack sees exactly the bytes it sent being acknowledged.
//!
//! All offsets are relative to `isn`, the sequence number of the first data
//! byte, in "original" (what the client sent) or "stream" (what went on the
//! wire) coordinates.

use crate::tls::{RecordSplit, RECORD_HEADER};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Changes made to one connection's outbound byte stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewrite {
    /// Sequence number of the first payload byte the changes are relative to.
    pub isn: u32,
    /// Bytes inserted before original offset `at`. Ascending.
    inserts: Vec<(usize, [u8; RECORD_HEADER])>,
    /// Original bytes replaced: `(offset, new value)`.
    patches: Vec<(usize, u8)>,
}

/// Distance from `base` to `seq` if `seq` is at or after `base` (within
/// half the sequence space), else `None`.
fn ahead(seq: u32, base: u32) -> Option<usize> {
    let d = seq.wrapping_sub(base);
    (d < 0x8000_0000).then_some(d as usize)
}

impl Rewrite {
    pub fn new(isn: u32, split: &RecordSplit) -> Self {
        Self {
            isn,
            inserts: split.inserts.clone(),
            patches: split.patches.clone(),
        }
    }

    /// Total bytes inserted.
    pub fn delta(&self) -> usize {
        self.inserts.len() * RECORD_HEADER
    }

    /// Stream offset of original offset `o` (where byte `o` is sent).
    /// An insert at `o` itself goes before it, so it is not counted.
    pub fn map_out(&self, o: usize) -> usize {
        o + RECORD_HEADER * self.inserts.iter().filter(|(at, _)| *at < o).count()
    }

    /// Original offset acknowledged by stream offset `m`. An acknowledgment
    /// that ends inside an inserted header counts up to the byte before it.
    pub fn map_in(&self, m: usize) -> usize {
        let mut o = m;
        for (i, (at, _)) in self.inserts.iter().enumerate() {
            let start = at + RECORD_HEADER * i; // stream position of the header
            if m >= start + RECORD_HEADER {
                o -= RECORD_HEADER;
            } else if m > start {
                o -= m - start;
            }
        }
        o
    }

    /// Original offset of sequence number `seq`, if at or after `isn`.
    pub fn offset_of(&self, seq: u32) -> Option<usize> {
        ahead(seq, self.isn)
    }

    /// Outbound sequence number → what to send.
    pub fn seq_out(&self, seq: u32) -> u32 {
        match ahead(seq, self.isn) {
            Some(o) => self.isn.wrapping_add(self.map_out(o) as u32),
            None => seq,
        }
    }

    /// Inbound acknowledgment (or SACK edge) → what the client expects.
    pub fn ack_in(&self, ack: u32) -> u32 {
        match ahead(ack, self.isn) {
            Some(m) => self.isn.wrapping_add(self.map_in(m) as u32),
            None => ack,
        }
    }

    /// True if outbound data at original offset `o`, `len` bytes long,
    /// touches a changed or inserted byte (so it must be rebuilt, not just
    /// moved).
    pub fn touches(&self, o: usize, len: usize) -> bool {
        let end = o + len;
        self.inserts.iter().any(|(at, _)| *at >= o && *at < end)
            || self.patches.iter().any(|(at, _)| *at >= o && *at < end)
    }

    /// Rebuilds outbound payload `data` that starts at original offset `o`:
    /// patched bytes replaced, headers inserted where they belong.
    pub fn rebuild(&self, o: usize, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + self.delta());
        for (i, &b) in data.iter().enumerate() {
            let at = o + i;
            if let Some((_, h)) = self.inserts.iter().find(|(x, _)| *x == at) {
                out.extend_from_slice(h);
            }
            let b = self
                .patches
                .iter()
                .find(|(x, _)| *x == at)
                .map_or(b, |(_, v)| *v);
            out.push(b);
        }
        out
    }
}

/// Connection seen from the client: (local addr, local port, remote addr, remote port).
pub type FlowKey = (IpAddr, u16, IpAddr, u16);

struct Flow {
    rewrite: Rewrite,
    last_seen: Instant,
    /// Set when a FIN or RST was seen; the entry is dropped a bit later.
    closing_since: Option<Instant>,
}

/// Connections whose stream was rewritten.
pub struct FlowTable {
    flows: HashMap<FlowKey, Flow>,
    capacity: usize,
}

/// A connection with no packets for this long is forgotten.
pub const FLOW_IDLE: Duration = Duration::from_secs(300);
/// How long a closing connection is still translated (late ACKs, FIN retransmits).
pub const FLOW_LINGER: Duration = Duration::from_secs(30);

impl FlowTable {
    pub fn new(capacity: usize) -> Self {
        Self {
            flows: HashMap::new(),
            capacity,
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    fn sweep(&mut self, now: Instant) {
        self.flows.retain(|_, f| {
            let idle = now.saturating_duration_since(f.last_seen) < FLOW_IDLE;
            let lingering = f
                .closing_since
                .is_none_or(|t| now.saturating_duration_since(t) < FLOW_LINGER);
            idle && lingering
        });
    }

    /// True if a new connection can be tracked (frees stale entries first).
    pub fn has_room(&mut self, now: Instant) -> bool {
        if self.flows.len() >= self.capacity {
            self.sweep(now);
        }
        self.flows.len() < self.capacity
    }

    pub fn insert(&mut self, key: FlowKey, rewrite: Rewrite, now: Instant) {
        self.flows.insert(
            key,
            Flow {
                rewrite,
                last_seen: now,
                closing_since: None,
            },
        );
    }

    pub fn remove(&mut self, key: &FlowKey) {
        self.flows.remove(key);
    }

    /// The rewrite of a tracked connection, refreshing its idle timer.
    /// `closing`: the packet carries FIN or RST.
    pub fn get(&mut self, key: &FlowKey, closing: bool, now: Instant) -> Option<&Rewrite> {
        let f = self.flows.get_mut(key)?;
        f.last_seen = now;
        if closing && f.closing_since.is_none() {
            f.closing_since = Some(now);
        }
        Some(&f.rewrite)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::split_record;

    /// Record with body `0..40`, split at offsets 10 and 20.
    fn sample() -> (Vec<u8>, Rewrite, Vec<u8>) {
        let mut p = vec![0x16, 0x03, 0x01, 0x00, 40];
        p.extend(0..40u8);
        let rs = split_record(&p, &[10, 20]).unwrap();
        let rw = Rewrite::new(1000, &rs);
        (p, rw, rs.bytes)
    }

    #[test]
    fn offsets_map_both_ways() {
        let (p, rw, wire) = sample();
        assert_eq!(rw.delta(), 10);
        for o in 0..=p.len() {
            let m = rw.map_out(o);
            assert_eq!(rw.map_in(m), o, "round trip at {o}");
            if o < p.len() && !rw.touches(o, 1) {
                assert_eq!(wire[m], p[o], "byte {o} lands at {m}");
            }
        }
        // Cutting at an insert point keeps the header with what follows.
        assert_eq!(rw.map_out(10), 10);
        assert_eq!(rw.map_out(11), 16);
        assert_eq!(rw.map_out(45), 55);
        // An ACK ending inside an inserted header covers only real bytes.
        assert_eq!(rw.map_in(12), 10);
        assert_eq!(rw.map_in(15), 10);
        assert_eq!(rw.map_in(16), 11);
    }

    #[test]
    fn seq_and_ack_translation_wraps() {
        let mut p = vec![0x16, 0x03, 0x01, 0x00, 40];
        p.extend(0..40u8);
        let rs = split_record(&p, &[10, 20]).unwrap();
        let rw = Rewrite::new(u32::MAX - 4, &rs);
        // Data after the region moves by 10, across the wrap.
        assert_eq!(
            rw.seq_out((u32::MAX - 4).wrapping_add(45)),
            (u32::MAX - 4).wrapping_add(55)
        );
        assert_eq!(
            rw.ack_in((u32::MAX - 4).wrapping_add(55)),
            (u32::MAX - 4).wrapping_add(45)
        );
        // Before the isn nothing changes.
        assert_eq!(rw.seq_out(u32::MAX - 10), u32::MAX - 10);
        assert_eq!(rw.ack_in(5), 5);
    }

    #[test]
    fn retransmissions_are_rebuilt_identically() {
        let (p, rw, wire) = sample();
        // Whole segment again.
        assert!(rw.touches(0, p.len()));
        assert_eq!(rw.rebuild(0, &p), wire);
        // A partial retransmission starting mid-record.
        let o = 8;
        let part = rw.rebuild(o, &p[o..30]);
        let m = rw.map_out(o);
        assert_eq!(part, wire[m..rw.map_out(30)]);
        // Data after the region is only moved.
        assert!(!rw.touches(25, 10));
    }

    #[test]
    fn table_tracks_and_expires() {
        let (_, rw, _) = sample();
        let mut t = FlowTable::new(2);
        let now = Instant::now();
        let k1: FlowKey = (
            "10.0.0.2".parse().unwrap(),
            5000,
            "1.1.1.1".parse().unwrap(),
            443,
        );
        let k2: FlowKey = (
            "10.0.0.2".parse().unwrap(),
            5001,
            "1.1.1.1".parse().unwrap(),
            443,
        );
        let k3: FlowKey = (
            "10.0.0.2".parse().unwrap(),
            5002,
            "1.1.1.1".parse().unwrap(),
            443,
        );
        t.insert(k1, rw.clone(), now);
        t.insert(k2, rw.clone(), now);
        assert!(!t.has_room(now), "full");
        // k1 closes; after the linger time its slot is free again.
        assert!(t.get(&k1, true, now).is_some());
        assert!(t.has_room(now + FLOW_LINGER + Duration::from_secs(1)));
        assert!(t.get(&k1, false, now).is_none());
        t.insert(k3, rw, now);
        assert_eq!(t.len(), 2);
        // Idle entries go too.
        assert!(t.has_room(now + FLOW_IDLE + Duration::from_secs(1)));
        assert!(t.is_empty());
    }
}
