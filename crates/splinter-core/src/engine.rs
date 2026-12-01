//! The packet decision engine.
//!
//! [`Engine::process`] receives one captured packet and returns a
//! [`Verdict`]. Crafted packets in [`Verdict::Inject`] already have valid
//! checksums and must be sent in the given order.

use crate::dns::{self, DnsNat, DNS_PORT};
use crate::fake;
use crate::http;
use crate::packet::{self, Packet, Transport, TCP_ACK, TCP_RST, TCP_SYN};
use crate::rng::XorShift;
use crate::strategy::{Desync, Fooling, Strategy, L7};
use crate::tls;
use crate::udp;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

/// How far behind the real sequence number `badseq` decoys are placed.
const BADSEQ_DELTA: u32 = 10_000;
/// Servers whose hop count is remembered for `auto_ttl`.
const HOPS_CAPACITY: usize = 8192;
/// How long a learned hop count stays valid.
const HOPS_MAX_AGE: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Outbound,
    Inbound,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Re-inject the original packet unchanged.
    Pass,
    /// Drop the packet.
    Drop,
    /// Send these packets (in order) instead of the original.
    Inject(Vec<Vec<u8>>),
    /// A DNS query to answer with DNS-over-HTTPS. The original packet is
    /// dropped; build the reply with [`dns_reply_packet`] and inject it inbound.
    Resolve,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub tls_handled: u64,
    pub quic_handled: u64,
    pub discord_voice_handled: u64,
    pub http_handled: u64,
    pub dns_redirected: u64,
    pub dns_restored: u64,
    pub dns_doh: u64,
    /// Connections that matched a chain rule instead of the base profile.
    pub chain_matched: u64,
    /// Decoys whose TTL came from a learned hop count.
    pub auto_ttl_used: u64,
}

pub struct Engine {
    strategy: Strategy,
    rng: XorShift,
    nat: DnsNat,
    fake_tls: Vec<u8>,
    fake_http: Vec<u8>,
    stats: Stats,
    /// Routers between us and a server, learned from its SYN-ACK TTL.
    hops: HashMap<IpAddr, (u8, Instant)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tls,
    Http,
}

/// Initial TTLs used by common operating systems.
const INITIAL_TTLS: [u8; 3] = [64, 128, 255];

/// Number of routers a packet passed, given the TTL it arrived with.
pub fn hops_from_ttl(observed: u8) -> u8 {
    let initial = INITIAL_TTLS
        .into_iter()
        .find(|&t| t >= observed)
        .unwrap_or(255);
    initial - observed
}

/// Applies a desync profile's decoy fooling to a freshly built packet.
fn fool(p: &Packet, pkt: &mut [u8], seq: u32, ttl: Option<u8>, d: &Desync) {
    let badseq = d.fooling.contains(&Fooling::BadSeq);
    p.set_tcp_seq(
        pkt,
        if badseq {
            seq.wrapping_sub(BADSEQ_DELTA)
        } else {
            seq
        },
    );
    if let Some(t) = ttl {
        p.set_ttl(pkt, t);
    }
    if d.fooling.contains(&Fooling::NoAck) {
        let flags = p.tcp_flags(pkt);
        p.set_tcp_flags(pkt, flags & !TCP_ACK);
        p.set_tcp_ack(pkt, 0);
    }
    packet::finalize(pkt);
    if d.fooling.contains(&Fooling::BadSum) {
        if let Some(q) = Packet::parse(pkt) {
            q.corrupt_l4_checksum(pkt);
        }
    }
}

/// HTTP header tweaks that keep the length unchanged.
fn tweak_http(data: &mut [u8], d: &Desync) {
    let Some((name, value, host_len)) =
        http::find_host_header(data).map(|(n, v, h)| (n, v, h.len()))
    else {
        return;
    };
    if d.host_case {
        data[name..name + 4].copy_from_slice(b"hoSt");
    }
    if d.host_mix {
        for (i, b) in data[value..value + host_len].iter_mut().enumerate() {
            *b = if i % 2 == 0 {
                b.to_ascii_uppercase()
            } else {
                b.to_ascii_lowercase()
            };
        }
    }
}

impl Engine {
    pub fn new(strategy: Strategy) -> Self {
        let mut rng = XorShift::from_time();
        Self::with_rng(strategy, &mut rng)
    }

    pub fn with_rng(strategy: Strategy, rng: &mut XorShift) -> Self {
        let fake_tls = fake::client_hello(&strategy.fake_host, rng);
        let fake_http = fake::http_request(&strategy.fake_host);
        let rng = XorShift::new(rng.next_u64());
        Self {
            strategy,
            rng,
            nat: DnsNat::default(),
            fake_tls,
            fake_http,
            stats: Stats::default(),
            hops: HashMap::new(),
        }
    }

    /// Learned router count to `ip`, if fresh.
    pub fn hops_to(&self, ip: IpAddr, now: Instant) -> Option<u8> {
        self.hops
            .get(&ip)
            .filter(|(_, t)| now.saturating_duration_since(*t) < HOPS_MAX_AGE)
            .map(|(h, _)| *h)
    }

    /// Decoy TTL for a server: learned hops minus `auto_ttl`, else `fake_ttl`.
    fn decoy_ttl(&mut self, d: &Desync, ip: IpAddr, now: Instant) -> Option<u8> {
        if let Some(delta) = d.auto_ttl {
            if let Some(h) = self.hops_to(ip, now) {
                let t = h.saturating_sub(delta);
                if t >= 1 {
                    self.stats.auto_ttl_used += 1;
                    return Some(t);
                }
            }
        }
        d.fake_ttl
    }

    pub fn strategy(&self) -> &Strategy {
        &self.strategy
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn process(&mut self, buf: &[u8], dir: Direction, now: Instant) -> Verdict {
        let Some(p) = Packet::parse(buf) else {
            return Verdict::Pass;
        };
        match (p.transport, dir) {
            (Transport::Tcp, Direction::Outbound) => self.tcp_outbound(buf, &p, now),
            (Transport::Tcp, Direction::Inbound) => self.tcp_inbound(buf, &p, now),
            (Transport::Udp, Direction::Outbound) if p.dst_port(buf) == DNS_PORT => {
                self.dns_outbound(buf, &p, now)
            }
            (Transport::Udp, Direction::Outbound) => self.udp_outbound(buf, &p, now),
            (Transport::Udp, Direction::Inbound) => self.dns_inbound(buf, &p, now),
        }
    }

    fn classify(&self, buf: &[u8], p: &Packet) -> Option<Kind> {
        let payload = p.payload(buf);
        if payload.is_empty() {
            return None;
        }
        let dport = p.dst_port(buf);
        if self.strategy.https && dport != 80 && tls::is_client_hello_start(payload) {
            return Some(Kind::Tls);
        }
        if self.strategy.http
            && dport == 80
            && http::is_request(payload)
            && http::find_host(payload).is_some()
        {
            return Some(Kind::Http);
        }
        None
    }

    /// Learns hop counts from SYN-ACKs (for `auto_ttl`). Never changes the packet.
    fn tcp_inbound(&mut self, buf: &[u8], p: &Packet, now: Instant) -> Verdict {
        let flags = p.tcp_flags(buf);
        if flags & (TCP_SYN | TCP_ACK | TCP_RST) == TCP_SYN | TCP_ACK {
            if self.hops.len() >= HOPS_CAPACITY {
                self.hops
                    .retain(|_, (_, t)| now.saturating_duration_since(*t) < HOPS_MAX_AGE);
                if self.hops.len() >= HOPS_CAPACITY {
                    self.hops.clear();
                }
            }
            self.hops
                .insert(p.src_addr(buf), (hops_from_ttl(p.ttl(buf)), now));
        }
        Verdict::Pass
    }

    fn tcp_outbound(&mut self, buf: &[u8], p: &Packet, now: Instant) -> Verdict {
        if !self.strategy.tcp_enabled() {
            return Verdict::Pass;
        }
        let Some(kind) = self.classify(buf, p) else {
            return Verdict::Pass;
        };
        let payload = p.payload(buf);
        let host = match kind {
            Kind::Tls => tls::find_sni(payload),
            Kind::Http => http::find_host(payload),
        };
        let l7 = match kind {
            Kind::Tls => L7::Tls,
            Kind::Http => L7::Http,
        };
        let (d, rule) = self
            .strategy
            .desync_for(l7, p.dst_port(buf), host.map(|(_, h)| h));
        let rule = rule.to_string();
        if !d.active() {
            return Verdict::Pass;
        }
        match kind {
            Kind::Tls => self.stats.tls_handled += 1,
            Kind::Http => self.stats.http_handled += 1,
        }
        if !rule.is_empty() {
            self.stats.chain_matched += 1;
        }
        let dst = p.dst_addr(buf);
        log::debug!(
            "{} -> {}{}",
            dst,
            host.map_or("?", |(_, h)| h),
            if rule.is_empty() {
                String::new()
            } else {
                format!(" [{rule}]")
            }
        );

        let mut data = payload.to_vec();
        if kind == Kind::Http {
            tweak_http(&mut data, &d);
        }
        let cuts = d.cut_points(data.len(), host);
        let ttl = self.decoy_ttl(&d, dst, now);
        // A decoy must never reach the server: only send one when it is fooled.
        let decoys = ttl.is_some() || !d.fooling.is_empty();
        let repeats = usize::from(d.fake_repeats.max(1));
        let seq = p.tcp_seq(buf);
        let fake_payload = match kind {
            Kind::Tls => &self.fake_tls,
            Kind::Http => &self.fake_http,
        };

        let mut out = Vec::with_capacity(2 + cuts.len() * (1 + repeats));
        if decoys {
            for _ in 0..repeats {
                let mut f = p.with_payload(buf, fake_payload);
                fool(p, &mut f, seq, ttl, &d);
                out.push(f);
            }
        }

        // Segments [a, b) of the real payload.
        let mut bounds = Vec::with_capacity(cuts.len() + 2);
        bounds.push(0);
        bounds.extend_from_slice(&cuts);
        bounds.push(data.len());
        let mut segments: Vec<Vec<Vec<u8>>> = Vec::with_capacity(bounds.len() - 1);
        for w in bounds.windows(2) {
            let (a, b) = (w[0], w[1]);
            let mut group = Vec::with_capacity(1 + repeats);
            if decoys && d.fake_split && !cuts.is_empty() {
                // Same size and position as the real part, but decoy bytes.
                let filler: Vec<u8> = (a..b)
                    .map(|i| fake_payload[i % fake_payload.len().max(1)])
                    .collect();
                for _ in 0..repeats {
                    let mut f = p.with_payload(buf, &filler);
                    fool(p, &mut f, seq.wrapping_add(a as u32), ttl, &d);
                    group.push(f);
                }
            }
            let mut real = p.with_payload(buf, &data[a..b]);
            p.set_tcp_seq(&mut real, seq.wrapping_add(a as u32));
            packet::finalize(&mut real);
            group.push(real);
            segments.push(group);
        }
        if d.reverse {
            segments.reverse();
        }
        out.extend(segments.into_iter().flatten());
        Verdict::Inject(out)
    }

    fn udp_outbound(&mut self, buf: &[u8], p: &Packet, now: Instant) -> Verdict {
        if !self.strategy.udp_fake_enabled() {
            return Verdict::Pass;
        }
        let base = self.strategy.desync();
        let Some(ttl) = self.decoy_ttl(&base, p.dst_addr(buf), now) else {
            return Verdict::Pass;
        };
        let payload = p.payload(buf);
        let mut decoy = vec![0u8; payload.len()];
        self.rng.fill(&mut decoy);
        if p.dst_port(buf) == 443 && udp::is_quic_initial(payload) {
            self.stats.quic_handled += 1;
            // Looks like a QUIC v1 Initial, but carries garbage.
            decoy[0] = 0xc0 | (decoy[0] & 0x0f);
            decoy[1..5].copy_from_slice(&[0, 0, 0, 1]);
        } else if udp::is_discord_ip_discovery(payload) {
            self.stats.discord_voice_handled += 1;
            decoy[..4].copy_from_slice(&payload[..4]);
        } else {
            return Verdict::Pass;
        }
        let mut fake = p.with_payload(buf, &decoy);
        p.set_ttl(&mut fake, ttl);
        packet::finalize(&mut fake);
        let mut real = buf[..p.end].to_vec();
        packet::finalize(&mut real);
        Verdict::Inject(vec![fake, real])
    }

    fn redirect_target(&self, local: IpAddr) -> Option<SocketAddr> {
        match local {
            IpAddr::V4(_) => self.strategy.dns.v4.map(SocketAddr::V4),
            IpAddr::V6(_) => self.strategy.dns.v6.map(SocketAddr::V6),
        }
    }

    fn dns_outbound(&mut self, buf: &[u8], p: &Packet, now: Instant) -> Verdict {
        if p.dst_port(buf) != DNS_PORT {
            return Verdict::Pass;
        }
        if !self.strategy.doh.is_empty() && dns::looks_like_query(p.payload(buf)) {
            self.stats.dns_doh += 1;
            return Verdict::Resolve;
        }
        let local = p.src_addr(buf);
        let Some(target) = self.redirect_target(local) else {
            return Verdict::Pass;
        };
        let payload = p.payload(buf);
        if !dns::looks_like_query(payload) {
            return Verdict::Pass;
        }
        let txid = dns::txid(payload).unwrap_or(0);
        let original = SocketAddr::new(p.dst_addr(buf), DNS_PORT);
        self.nat
            .track(SocketAddr::new(local, p.src_port(buf)), original, txid, now);

        let mut out = buf[..p.end].to_vec();
        p.set_dst_addr(&mut out, target.ip());
        p.set_dst_port(&mut out, target.port());
        p.fill_checksums(&mut out);
        self.stats.dns_redirected += 1;
        Verdict::Inject(vec![out])
    }

    fn dns_inbound(&mut self, buf: &[u8], p: &Packet, now: Instant) -> Verdict {
        let local = p.dst_addr(buf);
        let Some(target) = self.redirect_target(local) else {
            return Verdict::Pass;
        };
        let from = SocketAddr::new(p.src_addr(buf), p.src_port(buf));
        if from != target {
            return Verdict::Pass;
        }
        let payload = p.payload(buf);
        if !dns::looks_like_response(payload) {
            return Verdict::Pass;
        }
        let txid = dns::txid(payload).unwrap_or(0);
        let Some(original) = self
            .nat
            .lookup(SocketAddr::new(local, p.dst_port(buf)), txid, now)
        else {
            return Verdict::Pass;
        };
        let mut out = buf[..p.end].to_vec();
        p.set_src_addr(&mut out, original.ip());
        p.set_src_port(&mut out, original.port());
        p.fill_checksums(&mut out);
        self.stats.dns_restored += 1;
        Verdict::Inject(vec![out])
    }
}

/// Builds the inbound reply to a captured outbound DNS query packet:
/// addresses and ports swapped, `answer` as payload, valid checksums.
pub fn dns_reply_packet(query: &[u8], answer: &[u8]) -> Option<Vec<u8>> {
    let p = Packet::parse(query)?;
    if p.transport != Transport::Udp {
        return None;
    }
    let mut out = p.with_payload(query, answer);
    let (src, dst) = (p.src_addr(query), p.dst_addr(query));
    let (sport, dport) = (p.src_port(query), p.dst_port(query));
    p.set_src_addr(&mut out, dst);
    p.set_dst_addr(&mut out, src);
    p.set_src_port(&mut out, dport);
    p.set_dst_port(&mut out, sport);
    p.set_ttl(&mut out, 64);
    packet::finalize(&mut out).then_some(out)
}

/// Payload (the DNS message) of a captured query packet.
pub fn udp_payload(pkt: &[u8]) -> Option<&[u8]> {
    let p = Packet::parse(pkt)?;
    (p.transport == Transport::Udp).then(|| p.payload(pkt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;
    use std::net::Ipv6Addr;

    fn turkey() -> Engine {
        Engine::with_rng(Strategy::preset("turkey").unwrap(), &mut XorShift::new(9))
    }

    fn injected(v: Verdict) -> Vec<Vec<u8>> {
        match v {
            Verdict::Inject(p) => p,
            other => panic!("expected Inject, got {other:?}"),
        }
    }

    fn hello() -> Vec<u8> {
        fake::client_hello("blocked.example", &mut XorShift::new(3))
    }

    #[test]
    fn tls_hello_becomes_fake_then_reversed_split() {
        let payload = hello();
        let pkt = ipv4_tcp(
            [192, 168, 1, 10],
            [93, 184, 216, 34],
            50000,
            443,
            1000,
            &payload,
        );
        let out = injected(turkey().process(&pkt, Direction::Outbound, Instant::now()));
        assert_eq!(out.len(), 3);
        for o in &out {
            assert!(checksums_valid(o));
        }

        // 1) decoy: TTL 5, same seq, fake SNI
        let f = Packet::parse(&out[0]).unwrap();
        assert_eq!(f.ttl(&out[0]), 5);
        assert_eq!(f.tcp_seq(&out[0]), 1000);
        assert_eq!(tls::find_sni(f.payload(&out[0])).unwrap().1, "www.w3.org");

        // 2) tail first (reverse), seq advanced by 2, normal TTL
        let t = Packet::parse(&out[1]).unwrap();
        assert_eq!(t.tcp_seq(&out[1]), 1002);
        assert_eq!(t.ttl(&out[1]), 128);
        assert_eq!(t.payload(&out[1]), &payload[2..]);

        // 3) head: first 2 bytes
        let h = Packet::parse(&out[2]).unwrap();
        assert_eq!(h.tcp_seq(&out[2]), 1000);
        assert_eq!(h.payload(&out[2]), &payload[..2]);
    }

    #[test]
    fn ipv6_tls_is_handled_too() {
        let src: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::443".parse().unwrap();
        let pkt = ipv6_tcp(src, dst, 50000, 443, 5, &hello());
        let out = injected(turkey().process(&pkt, Direction::Outbound, Instant::now()));
        assert_eq!(out.len(), 3);
        assert_eq!(Packet::parse(&out[0]).unwrap().ttl(&out[0]), 5);
        assert!(out.iter().all(|o| checksums_valid(o)));
    }

    #[test]
    fn http_request_is_handled() {
        let req = b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n";
        let pkt = ipv4_tcp([192, 168, 1, 10], [1, 1, 1, 1], 50001, 80, 7, req);
        let mut e = turkey();
        let out = injected(e.process(&pkt, Direction::Outbound, Instant::now()));
        assert_eq!(out.len(), 3);
        let f = Packet::parse(&out[0]).unwrap();
        assert!(f
            .payload(&out[0])
            .starts_with(b"GET / HTTP/1.1\r\nHost: www.w3.org"));
        assert_eq!(e.stats().http_handled, 1);
    }

    #[test]
    fn other_tcp_passes() {
        let mut e = turkey();
        let data = ipv4_tcp(
            [192, 168, 1, 10],
            [1, 1, 1, 1],
            50001,
            443,
            7,
            &[0x17, 0x03, 0x03, 0, 5],
        );
        assert_eq!(
            e.process(&data, Direction::Outbound, Instant::now()),
            Verdict::Pass
        );
        let empty = ipv4_tcp([192, 168, 1, 10], [1, 1, 1, 1], 50001, 443, 7, b"");
        assert_eq!(
            e.process(&empty, Direction::Outbound, Instant::now()),
            Verdict::Pass
        );
        assert_eq!(
            e.process(b"garbage", Direction::Outbound, Instant::now()),
            Verdict::Pass
        );
    }

    #[test]
    fn no_fake_preset_only_splits() {
        let mut e = Engine::with_rng(
            Strategy::preset("turkey-nofake").unwrap(),
            &mut XorShift::new(1),
        );
        let pkt = ipv4_tcp([192, 168, 1, 10], [1, 1, 1, 1], 1, 443, 0, &hello());
        assert_eq!(
            injected(e.process(&pkt, Direction::Outbound, Instant::now())).len(),
            2
        );
    }

    fn plain() -> Engine {
        Engine::with_rng(
            Strategy::preset("turkey-plaindns").unwrap(),
            &mut XorShift::new(9),
        )
    }

    #[test]
    fn doh_mode_resolves_and_builds_reply() {
        let mut e = turkey();
        let q = ipv4_udp(
            [192, 168, 1, 10],
            [192, 168, 1, 1],
            51000,
            53,
            &dns_query(0x77),
        );
        assert_eq!(
            e.process(&q, Direction::Outbound, Instant::now()),
            Verdict::Resolve
        );
        assert_eq!(udp_payload(&q).unwrap(), &dns_query(0x77)[..]);
        let reply = dns_reply_packet(&q, &dns_response(0x77)).unwrap();
        let p = Packet::parse(&reply).unwrap();
        assert_eq!(p.src_addr(&reply), "192.168.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(
            p.dst_addr(&reply),
            "192.168.1.10".parse::<IpAddr>().unwrap()
        );
        assert_eq!((p.src_port(&reply), p.dst_port(&reply)), (53, 51000));
        assert_eq!(p.payload(&reply), &dns_response(0x77)[..]);
        assert!(checksums_valid(&reply));

        let me: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let q6 = ipv6_udp(me, "fe80::1".parse().unwrap(), 52000, 53, &dns_query(1));
        assert_eq!(
            e.process(&q6, Direction::Outbound, Instant::now()),
            Verdict::Resolve
        );
        let r6 = dns_reply_packet(&q6, &dns_response(1)).unwrap();
        assert_eq!(Packet::parse(&r6).unwrap().dst_addr(&r6), IpAddr::V6(me));
        assert!(checksums_valid(&r6));
    }

    #[test]
    fn dns_v4_roundtrip() {
        let mut e = plain();
        let now = Instant::now();
        let q = ipv4_udp(
            [192, 168, 1, 10],
            [192, 168, 1, 1],
            51000,
            53,
            &dns_query(0x4242),
        );
        let out = injected(e.process(&q, Direction::Outbound, now));
        let o = &out[0];
        let p = Packet::parse(o).unwrap();
        assert_eq!(p.dst_addr(o), "77.88.8.8".parse::<IpAddr>().unwrap());
        assert_eq!(p.dst_port(o), 1253);
        assert!(checksums_valid(o));

        let r = ipv4_udp(
            [77, 88, 8, 8],
            [192, 168, 1, 10],
            1253,
            51000,
            &dns_response(0x4242),
        );
        let back = injected(e.process(&r, Direction::Inbound, now));
        let b = &back[0];
        let p = Packet::parse(b).unwrap();
        assert_eq!(p.src_addr(b), "192.168.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(p.src_port(b), 53);
        assert!(checksums_valid(b));
        assert_eq!(e.stats().dns_redirected, 1);
        assert_eq!(e.stats().dns_restored, 1);
    }

    #[test]
    fn dns_v6_roundtrip() {
        let mut e = plain();
        let now = Instant::now();
        let me: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let router: Ipv6Addr = "fe80::1".parse().unwrap();
        let yandex: Ipv6Addr = "2a02:6b8::feed:ff".parse().unwrap();
        let q = ipv6_udp(me, router, 52000, 53, &dns_query(7));
        let out = injected(e.process(&q, Direction::Outbound, now));
        assert_eq!(
            Packet::parse(&out[0]).unwrap().dst_addr(&out[0]),
            IpAddr::V6(yandex)
        );
        let r = ipv6_udp(yandex, me, 1253, 52000, &dns_response(7));
        let back = injected(e.process(&r, Direction::Inbound, now));
        assert_eq!(
            Packet::parse(&back[0]).unwrap().src_addr(&back[0]),
            IpAddr::V6(router)
        );
    }

    #[test]
    fn unknown_dns_reply_passes() {
        let mut e = plain();
        let r = ipv4_udp(
            [77, 88, 8, 8],
            [192, 168, 1, 10],
            1253,
            51000,
            &dns_response(1),
        );
        assert_eq!(
            e.process(&r, Direction::Inbound, Instant::now()),
            Verdict::Pass
        );
        let other = ipv4_udp([8, 8, 8, 8], [192, 168, 1, 10], 53, 51000, &dns_response(1));
        assert_eq!(
            e.process(&other, Direction::Inbound, Instant::now()),
            Verdict::Pass
        );
    }

    #[test]
    fn split_at_sni_cuts_inside_the_name() {
        let s = Strategy {
            split_at_sni: true,
            fake_ttl: None,
            ..Strategy::preset("turkey").unwrap()
        };
        let mut e = Engine::with_rng(s, &mut XorShift::new(1));
        let payload = hello();
        let (off, name) = tls::find_sni(&payload).unwrap();
        let pkt = ipv4_tcp([192, 168, 1, 10], [1, 1, 1, 1], 1, 443, 100, &payload);
        let out = injected(e.process(&pkt, Direction::Outbound, Instant::now()));
        let head = &out[1]; // reversed: tail first
        let h = Packet::parse(head).unwrap();
        assert_eq!(h.payload(head).len(), off + name.len() / 2);
    }

    #[test]
    fn quic_initial_gets_decoy() {
        let mut e = turkey();
        let mut initial = vec![0u8; 1250];
        initial[0] = 0xc3;
        initial[1..5].copy_from_slice(&[0, 0, 0, 1]);
        let pkt = ipv4_udp([192, 168, 1, 10], [142, 250, 1, 1], 55000, 443, &initial);
        let out = injected(e.process(&pkt, Direction::Outbound, Instant::now()));
        assert_eq!(out.len(), 2);
        let f = Packet::parse(&out[0]).unwrap();
        assert_eq!(f.ttl(&out[0]), 5);
        assert_ne!(f.payload(&out[0]), &initial[..]);
        let r = Packet::parse(&out[1]).unwrap();
        assert_eq!(r.payload(&out[1]), &initial[..]);
        assert!(out.iter().all(|o| checksums_valid(o)));
        assert_eq!(e.stats().quic_handled, 1);
    }

    #[test]
    fn discord_ip_discovery_gets_decoy() {
        let mut e = turkey();
        let mut disc = vec![0u8; 74];
        disc[..4].copy_from_slice(&[0, 1, 0, 70]);
        disc[4..8].copy_from_slice(&[1, 2, 3, 4]);
        let pkt = ipv4_udp([192, 168, 1, 10], [66, 22, 1, 1], 55000, 50004, &disc);
        let out = injected(e.process(&pkt, Direction::Outbound, Instant::now()));
        assert_eq!(out.len(), 2);
        assert_eq!(Packet::parse(&out[0]).unwrap().ttl(&out[0]), 5);
        assert_eq!(e.stats().discord_voice_handled, 1);
        // Other UDP is left alone.
        let other = ipv4_udp([192, 168, 1, 10], [66, 22, 1, 1], 55000, 50004, &[1, 2, 3]);
        assert_eq!(
            e.process(&other, Direction::Outbound, Instant::now()),
            Verdict::Pass
        );
    }

    fn engine(s: Strategy) -> Engine {
        Engine::with_rng(s, &mut XorShift::new(5))
    }

    fn tls_pkt(payload: &[u8]) -> Vec<u8> {
        ipv4_tcp(
            [192, 168, 1, 10],
            [93, 184, 216, 34],
            50000,
            443,
            1000,
            payload,
        )
    }

    #[test]
    fn multidisorder_cuts_at_every_position() {
        let mut e = engine(Strategy::preset("multidisorder").unwrap());
        let payload = hello(); // SNI "blocked.example"
        let (off, _) = tls::find_sni(&payload).unwrap();
        let out = injected(e.process(&tls_pkt(&payload), Direction::Outbound, Instant::now()));
        assert_eq!(out.len(), 3, "no decoys, three parts");
        let parts: Vec<(u32, Vec<u8>)> = out
            .iter()
            .map(|o| {
                let q = Packet::parse(o).unwrap();
                (q.tcp_seq(o), q.payload(o).to_vec())
            })
            .collect();
        // Sent last-to-first.
        let mid = off + 3; // "blocked" -> middle at 3
        assert_eq!(parts[2], (1000, payload[..1].to_vec()));
        assert_eq!(parts[1], (1001, payload[1..mid].to_vec()));
        assert_eq!(parts[0], (1000 + mid as u32, payload[mid..].to_vec()));
        assert!(out.iter().all(|o| checksums_valid(o)));
    }

    #[test]
    fn badseq_decoy_has_shifted_sequence() {
        let mut e = engine(Strategy::preset("fake-badseq").unwrap());
        let out = injected(e.process(&tls_pkt(&hello()), Direction::Outbound, Instant::now()));
        assert_eq!(out.len(), 3);
        let f = Packet::parse(&out[0]).unwrap();
        assert_eq!(f.tcp_seq(&out[0]), 1000u32.wrapping_sub(BADSEQ_DELTA));
        assert_eq!(f.ttl(&out[0]), 128, "no TTL fooling");
        assert!(checksums_valid(&out[0]));
    }

    #[test]
    fn badsum_noack_and_repeats() {
        let s = Strategy {
            fake_ttl: None,
            fooling: vec![Fooling::BadSum, Fooling::NoAck],
            fake_repeats: 3,
            ..Strategy::preset("turkey").unwrap()
        };
        let mut e = engine(s);
        let out = injected(e.process(&tls_pkt(&hello()), Direction::Outbound, Instant::now()));
        assert_eq!(out.len(), 3 + 2);
        for f in &out[..3] {
            let q = Packet::parse(f).unwrap();
            assert!(!checksums_valid(f), "decoy checksum is wrong on purpose");
            assert_eq!(q.tcp_flags(f) & TCP_ACK, 0);
        }
        for r in &out[3..] {
            assert!(checksums_valid(r));
            assert_ne!(Packet::parse(r).unwrap().tcp_flags(r) & TCP_ACK, 0);
        }
    }

    #[test]
    fn fakedsplit_interleaves_decoys() {
        let s = Strategy {
            fake_split: true,
            reverse: false,
            ..Strategy::preset("turkey").unwrap()
        };
        let mut e = engine(s);
        let payload = hello();
        let out = injected(e.process(&tls_pkt(&payload), Direction::Outbound, Instant::now()));
        // full decoy, (decoy, real) x 2
        assert_eq!(out.len(), 5);
        let info: Vec<(u8, u32, usize)> = out
            .iter()
            .map(|o| {
                let q = Packet::parse(o).unwrap();
                (q.ttl(o), q.tcp_seq(o), q.payload(o).len())
            })
            .collect();
        assert_eq!(info[1], (5, 1000, 2));
        assert_eq!(info[2], (128, 1000, 2));
        assert_eq!(info[3], (5, 1002, payload.len() - 2));
        assert_eq!(info[4], (128, 1002, payload.len() - 2));
        assert_ne!(
            Packet::parse(&out[3]).unwrap().payload(&out[3]),
            &payload[2..]
        );
    }

    #[test]
    fn auto_ttl_learns_from_syn_ack() {
        let mut e = engine(Strategy {
            fake_ttl: None,
            ..Strategy::preset("autottl").unwrap()
        });
        let now = Instant::now();
        // Unknown server, no fallback TTL, no other fooling: no decoy at all.
        let out = injected(e.process(&tls_pkt(&hello()), Direction::Outbound, now));
        assert_eq!(out.len(), 2);
        // SYN-ACK from the server arriving with TTL 52 (64 - 12 routers).
        let mut sa = ipv4_tcp([93, 184, 216, 34], [192, 168, 1, 10], 443, 50000, 0, b"");
        let q = Packet::parse(&sa).unwrap();
        q.set_tcp_flags(&mut sa, TCP_SYN | TCP_ACK);
        sa[8] = 52;
        assert!(packet::finalize(&mut sa));
        assert_eq!(e.process(&sa, Direction::Inbound, now), Verdict::Pass);
        assert_eq!(e.hops_to("93.184.216.34".parse().unwrap(), now), Some(12));
        let out = injected(e.process(&tls_pkt(&hello()), Direction::Outbound, now));
        assert_eq!(out.len(), 3);
        assert_eq!(Packet::parse(&out[0]).unwrap().ttl(&out[0]), 11);
        assert_eq!(e.stats().auto_ttl_used, 1);
        // Expired entries are ignored.
        assert_eq!(
            e.hops_to(
                "93.184.216.34".parse().unwrap(),
                now + HOPS_MAX_AGE + Duration::from_secs(1)
            ),
            None
        );
    }

    #[test]
    fn hop_estimation() {
        assert_eq!(hops_from_ttl(64), 0);
        assert_eq!(hops_from_ttl(52), 12);
        assert_eq!(hops_from_ttl(116), 12);
        assert_eq!(hops_from_ttl(240), 15);
    }

    #[test]
    fn http_host_tweaks_keep_length() {
        let s = Strategy {
            split_at: 0,
            fake_ttl: None,
            host_case: true,
            host_mix: true,
            ..Strategy::preset("turkey").unwrap()
        };
        let mut e = engine(s);
        let req = b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n";
        let pkt = ipv4_tcp([192, 168, 1, 10], [1, 1, 1, 1], 50001, 80, 7, req);
        let out = injected(e.process(&pkt, Direction::Outbound, Instant::now()));
        assert_eq!(out.len(), 1);
        let q = Packet::parse(&out[0]).unwrap();
        assert_eq!(
            q.payload(&out[0]),
            b"GET / HTTP/1.1\r\nhoSt: BlOcKeD.ExAmPlE\r\n\r\n"
        );
        assert!(checksums_valid(&out[0]));
    }

    #[test]
    fn chain_rule_overrides_base() {
        let mut e = engine(Strategy::preset("chain").unwrap());
        let discord = fake::client_hello("gateway.discord.gg", &mut XorShift::new(3));
        let out = injected(e.process(&tls_pkt(&discord), Direction::Outbound, Instant::now()));
        // 2 badseq+ttl decoys + 3 parts
        assert_eq!(out.len(), 5);
        assert_eq!(e.stats().chain_matched, 1);
        let other = injected(e.process(&tls_pkt(&hello()), Direction::Outbound, Instant::now()));
        assert_eq!(other.len(), 3, "base turkey profile");
        assert_eq!(e.stats().chain_matched, 1);
    }

    #[test]
    fn ipv6_with_extension_header_is_handled() {
        let src: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::443".parse().unwrap();
        let plain = ipv6_tcp(src, dst, 50000, 443, 5, &hello());
        let mut pkt = plain[..40].to_vec();
        pkt[6] = 0; // hop-by-hop
        let plen = u16::from_be_bytes([plain[4], plain[5]]) + 8;
        pkt[4..6].copy_from_slice(&plen.to_be_bytes());
        pkt.extend_from_slice(&[packet::PROTO_TCP, 0, 1, 4, 0, 0, 0, 0]);
        pkt.extend_from_slice(&plain[40..]);
        assert!(packet::finalize(&mut pkt));
        let out = injected(turkey().process(&pkt, Direction::Outbound, Instant::now()));
        assert_eq!(out.len(), 3);
        assert!(out.iter().all(|o| checksums_valid(o)));
        assert_eq!(Packet::parse(&out[0]).unwrap().ttl(&out[0]), 5);
    }

    #[test]
    fn dns_only_leaves_tcp_alone() {
        let mut e = Engine::with_rng(Strategy::preset("dns-only").unwrap(), &mut XorShift::new(1));
        let pkt = ipv4_tcp([192, 168, 1, 10], [1, 1, 1, 1], 1, 443, 0, &hello());
        assert_eq!(
            e.process(&pkt, Direction::Outbound, Instant::now()),
            Verdict::Pass
        );
    }
}
