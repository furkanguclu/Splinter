//! The packet decision engine.
//!
//! [`Engine::process`] receives one captured packet and returns a
//! [`Verdict`]. Crafted packets in [`Verdict::Inject`] already have valid
//! checksums and must be sent in the given order.

use crate::dns::{self, DnsNat, DNS_PORT};
use crate::fake;
use crate::http;
use crate::packet::{self, Packet, Transport};
use crate::rng::XorShift;
use crate::strategy::Strategy;
use crate::tls;
use crate::udp;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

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
}

pub struct Engine {
    strategy: Strategy,
    rng: XorShift,
    nat: DnsNat,
    fake_tls: Vec<u8>,
    fake_http: Vec<u8>,
    stats: Stats,
}

enum Kind {
    Tls,
    Http,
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
        }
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
            (Transport::Tcp, Direction::Outbound) => self.tcp_outbound(buf, &p),
            (Transport::Udp, Direction::Outbound) if p.dst_port(buf) == DNS_PORT => {
                self.dns_outbound(buf, &p, now)
            }
            (Transport::Udp, Direction::Outbound) => self.udp_outbound(buf, &p),
            (Transport::Udp, Direction::Inbound) => self.dns_inbound(buf, &p, now),
            _ => Verdict::Pass,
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

    fn tcp_outbound(&mut self, buf: &[u8], p: &Packet) -> Verdict {
        if !self.strategy.tcp_enabled() {
            return Verdict::Pass;
        }
        let Some(kind) = self.classify(buf, p) else {
            return Verdict::Pass;
        };
        let payload = p.payload(buf);
        let (fake_payload, label) = match kind {
            Kind::Tls => {
                self.stats.tls_handled += 1;
                (&self.fake_tls, tls::find_sni(payload).map(|(_, n)| n))
            }
            Kind::Http => {
                self.stats.http_handled += 1;
                (&self.fake_http, http::find_host(payload).map(|(_, h)| h))
            }
        };
        log::debug!("{} -> {}", p.dst_addr(buf), label.unwrap_or("?"));

        let mut out = Vec::with_capacity(3);
        if let Some(ttl) = self.strategy.fake_ttl {
            let mut f = p.with_payload(buf, fake_payload);
            p.set_ttl(&mut f, ttl);
            packet::finalize(&mut f);
            out.push(f);
        }

        let mut n = self.strategy.split_at;
        if self.strategy.split_at_sni {
            if let Some((off, name)) = tls::find_sni(payload) {
                n = off + name.len() / 2;
            }
        }
        if n == 0 || n >= payload.len() {
            let mut whole = buf[..p.end].to_vec();
            packet::finalize(&mut whole);
            out.push(whole);
        } else {
            let seq = p.tcp_seq(buf);
            let mut head = p.with_payload(buf, &payload[..n]);
            packet::finalize(&mut head);
            let mut tail = p.with_payload(buf, &payload[n..]);
            p.set_tcp_seq(&mut tail, seq.wrapping_add(n as u32));
            packet::finalize(&mut tail);
            if self.strategy.reverse {
                out.push(tail);
                out.push(head);
            } else {
                out.push(head);
                out.push(tail);
            }
        }
        Verdict::Inject(out)
    }

    fn udp_outbound(&mut self, buf: &[u8], p: &Packet) -> Verdict {
        let Some(ttl) = self.strategy.fake_ttl.filter(|_| self.strategy.udp_fake) else {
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
