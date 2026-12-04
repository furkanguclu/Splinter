//! Helpers for building packets in unit tests.

use crate::packet::{self, Packet};
use std::net::Ipv6Addr;

fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8]) -> Vec<u8> {
    let total = 20 + l4.len();
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    p[6] = 0x40; // don't fragment
    p[8] = 128;
    p[9] = proto;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p.extend_from_slice(l4);
    assert!(packet::finalize(&mut p));
    p
}

fn ipv6(proto: u8, src: Ipv6Addr, dst: Ipv6Addr, l4: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
    p[6] = proto;
    p[7] = 64;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    p.extend_from_slice(l4);
    assert!(packet::finalize(&mut p));
    p
}

fn tcp(sport: u16, dport: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut t = vec![0u8; 20];
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&777u32.to_be_bytes());
    t[12] = 5 << 4;
    t[13] = 0x18; // PSH + ACK
    t[14..16].copy_from_slice(&64240u16.to_be_bytes());
    t.extend_from_slice(payload);
    t
}

fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = vec![0u8; 8];
    u[0..2].copy_from_slice(&sport.to_be_bytes());
    u[2..4].copy_from_slice(&dport.to_be_bytes());
    u[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    u.extend_from_slice(payload);
    u
}

pub fn ipv4_tcp(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    ipv4(
        packet::PROTO_TCP,
        src,
        dst,
        &tcp(sport, dport, seq, payload),
    )
}

pub fn ipv6_tcp(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    ipv6(
        packet::PROTO_TCP,
        src,
        dst,
        &tcp(sport, dport, seq, payload),
    )
}

pub fn ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    ipv4(packet::PROTO_UDP, src, dst, &udp(sport, dport, payload))
}

pub fn ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    ipv6(packet::PROTO_UDP, src, dst, &udp(sport, dport, payload))
}

/// Recomputes checksums on a copy and compares with the original.
pub fn checksums_valid(buf: &[u8]) -> bool {
    let mut copy = buf.to_vec();
    let p = Packet::parse(&copy).expect("parsable");
    p.fill_checksums(&mut copy);
    copy == buf
}

/// A minimal DNS query for `example.com A` with the given transaction id.
pub fn dns_query(txid: u16) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&txid.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    q
}

pub fn dns_response(txid: u16) -> Vec<u8> {
    let mut r = dns_query(txid);
    r[2] = 0x81;
    r[3] = 0x80;
    r[7] = 1; // ancount = 1
    r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
    r
}

/// IPv4 TCP packet with explicit ACK number, flags and options
/// (`options.len()` must be a multiple of 4).
#[allow(clippy::too_many_arguments)]
pub fn ipv4_tcp_full(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    assert_eq!(options.len() % 4, 0);
    let mut t = tcp(sport, dport, seq, &[]);
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = ((5 + options.len() / 4) as u8) << 4;
    t[13] = flags;
    t.extend_from_slice(options);
    t.extend_from_slice(payload);
    ipv4(packet::PROTO_TCP, src, dst, &t)
}
