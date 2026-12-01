//! Minimal, bounds-checked IPv4/IPv6 + TCP/UDP packet view.
//!
//! A [`Packet`] only stores offsets; the bytes stay in the caller's buffer.
//! IPv4 fragments and IPv6 packets with extension headers are not parsed
//! (they are simply passed through untouched by the engine).

use crate::checksum;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    pub version: IpVersion,
    pub transport: Transport,
    /// Offset of the TCP/UDP header (= IP header length).
    pub l4: usize,
    /// Offset of the transport payload.
    pub payload: usize,
    /// End of the packet according to the IP length field.
    pub end: usize,
}

fn be16(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

fn put16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

impl Packet {
    pub fn parse(buf: &[u8]) -> Option<Packet> {
        let first = *buf.first()?;
        match first >> 4 {
            4 => {
                if buf.len() < 20 {
                    return None;
                }
                let ihl = usize::from(first & 0x0f) * 4;
                let total = usize::from(be16(buf, 2));
                if ihl < 20 || total < ihl || total > buf.len() {
                    return None;
                }
                // Skip IP fragments: "more fragments" flag or a non-zero offset.
                if be16(buf, 6) & 0x3fff != 0 {
                    return None;
                }
                Self::parse_l4(buf, IpVersion::V4, buf[9], ihl, total)
            }
            6 => {
                if buf.len() < 40 {
                    return None;
                }
                let total = 40 + usize::from(be16(buf, 4));
                if total > buf.len() {
                    return None;
                }
                Self::parse_l4(buf, IpVersion::V6, buf[6], 40, total)
            }
            _ => None,
        }
    }

    fn parse_l4(
        buf: &[u8],
        version: IpVersion,
        proto: u8,
        l4: usize,
        end: usize,
    ) -> Option<Packet> {
        match proto {
            PROTO_TCP => {
                if end < l4 + 20 {
                    return None;
                }
                let doff = usize::from(buf[l4 + 12] >> 4) * 4;
                if doff < 20 || l4 + doff > end {
                    return None;
                }
                Some(Packet {
                    version,
                    transport: Transport::Tcp,
                    l4,
                    payload: l4 + doff,
                    end,
                })
            }
            PROTO_UDP => {
                if end < l4 + 8 {
                    return None;
                }
                Some(Packet {
                    version,
                    transport: Transport::Udp,
                    l4,
                    payload: l4 + 8,
                    end,
                })
            }
            _ => None,
        }
    }

    pub fn payload<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[self.payload..self.end]
    }

    pub fn src_port(&self, buf: &[u8]) -> u16 {
        be16(buf, self.l4)
    }

    pub fn dst_port(&self, buf: &[u8]) -> u16 {
        be16(buf, self.l4 + 2)
    }

    pub fn set_src_port(&self, buf: &mut [u8], port: u16) {
        put16(buf, self.l4, port);
    }

    pub fn set_dst_port(&self, buf: &mut [u8], port: u16) {
        put16(buf, self.l4 + 2, port);
    }

    fn addr_range(&self, src: bool) -> std::ops::Range<usize> {
        match (self.version, src) {
            (IpVersion::V4, true) => 12..16,
            (IpVersion::V4, false) => 16..20,
            (IpVersion::V6, true) => 8..24,
            (IpVersion::V6, false) => 24..40,
        }
    }

    fn read_addr(&self, buf: &[u8], src: bool) -> IpAddr {
        let b = &buf[self.addr_range(src)];
        match self.version {
            IpVersion::V4 => IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
            IpVersion::V6 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                IpAddr::V6(Ipv6Addr::from(a))
            }
        }
    }

    /// Writes an address. Returns `false` if the address family does not match.
    fn write_addr(&self, buf: &mut [u8], src: bool, addr: IpAddr) -> bool {
        let range = self.addr_range(src);
        match (self.version, addr) {
            (IpVersion::V4, IpAddr::V4(a)) => buf[range].copy_from_slice(&a.octets()),
            (IpVersion::V6, IpAddr::V6(a)) => buf[range].copy_from_slice(&a.octets()),
            _ => return false,
        }
        true
    }

    pub fn src_addr(&self, buf: &[u8]) -> IpAddr {
        self.read_addr(buf, true)
    }

    pub fn dst_addr(&self, buf: &[u8]) -> IpAddr {
        self.read_addr(buf, false)
    }

    pub fn set_src_addr(&self, buf: &mut [u8], addr: IpAddr) -> bool {
        self.write_addr(buf, true, addr)
    }

    pub fn set_dst_addr(&self, buf: &mut [u8], addr: IpAddr) -> bool {
        self.write_addr(buf, false, addr)
    }

    /// IPv4 TTL or IPv6 hop limit.
    pub fn ttl(&self, buf: &[u8]) -> u8 {
        match self.version {
            IpVersion::V4 => buf[8],
            IpVersion::V6 => buf[7],
        }
    }

    pub fn set_ttl(&self, buf: &mut [u8], ttl: u8) {
        match self.version {
            IpVersion::V4 => buf[8] = ttl,
            IpVersion::V6 => buf[7] = ttl,
        }
    }

    /// TCP sequence number. Only valid for TCP packets.
    pub fn tcp_seq(&self, buf: &[u8]) -> u32 {
        let o = self.l4 + 4;
        u32::from_be_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]])
    }

    pub fn set_tcp_seq(&self, buf: &mut [u8], seq: u32) {
        let o = self.l4 + 4;
        buf[o..o + 4].copy_from_slice(&seq.to_be_bytes());
    }

    /// Builds a new packet with the same IP/transport headers and a different
    /// payload. Length fields are fixed up; checksums are NOT (call [`finalize`]).
    pub fn with_payload(&self, buf: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.payload + payload.len());
        out.extend_from_slice(&buf[..self.payload]);
        out.extend_from_slice(payload);
        let total = out.len();
        match self.version {
            IpVersion::V4 => put16(&mut out, 2, total as u16),
            IpVersion::V6 => put16(&mut out, 4, (total - 40) as u16),
        }
        if self.transport == Transport::Udp {
            put16(&mut out, self.l4 + 4, (total - self.l4) as u16);
        }
        out
    }

    /// Recomputes the IPv4 header checksum and the TCP/UDP checksum.
    pub fn fill_checksums(&self, buf: &mut [u8]) {
        let (proto, pseudo) = match self.version {
            IpVersion::V4 => {
                put16(buf, 10, 0);
                let c = checksum::finish(checksum::sum(&buf[..self.l4], 0));
                put16(buf, 10, c);
                (buf[9], checksum::sum(&buf[12..20], 0))
            }
            IpVersion::V6 => (buf[6], checksum::sum(&buf[8..40], 0)),
        };
        let csum_off = match self.transport {
            Transport::Tcp => self.l4 + 16,
            Transport::Udp => self.l4 + 6,
        };
        put16(buf, csum_off, 0);
        let l4_len = (self.end - self.l4) as u64;
        // Pseudo header: addresses + protocol + upper-layer length.
        let acc = pseudo + u64::from(proto) + (l4_len >> 16) + (l4_len & 0xffff);
        let mut c = checksum::finish(checksum::sum(&buf[self.l4..self.end], acc));
        if self.transport == Transport::Udp && c == 0 {
            c = 0xffff;
        }
        put16(buf, csum_off, c);
    }
}

/// Parses `buf` and recomputes all checksums. Returns `false` if unparsable.
pub fn finalize(buf: &mut [u8]) -> bool {
    match Packet::parse(buf) {
        Some(p) => {
            p.fill_checksums(buf);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;

    #[test]
    fn parses_ipv4_tcp() {
        let pkt = ipv4_tcp([10, 0, 0, 2], [1, 2, 3, 4], 50000, 443, 1000, b"hello");
        let p = Packet::parse(&pkt).unwrap();
        assert_eq!(p.version, IpVersion::V4);
        assert_eq!(p.transport, Transport::Tcp);
        assert_eq!(p.payload(&pkt), b"hello");
        assert_eq!(p.src_port(&pkt), 50000);
        assert_eq!(p.dst_port(&pkt), 443);
        assert_eq!(p.tcp_seq(&pkt), 1000);
        assert_eq!(p.dst_addr(&pkt), "1.2.3.4".parse::<IpAddr>().unwrap());
        assert!(checksums_valid(&pkt));
    }

    #[test]
    fn parses_ipv6_udp() {
        let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::53".parse().unwrap();
        let pkt = ipv6_udp(src, dst, 40000, 53, b"query-bytes");
        let p = Packet::parse(&pkt).unwrap();
        assert_eq!(p.version, IpVersion::V6);
        assert_eq!(p.transport, Transport::Udp);
        assert_eq!(p.payload(&pkt), b"query-bytes");
        assert!(checksums_valid(&pkt));
    }

    #[test]
    fn rejects_truncated_and_fragments() {
        let pkt = ipv4_tcp([10, 0, 0, 2], [1, 2, 3, 4], 1, 2, 0, b"abc");
        assert!(Packet::parse(&pkt[..pkt.len() - 1]).is_none());
        let mut frag = pkt.clone();
        frag[6] |= 0x20; // more fragments
        assert!(Packet::parse(&frag).is_none());
        assert!(Packet::parse(&[]).is_none());
        assert!(Packet::parse(&[0x45; 10]).is_none());
    }

    #[test]
    fn with_payload_fixes_lengths() {
        let pkt = ipv4_udp([10, 0, 0, 2], [8, 8, 8, 8], 1234, 53, b"abcdef");
        let p = Packet::parse(&pkt).unwrap();
        let mut out = p.with_payload(&pkt, b"xy");
        assert!(finalize(&mut out));
        let q = Packet::parse(&out).unwrap();
        assert_eq!(q.payload(&out), b"xy");
        assert!(checksums_valid(&out));
    }
}
