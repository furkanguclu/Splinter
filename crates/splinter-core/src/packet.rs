//! Minimal, bounds-checked IPv4/IPv6 + TCP/UDP packet view.
//!
//! A [`Packet`] only stores offsets; the bytes stay in the caller's buffer.
//! IPv6 hop-by-hop and destination-options extension headers are skipped.
//! IPv4/IPv6 fragments and IPv6 routing, AH and ESP headers are not parsed
//! (such packets are simply passed through untouched by the engine).

use crate::checksum;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

/// TCP flag bits (byte 13 of the TCP header).
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

/// IPv6 extension headers that may precede TCP/UDP.
const V6_HOP_BY_HOP: u8 = 0;
const V6_DEST_OPTS: u8 = 60;
/// Upper bound on chained extension headers we are willing to walk.
const V6_MAX_EXT: usize = 8;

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
    /// IP protocol number of the transport (after any IPv6 extension headers).
    pub proto: u8,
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
                // Walk hop-by-hop / destination-options headers. Fragment
                // (44), routing (43), AH (51), ESP (50) and anything else
                // unknown end the walk and are rejected by `parse_l4`.
                let mut next = buf[6];
                let mut off = 40;
                for _ in 0..V6_MAX_EXT {
                    if next != V6_HOP_BY_HOP && next != V6_DEST_OPTS {
                        break;
                    }
                    if off + 8 > total {
                        return None;
                    }
                    let len = (usize::from(buf[off + 1]) + 1) * 8;
                    next = buf[off];
                    off += len;
                    if off > total {
                        return None;
                    }
                }
                Self::parse_l4(buf, IpVersion::V6, next, off, total)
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
                    proto,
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
                    proto,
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

    /// TCP flags byte. Only valid for TCP packets.
    pub fn tcp_flags(&self, buf: &[u8]) -> u8 {
        buf[self.l4 + 13]
    }

    pub fn set_tcp_flags(&self, buf: &mut [u8], flags: u8) {
        buf[self.l4 + 13] = flags;
    }

    /// TCP acknowledgment number field.
    pub fn set_tcp_ack(&self, buf: &mut [u8], ack: u32) {
        let o = self.l4 + 8;
        buf[o..o + 4].copy_from_slice(&ack.to_be_bytes());
    }

    pub fn tcp_ack(&self, buf: &[u8]) -> u32 {
        let o = self.l4 + 8;
        u32::from_be_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]])
    }

    /// Rewrites every edge of the TCP SACK option (kind 5) with `f`.
    /// Returns true if there was one. Checksums are not updated.
    pub fn map_tcp_sack(&self, buf: &mut [u8], f: impl Fn(u32) -> u32) -> bool {
        let mut i = self.l4 + 20;
        let end = self.payload.min(buf.len());
        let mut found = false;
        while i < end {
            match buf[i] {
                0 => break,
                1 => i += 1,
                kind => {
                    let Some(&len) = buf.get(i + 1) else { break };
                    let len = usize::from(len);
                    if len < 2 || i + len > end {
                        break;
                    }
                    if kind == 5 {
                        let mut e = i + 2;
                        while e + 4 <= i + len {
                            let v =
                                u32::from_be_bytes([buf[e], buf[e + 1], buf[e + 2], buf[e + 3]]);
                            buf[e..e + 4].copy_from_slice(&f(v).to_be_bytes());
                            e += 4;
                        }
                        found = true;
                    }
                    i += len;
                }
            }
        }
        found
    }

    /// Makes the TCP/UDP checksum wrong on purpose (call after
    /// [`fill_checksums`](Self::fill_checksums)). Servers drop such packets,
    /// many DPI boxes do not verify the checksum.
    pub fn corrupt_l4_checksum(&self, buf: &mut [u8]) {
        let off = match self.transport {
            Transport::Tcp => self.l4 + 16,
            Transport::Udp => self.l4 + 6,
        };
        let c = be16(buf, off);
        put16(buf, off, c.wrapping_add(0x1d) | 1);
    }

    /// Builds a new packet with the same IP/transport headers and a different
    /// payload. Length fields are fixed up; checksums are NOT (call [`finalize`]).
    ///
    /// Returns `None` if the result would not fit the 16-bit IP / UDP length
    /// fields (e.g. a large segment handed over by TCP segmentation offload).
    pub fn with_payload(&self, buf: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
        let total = self.payload + payload.len();
        let ip_len = match self.version {
            IpVersion::V4 => total,
            IpVersion::V6 => total - 40,
        };
        let ip_len = u16::try_from(ip_len).ok()?;
        let udp_len = u16::try_from(total - self.l4).ok()?;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&buf[..self.payload]);
        out.extend_from_slice(payload);
        match self.version {
            IpVersion::V4 => put16(&mut out, 2, ip_len),
            IpVersion::V6 => put16(&mut out, 4, ip_len),
        }
        if self.transport == Transport::Udp {
            put16(&mut out, self.l4 + 4, udp_len);
        }
        Some(out)
    }

    /// IPv4 Identification field (`None` for IPv6, which has none).
    pub fn ipv4_id(&self, buf: &[u8]) -> Option<u16> {
        (self.version == IpVersion::V4).then(|| be16(buf, 4))
    }

    /// Sets the IPv4 Identification field and fixes only the IP header
    /// checksum, so a deliberately wrong TCP/UDP checksum stays wrong.
    /// Does nothing for IPv6.
    pub fn set_ipv4_id(&self, buf: &mut [u8], id: u16) {
        if self.version != IpVersion::V4 {
            return;
        }
        put16(buf, 4, id);
        put16(buf, 10, 0);
        let c = checksum::finish(checksum::sum(&buf[..self.l4], 0));
        put16(buf, 10, c);
    }

    /// Recomputes the IPv4 header checksum and the TCP/UDP checksum.
    pub fn fill_checksums(&self, buf: &mut [u8]) {
        let (proto, pseudo) = match self.version {
            IpVersion::V4 => {
                put16(buf, 10, 0);
                let c = checksum::finish(checksum::sum(&buf[..self.l4], 0));
                put16(buf, 10, c);
                (self.proto, checksum::sum(&buf[12..20], 0))
            }
            IpVersion::V6 => (self.proto, checksum::sum(&buf[8..40], 0)),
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
        let mut out = p.with_payload(&pkt, b"xy").unwrap();
        assert!(finalize(&mut out));
        let q = Packet::parse(&out).unwrap();
        assert_eq!(q.payload(&out), b"xy");
        assert!(checksums_valid(&out));
    }

    #[test]
    fn with_payload_refuses_oversized() {
        let pkt = ipv4_tcp([10, 0, 0, 2], [1, 2, 3, 4], 1, 443, 0, b"x");
        let p = Packet::parse(&pkt).unwrap();
        let big = vec![0u8; 0x1_0000];
        assert!(p.with_payload(&pkt, &big).is_none());
        let fits = vec![0u8; 0xFFFF - 40];
        assert!(p.with_payload(&pkt, &fits).is_some());
        let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let v6 = ipv6_tcp(src, src, 1, 443, 0, b"x");
        let p6 = Packet::parse(&v6).unwrap();
        assert!(p6.with_payload(&v6, &vec![0u8; 0xFFFF - 20]).is_some());
        assert!(p6.with_payload(&v6, &vec![0u8; 0xFFFF - 19]).is_none());
    }

    #[test]
    fn ipv4_id_keeps_l4_checksum() {
        let mut pkt = ipv4_tcp([10, 0, 0, 2], [1, 2, 3, 4], 1, 443, 0, b"x");
        let p = Packet::parse(&pkt).unwrap();
        p.corrupt_l4_checksum(&mut pkt);
        let l4_sum = pkt[p.l4 + 16..p.l4 + 18].to_vec();
        p.set_ipv4_id(&mut pkt, 0xBEEF);
        assert_eq!(p.ipv4_id(&pkt), Some(0xBEEF));
        assert_eq!(
            pkt[p.l4 + 16..p.l4 + 18],
            l4_sum[..],
            "TCP checksum untouched"
        );
        // IPv4 header checksum is valid again.
        assert_eq!(checksum::finish(checksum::sum(&pkt[..20], 0)), 0);
    }

    /// Inserts an 8-byte IPv6 extension header of type `ext` after the fixed header.
    fn with_v6_ext(pkt: &[u8], ext: u8) -> Vec<u8> {
        let mut out = pkt[..40].to_vec();
        let inner = pkt[6];
        out[6] = ext;
        let plen = u16::from_be_bytes([pkt[4], pkt[5]]) + 8;
        out[4..6].copy_from_slice(&plen.to_be_bytes());
        out.extend_from_slice(&[inner, 0, 1, 4, 0, 0, 0, 0]); // PadN option
        out.extend_from_slice(&pkt[40..]);
        out
    }

    #[test]
    fn ipv6_extension_headers() {
        let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let pkt = ipv6_tcp(src, dst, 50000, 443, 9, b"hello");
        // Hop-by-hop and destination options are skipped.
        for ext in [V6_HOP_BY_HOP, V6_DEST_OPTS] {
            let e = with_v6_ext(&pkt, ext);
            let p = Packet::parse(&e).unwrap();
            assert_eq!((p.l4, p.proto), (48, PROTO_TCP));
            assert_eq!(p.payload(&e), b"hello");
            assert_eq!(p.dst_port(&e), 443);
            // Checksums still use the real transport protocol.
            let mut c = e.clone();
            assert!(finalize(&mut c));
            assert_eq!(c, e, "checksum unchanged by the extension header");
        }
        // Fragment and routing headers are not touched.
        assert!(Packet::parse(&with_v6_ext(&pkt, 44)).is_none());
        assert!(Packet::parse(&with_v6_ext(&pkt, 43)).is_none());
        // Truncated extension header.
        let mut bad = with_v6_ext(&pkt, V6_HOP_BY_HOP);
        bad[41] = 200;
        assert!(Packet::parse(&bad).is_none());
    }

    #[test]
    fn tcp_flags_and_bad_checksum() {
        let mut pkt = ipv4_tcp([10, 0, 0, 2], [1, 2, 3, 4], 1, 443, 0, b"x");
        let p = Packet::parse(&pkt).unwrap();
        assert_eq!(p.tcp_flags(&pkt), TCP_PSH | TCP_ACK);
        p.set_tcp_flags(&mut pkt, TCP_PSH);
        p.fill_checksums(&mut pkt);
        assert!(checksums_valid(&pkt));
        p.corrupt_l4_checksum(&mut pkt);
        assert!(!checksums_valid(&pkt));
    }

    #[test]
    fn sack_edges_are_mapped() {
        // MSS, NOP, NOP, SACK with two blocks, NOP padding.
        let mut opt = vec![2, 4, 5, 0xb4, 1, 1, 5, 18];
        for v in [10u32, 20, 30, 40] {
            opt.extend(v.to_be_bytes());
        }
        opt.extend([1, 1, 1, 1]);
        let mut pkt = ipv4_tcp_full(
            [1, 2, 3, 4],
            [10, 0, 0, 2],
            443,
            5000,
            1,
            99,
            TCP_ACK,
            &opt,
            b"hi",
        );
        let p = Packet::parse(&pkt).unwrap();
        assert_eq!(p.tcp_ack(&pkt), 99);
        assert_eq!(p.payload(&pkt), b"hi");
        assert!(p.map_tcp_sack(&mut pkt, |v| v + 1));
        let o = p.l4 + 28;
        let got: Vec<u32> = (0..4)
            .map(|i| u32::from_be_bytes(pkt[o + 4 * i..o + 4 * i + 4].try_into().unwrap()))
            .collect();
        assert_eq!(got, vec![11, 21, 31, 41]);
        assert_eq!(pkt[p.l4 + 22..p.l4 + 24], [0x05, 0xb4], "MSS untouched");
        // No options, or a broken length: nothing happens.
        let mut plain = ipv4_tcp([1, 2, 3, 4], [10, 0, 0, 2], 443, 5000, 1, b"x");
        let q = Packet::parse(&plain).unwrap();
        assert!(!q.map_tcp_sack(&mut plain, |v| v + 1));
        let mut bad = ipv4_tcp_full(
            [1, 2, 3, 4],
            [10, 0, 0, 2],
            443,
            5000,
            1,
            0,
            TCP_ACK,
            &[5, 40, 0, 0],
            b"",
        );
        let q = Packet::parse(&bad).unwrap();
        assert!(!q.map_tcp_sack(&mut bad, |v| v + 1));
    }
}
