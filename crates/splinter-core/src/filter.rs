//! Builds WinDivert filter expressions for a [`Strategy`].
//!
//! The filter is kept narrow on purpose: only packets that can actually be
//! modified are copied to user space, everything else stays in the kernel.

use crate::strategy::Strategy;

const PRIVATE_V4: &[(&str, &str)] = &[
    ("10.0.0.0", "10.255.255.255"),
    ("127.0.0.0", "127.255.255.255"),
    ("169.254.0.0", "169.254.255.255"),
    ("172.16.0.0", "172.31.255.255"),
    ("192.168.0.0", "192.168.255.255"),
];

const PRIVATE_V6: &[(&str, &str)] = &[
    ("fc00::0", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ("fe80::0", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
];

fn outside(field: &str, ranges: &[(&str, &str)]) -> String {
    ranges
        .iter()
        .map(|(lo, hi)| format!("({field} < {lo} or {field} > {hi})"))
        .collect::<Vec<_>>()
        .join(" and ")
}

fn public_destination() -> String {
    public("Dst")
}

/// `side` is `Dst` or `Src`.
fn public(side: &str) -> String {
    format!(
        "((ip and {}) or (ipv6 and {}))",
        outside(&format!("ip.{side}Addr"), PRIVATE_V4),
        outside(&format!("ipv6.{side}Addr"), PRIVATE_V6)
    )
}

fn port_list(field: &str, ports: &[u16]) -> String {
    ports
        .iter()
        .map(|p| format!("{field} == {p}"))
        .collect::<Vec<_>>()
        .join(" or ")
}

/// Conditions on outbound packets, and on inbound packets, that the engine
/// needs. Each condition puts the cheap protocol/port/length tests first and
/// the address range tests last, so most packets are rejected after a
/// comparison or two.
#[derive(Default)]
struct Parts {
    outbound: Vec<String>,
    inbound: Vec<String>,
}

fn tcp_part(s: &Strategy, parts: &mut Parts) {
    if !s.tcp_enabled() {
        return;
    }
    let mut ports = Vec::new();
    let mut payload = Vec::new();
    if s.https {
        ports.push(port_list("tcp.DstPort", &s.tls_ports()));
        payload.push("(tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03)".to_string());
    }
    if s.http {
        ports.push("tcp.DstPort == 80".to_string());
        // First four bytes of common HTTP methods, big endian.
        for word in [
            b"GET ", b"POST", b"HEAD", b"PUT ", b"OPTI", b"DELE", b"PATC", b"CONN",
        ] {
            payload.push(format!(
                "tcp.Payload32[0] == 0x{:08X}",
                u32::from_be_bytes(*word)
            ));
        }
    }
    parts.outbound.push(format!(
        "(tcp and ({}) and tcp.PayloadLength > 0 and ({}) and {})",
        ports.join(" or "),
        payload.join(" or "),
        public_destination()
    ));
    if s.needs_syn_ack() {
        // SYN-ACKs from servers, to learn their hop count (auto TTL).
        let mut src = Vec::new();
        if s.https {
            src.extend(s.tls_ports());
        }
        if s.http {
            src.push(80);
        }
        parts.inbound.push(format!(
            "(tcp and tcp.Syn and tcp.Ack and ({}) and {})",
            port_list("tcp.SrcPort", &src),
            public("Src")
        ));
    }
    if s.tracks_flows() {
        // TLS record splitting changes the stream length: every later packet
        // of those connections needs its sequence (outbound) or ACK/SACK
        // (inbound) numbers translated, so all of them come to user space.
        let ports = s.tls_ports();
        parts.outbound.push(format!(
            "(tcp and ({}) and {})",
            port_list("tcp.DstPort", &ports),
            public_destination()
        ));
        parts.inbound.push(format!(
            "(tcp and tcp.Ack and ({}) and {})",
            port_list("tcp.SrcPort", &ports),
            public("Src")
        ));
    }
}

fn dns_part(s: &Strategy, parts: &mut Parts) {
    if !s.doh.is_empty() {
        // DoH: queries are answered locally, no replies from a resolver to catch.
        parts
            .outbound
            .push("(udp and udp.DstPort == 53)".to_string());
        return;
    }
    if !s.dns.enabled() {
        return;
    }
    let mut out_fam = Vec::new();
    let mut replies = Vec::new();
    if let Some(v4) = s.dns.v4 {
        out_fam.push("ip");
        replies.push(format!(
            "(udp.SrcPort == {} and ip and ip.SrcAddr == {})",
            v4.port(),
            v4.ip()
        ));
    }
    if let Some(v6) = s.dns.v6 {
        out_fam.push("ipv6");
        replies.push(format!(
            "(udp.SrcPort == {} and ipv6 and ipv6.SrcAddr == {})",
            v6.port(),
            v6.ip()
        ));
    }
    parts.outbound.push(format!(
        "(udp and udp.DstPort == 53 and ({}))",
        out_fam.join(" or ")
    ));
    parts
        .inbound
        .push(format!("(udp and ({}))", replies.join(" or ")));
}

fn udp_part(s: &Strategy, parts: &mut Parts) {
    if !s.udp_fake_enabled() {
        return;
    }
    let mut alts = vec![
        // Discord voice IP discovery: 74 bytes starting with 0x00010046, sent
        // to a voice server port (50000+). Game STUN/UDP on other ports is
        // never looked at.
        "(udp.DstPort >= 50000 and udp.PayloadLength == 74 and udp.Payload32[0] == 0x00010046)"
            .to_string(),
    ];
    if !s.block_quic {
        alts.push(
            "(udp.DstPort == 443 and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0xC0)"
                .to_string(),
        );
    }
    parts.outbound.push(format!(
        "(udp and ({}) and {})",
        alts.join(" or "),
        public_destination()
    ));
}

/// True if the main filter needs any inbound packet. When it does not, the
/// filter starts with `outbound`, so no inbound packet (game traffic
/// included) is ever copied out of the kernel.
pub fn needs_inbound(s: &Strategy) -> bool {
    !main_parts(s).inbound.is_empty()
}

fn main_parts(s: &Strategy) -> Parts {
    let mut parts = Parts::default();
    tcp_part(s, &mut parts);
    dns_part(s, &mut parts);
    udp_part(s, &mut parts);
    parts
}

/// Main filter: everything the engine needs to see. `None` if nothing is enabled.
pub fn main_filter(s: &Strategy) -> Option<String> {
    let Parts { outbound, inbound } = main_parts(s);
    match (outbound.is_empty(), inbound.is_empty()) {
        (true, true) => None,
        (false, true) => Some(format!(
            "outbound and !impostor and !loopback and ({})",
            outbound.join(" or ")
        )),
        _ => {
            let mut sides = Vec::new();
            if !outbound.is_empty() {
                sides.push(format!("(outbound and ({}))", outbound.join(" or ")));
            }
            if !inbound.is_empty() {
                sides.push(format!("(inbound and ({}))", inbound.join(" or ")));
            }
            Some(format!(
                "!impostor and !loopback and ({})",
                sides.join(" or ")
            ))
        }
    }
}

/// QUIC long-header packets of version 1 or 2 (RFC 9369). Opened with the
/// DROP flag: blocking them makes browsers fall back to TCP.
pub fn quic_filter() -> &'static str {
    "outbound and udp and udp.DstPort == 443 and !impostor and !loopback \
     and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0xC0 \
     and (udp.Payload32[1b] == 0x00000001 or udp.Payload32[1b] == 0x6B3343CF)"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn balanced(s: &str) -> bool {
        let mut depth = 0i32;
        for c in s.chars() {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            if depth < 0 {
                return false;
            }
        }
        depth == 0
    }

    #[test]
    fn doh_filter_only_catches_queries() {
        let f = main_filter(&Strategy::preset("turkey").unwrap()).unwrap();
        assert!(balanced(&f));
        assert!(f.contains("udp.DstPort == 53"));
        assert!(!f.contains("udp.SrcPort == 1253"));
    }

    #[test]
    fn turkey_filter_has_everything() {
        let f = main_filter(&Strategy::preset("turkey-plaindns").unwrap()).unwrap();
        assert!(balanced(&f), "{f}");
        assert!(f.contains("tcp.DstPort == 443"));
        assert!(f.contains("tcp.DstPort == 80"));
        assert!(f.contains("tcp.Payload32[0] == 0x47455420")); // "GET "
        assert!(f.contains("udp.DstPort == 53"));
        assert!(f.contains("udp.SrcPort == 1253 and ip and ip.SrcAddr == 77.88.8.8"));
        assert!(f.contains("udp.SrcPort == 1253 and ipv6 and ipv6.SrcAddr == 2a02:6b8::feed:ff"));
    }

    #[test]
    fn udp_decoys_in_filter() {
        let mut s = Strategy::preset("turkey").unwrap();
        let f = main_filter(&s).unwrap();
        assert!(f.contains("0x00010046") && f.contains("udp.DstPort == 443"));
        s.block_quic = true;
        let f = main_filter(&s).unwrap();
        assert!(balanced(&f));
        assert!(
            !f.contains("udp.DstPort == 443"),
            "QUIC is dropped by its own handle"
        );
    }

    #[test]
    fn dns_only_has_no_tcp() {
        let f = main_filter(&Strategy::preset("dns-only").unwrap()).unwrap();
        assert!(balanced(&f));
        assert!(!f.contains("tcp"));
    }

    #[test]
    fn auto_ttl_catches_syn_acks() {
        let f = main_filter(&Strategy::preset("autottl").unwrap()).unwrap();
        assert!(balanced(&f), "{f}");
        assert!(f.contains("(inbound and ((tcp and tcp.Syn and tcp.Ack"));
        assert!(f.contains("ip.SrcAddr < 10.0.0.0"));
        let f = main_filter(&Strategy::preset("turkey").unwrap()).unwrap();
        assert!(!f.contains("tcp.Syn"));
    }

    #[test]
    fn chain_ports_in_filter() {
        let mut s = Strategy::preset("chain").unwrap();
        s.chain[0].ports = vec![443, 2053];
        let f = main_filter(&s).unwrap();
        assert!(balanced(&f), "{f}");
        assert!(f.contains("tcp.DstPort == 443 or tcp.DstPort == 2053"));
    }

    #[test]
    fn nothing_enabled() {
        assert!(main_filter(&Strategy::default()).is_none());
        assert!(balanced(quic_filter()));
        assert!(quic_filter().contains("0x6B3343CF"), "QUIC v2");
    }

    #[test]
    fn tlsrec_catches_whole_connections() {
        let f = main_filter(&Strategy::preset("tlsrec").unwrap()).unwrap();
        assert!(balanced(&f));
        assert!(f.contains("(tcp and tcp.Ack and (tcp.SrcPort == 443) and"));
        assert!(f.contains("(tcp and (tcp.DstPort == 443) and ((ip"));
        assert!(f.starts_with("!impostor"));
        let t = main_filter(&Strategy::preset("turkey").unwrap()).unwrap();
        assert!(!t.contains("tcp.SrcPort == 443"));
    }

    #[test]
    fn outbound_only_when_nothing_inbound_is_needed() {
        for name in [
            "turkey",
            "turkey-nofake",
            "multidisorder",
            "fake-badseq",
            "chain",
            "dns-only",
        ] {
            let s = Strategy::preset(name).unwrap();
            let f = main_filter(&s).unwrap();
            assert!(balanced(&f), "{name}: {f}");
            assert!(!needs_inbound(&s), "{name}");
            assert!(f.starts_with("outbound and "), "{name}: {f}");
            assert!(!f.contains("inbound"), "{name}: {f}");
        }
        for name in ["autottl", "turkey-plaindns", "tlsrec"] {
            let s = Strategy::preset(name).unwrap();
            assert!(needs_inbound(&s), "{name}");
            let f = main_filter(&s).unwrap();
            assert!(
                f.contains("(outbound and (") && f.contains("(inbound and ("),
                "{f}"
            );
        }
    }

    #[test]
    fn cheap_checks_come_before_address_ranges() {
        let f = main_filter(&Strategy::preset("turkey").unwrap()).unwrap();
        // Every TCP/UDP alternative tests ports before the private ranges.
        for alt in [
            "(tcp and (tcp.DstPort == 443",
            "(udp and ((udp.DstPort >= 50000",
        ] {
            let at = f.find(alt).unwrap_or_else(|| panic!("{alt} in {f}"));
            let range = f[at..].find("ip.DstAddr").unwrap();
            let port = f[at..].find("DstPort").unwrap();
            assert!(port < range, "{alt}");
        }
        // Discord's 74-byte packets only on voice ports.
        assert!(f.contains("udp.DstPort >= 50000 and udp.PayloadLength == 74"));
        assert!(quic_filter().starts_with("outbound and udp and udp.DstPort == 443"));
    }
}
