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

fn tcp_part(s: &Strategy) -> Option<String> {
    if !s.tcp_enabled() {
        return None;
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
    let mut out = format!(
        "(outbound and tcp and ({}) and tcp.PayloadLength > 0 and {} and ({}))",
        ports.join(" or "),
        public_destination(),
        payload.join(" or ")
    );
    if s.needs_syn_ack() {
        // SYN-ACKs from servers, to learn their hop count (auto TTL).
        let mut src = Vec::new();
        if s.https {
            src.extend(s.tls_ports());
        }
        if s.http {
            src.push(80);
        }
        out.push_str(&format!(
            " or (inbound and tcp and tcp.Syn and tcp.Ack and ({}) and {})",
            port_list("tcp.SrcPort", &src),
            public("Src")
        ));
    }
    if s.tracks_flows() {
        // TLS record splitting changes the stream length: every later packet
        // of those connections needs its sequence (outbound) or ACK/SACK
        // (inbound) numbers translated, so all of them come to user space.
        let ports = s.tls_ports();
        out.push_str(&format!(
            " or (outbound and tcp and ({}) and {}) or (inbound and tcp and tcp.Ack and ({}) and {})",
            port_list("tcp.DstPort", &ports),
            public_destination(),
            port_list("tcp.SrcPort", &ports),
            public("Src")
        ));
    }
    Some(out)
}

fn dns_part(s: &Strategy) -> Option<String> {
    if !s.doh.is_empty() {
        // DoH: queries are answered locally, no replies from a resolver to catch.
        return Some("(outbound and udp and udp.DstPort == 53)".to_string());
    }
    if !s.dns.enabled() {
        return None;
    }
    let mut out_fam = Vec::new();
    let mut replies = Vec::new();
    if let Some(v4) = s.dns.v4 {
        out_fam.push("ip");
        replies.push(format!(
            "(ip and ip.SrcAddr == {} and udp.SrcPort == {})",
            v4.ip(),
            v4.port()
        ));
    }
    if let Some(v6) = s.dns.v6 {
        out_fam.push("ipv6");
        replies.push(format!(
            "(ipv6 and ipv6.SrcAddr == {} and udp.SrcPort == {})",
            v6.ip(),
            v6.port()
        ));
    }
    Some(format!(
        "(outbound and udp and udp.DstPort == 53 and ({})) or (inbound and udp and ({}))",
        out_fam.join(" or "),
        replies.join(" or ")
    ))
}

fn udp_part(s: &Strategy) -> Option<String> {
    if !s.udp_fake_enabled() {
        return None;
    }
    let mut parts = vec![
        // Discord voice IP discovery: 74 bytes starting with 0x00010046.
        "(udp.PayloadLength == 74 and udp.Payload32[0] == 0x00010046)".to_string(),
    ];
    if !s.block_quic {
        parts.push(
            "(udp.DstPort == 443 and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0xC0)"
                .to_string(),
        );
    }
    Some(format!(
        "(outbound and udp and {} and ({}))",
        public_destination(),
        parts.join(" or ")
    ))
}

/// Main filter: everything the engine needs to see. `None` if nothing is enabled.
pub fn main_filter(s: &Strategy) -> Option<String> {
    let parts: Vec<String> = [tcp_part(s), dns_part(s), udp_part(s)]
        .into_iter()
        .flatten()
        .collect();
    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "!impostor and !loopback and ({})",
        parts.join(" or ")
    ))
}

/// QUIC long-header packets of version 1 or 2 (RFC 9369). Opened with the
/// DROP flag: blocking them makes browsers fall back to TCP.
pub fn quic_filter() -> &'static str {
    "outbound and !impostor and !loopback and udp and udp.DstPort == 443 \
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
        assert!(f.contains("ip.SrcAddr == 77.88.8.8 and udp.SrcPort == 1253"));
        assert!(f.contains("ipv6.SrcAddr == 2a02:6b8::feed:ff and udp.SrcPort == 1253"));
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
        assert!(f.contains("inbound and tcp and tcp.Syn and tcp.Ack"));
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
        assert!(f.contains("inbound and tcp and tcp.Ack and (tcp.SrcPort == 443)"));
        assert!(f.contains("(outbound and tcp and (tcp.DstPort == 443) and"));
        let t = main_filter(&Strategy::preset("turkey").unwrap()).unwrap();
        assert!(!t.contains("tcp.SrcPort == 443"));
    }
}
