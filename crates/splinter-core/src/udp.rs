//! Recognising UDP protocols that DPI boxes inspect.

/// QUIC version 1 (RFC 9000).
pub const QUIC_V1: u32 = 0x0000_0001;
/// QUIC version 2 (RFC 9369).
pub const QUIC_V2: u32 = 0x6b33_43cf;

/// Long-header packet type bits (`0x30` mask of the first byte) of an
/// Initial packet: `00` in v1, `01` in v2 (RFC 9369 section 3.2).
fn initial_type_bits(version: u32) -> Option<u8> {
    match version {
        QUIC_V1 => Some(0x00),
        QUIC_V2 => Some(0x10),
        _ => None,
    }
}

/// If `p` is a QUIC v1 or v2 Initial packet, its version.
/// Clients pad Initial packets to at least 1200 bytes.
pub fn quic_initial_version(p: &[u8]) -> Option<u32> {
    if p.len() < 1200 || p[0] & 0xc0 != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
    (p[0] & 0x30 == initial_type_bits(version)?).then_some(version)
}

/// QUIC v1 or v2 Initial packet (long header, type Initial).
pub fn is_quic_initial(p: &[u8]) -> bool {
    quic_initial_version(p).is_some()
}

/// First five bytes of a decoy Initial of `version`: header form, fixed
/// bit, Initial type bits, random low bits from `noise`, then the version.
pub fn quic_initial_header(version: u32, noise: u8) -> [u8; 5] {
    let bits = initial_type_bits(version).unwrap_or(0);
    let v = version.to_be_bytes();
    [0xc0 | bits | (noise & 0x0f), v[0], v[1], v[2], v[3]]
}

/// Discord voice "IP discovery" request: type 0x0001, length 70, 74 bytes total.
/// It is the first packet a Discord client sends to a voice server.
pub fn is_discord_ip_discovery(p: &[u8]) -> bool {
    p.len() == 74 && p[..4] == [0x00, 0x01, 0x00, 0x46]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic() {
        let mut p = vec![0u8; 1200];
        p[0] = 0xc1;
        p[4] = 1;
        assert!(is_quic_initial(&p));
        assert_eq!(quic_initial_version(&p), Some(QUIC_V1));
        p[0] = 0xe1; // Handshake packet, not Initial
        assert!(!is_quic_initial(&p));
        assert!(!is_quic_initial(&p[..100]));
    }

    #[test]
    fn quic_v2() {
        let mut p = vec![0u8; 1200];
        p[1..5].copy_from_slice(&QUIC_V2.to_be_bytes());
        p[0] = 0xd3; // v2 Initial: type bits 01
        assert_eq!(quic_initial_version(&p), Some(QUIC_V2));
        p[0] = 0xc3; // type bits 00 is Retry in v2, not Initial
        assert!(!is_quic_initial(&p));
        p[1..5].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        p[0] = 0xc0;
        assert!(!is_quic_initial(&p), "unknown version");
        // Decoy headers round-trip.
        for v in [QUIC_V1, QUIC_V2] {
            let mut d = vec![0u8; 1200];
            d[..5].copy_from_slice(&quic_initial_header(v, 0xab));
            assert_eq!(quic_initial_version(&d), Some(v));
        }
    }

    #[test]
    fn discord() {
        let mut p = vec![0u8; 74];
        p[..4].copy_from_slice(&[0, 1, 0, 0x46]);
        assert!(is_discord_ip_discovery(&p));
        assert!(!is_discord_ip_discovery(&p[..73]));
    }
}
