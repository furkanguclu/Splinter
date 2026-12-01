//! Recognising UDP protocols that DPI boxes inspect.

/// QUIC v1 Initial packet (long header, type Initial, version 1).
/// Clients pad Initial packets to at least 1200 bytes.
pub fn is_quic_initial(p: &[u8]) -> bool {
    p.len() >= 1200 && p[0] & 0xf0 == 0xc0 && p[1..5] == [0, 0, 0, 1]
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
        p[0] = 0xe1; // Handshake packet, not Initial
        assert!(!is_quic_initial(&p));
        assert!(!is_quic_initial(&p[..100]));
    }

    #[test]
    fn discord() {
        let mut p = vec![0u8; 74];
        p[..4].copy_from_slice(&[0, 1, 0, 0x46]);
        assert!(is_discord_ip_discovery(&p));
        assert!(!is_discord_ip_discovery(&p[..73]));
    }
}
