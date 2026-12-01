//! Decoy payloads sent with a low TTL. The DPI box sees them, the real
//! server never does, because the packet expires on the way.

use crate::rng::XorShift;

fn push_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}

fn push_ext(exts: &mut Vec<u8>, ty: u16, data: &[u8]) {
    push_u16(exts, ty);
    push_u16(exts, data.len() as u16);
    exts.extend_from_slice(data);
}

/// Builds a plausible TLS 1.3 ClientHello record for `sni`, padded to 512
/// bytes of handshake data like common browsers do.
pub fn client_hello(sni: &str, rng: &mut XorShift) -> Vec<u8> {
    let mut exts = Vec::new();

    // server_name
    let mut sn = Vec::new();
    push_u16(&mut sn, (sni.len() + 3) as u16);
    sn.push(0);
    push_u16(&mut sn, sni.len() as u16);
    sn.extend_from_slice(sni.as_bytes());
    push_ext(&mut exts, 0x0000, &sn);

    push_ext(&mut exts, 0x0017, &[]); // extended_master_secret
    push_ext(&mut exts, 0xff01, &[0]); // renegotiation_info
    push_ext(
        &mut exts,
        0x000a,
        &[0, 6, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
    ); // groups
    push_ext(&mut exts, 0x000b, &[1, 0]); // ec_point_formats
    push_ext(&mut exts, 0x0023, &[]); // session_ticket
    push_ext(&mut exts, 0x0010, b"\x00\x0c\x02h2\x08http/1.1"); // ALPN
    push_ext(&mut exts, 0x0005, &[1, 0, 0, 0, 0]); // status_request
    push_ext(
        &mut exts,
        0x000d,
        &[0, 16, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1],
    ); // signature_algorithms

    let mut key = [0u8; 32];
    rng.fill(&mut key);
    let mut ks = vec![0, 36, 0x00, 0x1d, 0, 32];
    ks.extend_from_slice(&key);
    push_ext(&mut exts, 0x0033, &ks); // key_share (x25519)
    push_ext(&mut exts, 0x002d, &[1, 1]); // psk_key_exchange_modes
    push_ext(&mut exts, 0x002b, &[4, 3, 4, 3, 3]); // supported_versions

    let mut body = vec![0x03, 0x03];
    let mut random = [0u8; 32];
    rng.fill(&mut random);
    body.extend_from_slice(&random);
    let mut sid = [0u8; 32];
    rng.fill(&mut sid);
    body.push(32);
    body.extend_from_slice(&sid);
    let suites: [u16; 15] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];
    push_u16(&mut body, (suites.len() * 2) as u16);
    for s in suites {
        push_u16(&mut body, s);
    }
    body.extend_from_slice(&[1, 0]); // compression: null

    // padding extension so the handshake is at least 512 bytes
    let hs_len = 4 + body.len() + 2 + exts.len();
    if hs_len + 4 < 512 {
        let pad = 512 - hs_len - 4;
        push_ext(&mut exts, 0x0015, &vec![0u8; pad]);
    }
    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x01];
    push_u16(&mut rec, hs.len() as u16);
    rec.extend_from_slice(&hs);
    rec
}

/// A harmless-looking HTTP request for `host`.
pub fn http_request(host: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n")
        .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_lengths_are_consistent() {
        let h = client_hello("www.w3.org", &mut XorShift::new(42));
        let rec_len = usize::from(u16::from_be_bytes([h[3], h[4]]));
        assert_eq!(rec_len + 5, h.len());
        let hs_len = (usize::from(h[6]) << 16) | (usize::from(h[7]) << 8) | usize::from(h[8]);
        assert_eq!(hs_len + 4, rec_len);
        assert_eq!(rec_len, 512);
    }

    #[test]
    fn http_request_has_host() {
        let r = http_request("www.w3.org");
        assert_eq!(crate::http::find_host(&r).unwrap().1, "www.w3.org");
    }
}
