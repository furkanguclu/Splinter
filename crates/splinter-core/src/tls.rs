//! Just enough TLS parsing to recognise a ClientHello and read its SNI.

/// True if the payload looks like the start of a TLS handshake record
/// (content type 0x16, legacy version 3.x). A 2-byte payload is accepted
/// too, because an earlier split may have left only the first two bytes.
pub fn is_client_hello_start(p: &[u8]) -> bool {
    match p {
        [0x16, 0x03] => true,
        [0x16, 0x03, minor, ..] => *minor <= 0x04,
        _ => false,
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from(self.u8()?) << 8 | u16::from(self.u8()?))
    }
    fn u24(&mut self) -> Option<usize> {
        Some(usize::from(self.u8()?) << 16 | usize::from(self.u16()?))
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        let end = self.pos.checked_add(n)?;
        (end <= self.buf.len()).then(|| self.pos = end)
    }
}

/// Finds the SNI host name in a ClientHello record.
/// Returns the byte offset of the name inside `p` and the name itself.
/// Works on truncated records as long as the SNI extension is present.
pub fn find_sni(p: &[u8]) -> Option<(usize, &str)> {
    let mut r = Reader { buf: p, pos: 0 };
    if r.u8()? != 0x16 {
        return None;
    }
    r.skip(4)?; // version + record length
    if r.u8()? != 0x01 {
        return None; // not a ClientHello
    }
    r.u24()?;
    r.skip(2 + 32)?; // client version + random
    let sid = usize::from(r.u8()?);
    r.skip(sid)?;
    let suites = usize::from(r.u16()?);
    r.skip(suites)?;
    let comp = usize::from(r.u8()?);
    r.skip(comp)?;
    let ext_total = usize::from(r.u16()?);
    let ext_end = r.pos + ext_total;
    while r.pos + 4 <= ext_end.min(p.len()) {
        let ty = r.u16()?;
        let len = usize::from(r.u16()?);
        if ty == 0x0000 {
            r.u16()?; // server name list length
            if r.u8()? != 0 {
                return None; // not a host_name entry
            }
            let name_len = usize::from(r.u16()?);
            let start = r.pos;
            r.skip(name_len)?;
            let name = std::str::from_utf8(&p[start..start + name_len]).ok()?;
            return Some((start, name));
        }
        r.skip(len)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::client_hello;
    use crate::rng::XorShift;

    #[test]
    fn detects_handshake_start() {
        assert!(is_client_hello_start(&[0x16, 0x03, 0x01, 0x02, 0x00]));
        assert!(is_client_hello_start(&[0x16, 0x03]));
        assert!(!is_client_hello_start(&[0x17, 0x03, 0x03]));
        assert!(!is_client_hello_start(b"GET / HTTP/1.1"));
        assert!(!is_client_hello_start(&[0x16]));
    }

    #[test]
    fn finds_sni_in_generated_hello() {
        let hello = client_hello("blocked.example.org", &mut XorShift::new(7));
        let (off, name) = find_sni(&hello).unwrap();
        assert_eq!(name, "blocked.example.org");
        assert_eq!(&hello[off..off + name.len()], name.as_bytes());
    }

    #[test]
    fn truncated_hello_still_yields_sni_or_none() {
        let hello = client_hello("a.example", &mut XorShift::new(1));
        let (off, _) = find_sni(&hello).unwrap();
        // Cut just after the name: still found.
        assert!(find_sni(&hello[..off + 9]).is_some());
        // Cut in the middle of the name: not found, no panic.
        assert!(find_sni(&hello[..off + 3]).is_none());
        for i in 0..hello.len() {
            let _ = find_sni(&hello[..i]);
        }
    }
}
