//! Just enough TLS parsing to recognise a ClientHello and read its SNI,
//! and to split a handshake record into several records (`tlsrec`).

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

/// TLS record header length (type, version, length).
pub const RECORD_HEADER: usize = 5;

/// A TLS record split into several records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSplit {
    /// The rewritten bytes (the whole input, with the extra headers).
    pub bytes: Vec<u8>,
    /// New record headers: `(at, header)` means `header` was inserted just
    /// before byte `at` of the input. Ascending.
    pub inserts: Vec<(usize, [u8; RECORD_HEADER])>,
    /// Bytes of the input that were changed: `(at, new value)`. These are
    /// the length bytes of the first record's header.
    pub patches: Vec<(usize, u8)>,
}

/// Splits the TLS record at the start of `p` at the byte offsets `cuts`
/// (offsets into `p`), turning `[hdr][body]` into
/// `[hdr'][body part 1][hdr''][body part 2]...`. Every new record keeps the
/// content type and version of the original and carries its own length, so
/// the receiver reassembles the very same handshake message.
///
/// `p` may hold only the start of the record (the rest of a large
/// ClientHello can follow in later TCP segments); cuts are only allowed in
/// the part that is present. Cuts that would make an empty record, fall in
/// the header, or lie outside the record are ignored. Returns `None` if `p`
/// does not start with a handshake record or no usable cut remains.
pub fn split_record(p: &[u8], cuts: &[usize]) -> Option<RecordSplit> {
    if p.len() <= RECORD_HEADER || p[0] != 0x16 || p[1] != 0x03 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([p[3], p[4]]));
    let end = RECORD_HEADER + len; // may lie beyond p
    let limit = end.min(p.len());
    let mut cuts: Vec<usize> = cuts
        .iter()
        .copied()
        .filter(|&c| c > RECORD_HEADER && c < limit)
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    if cuts.is_empty() {
        return None;
    }
    let header = |n: usize| {
        let n = u16::try_from(n)
            .expect("piece of a 16-bit record")
            .to_be_bytes();
        [0x16, p[1], p[2], n[0], n[1]]
    };
    let first = header(cuts[0] - RECORD_HEADER);
    let patches = vec![(3, first[3]), (4, first[4])];
    let mut inserts = Vec::with_capacity(cuts.len());
    for (i, &c) in cuts.iter().enumerate() {
        let next = cuts.get(i + 1).copied().unwrap_or(end);
        inserts.push((c, header(next - c)));
    }
    let mut bytes = Vec::with_capacity(p.len() + RECORD_HEADER * inserts.len());
    bytes.extend_from_slice(&first);
    let mut from = RECORD_HEADER;
    for (at, h) in &inserts {
        bytes.extend_from_slice(&p[from..*at]);
        bytes.extend_from_slice(h);
        from = *at;
    }
    bytes.extend_from_slice(&p[from..]);
    Some(RecordSplit {
        bytes,
        inserts,
        patches,
    })
}

/// Joins consecutive handshake records back into one message body (for tests
/// and sanity checks): returns the concatenated record bodies of `p`.
pub fn record_bodies(p: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < p.len() {
        let h = p.get(pos..pos + RECORD_HEADER)?;
        let n = usize::from(u16::from_be_bytes([h[3], h[4]]));
        out.extend_from_slice(p.get(pos + RECORD_HEADER..pos + RECORD_HEADER + n)?);
        pos += RECORD_HEADER + n;
    }
    Some(out)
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
    fn split_record_keeps_the_handshake() {
        let hello = client_hello("blocked.example.org", &mut XorShift::new(3));
        let (off, name) = find_sni(&hello).unwrap();
        let mid = off + name.len() / 2;
        let rs = split_record(&hello, &[mid, 6, 1, 3, 9999, mid]).unwrap();
        // Header bytes and duplicates are ignored: cuts at 6 and mid.
        assert_eq!(
            rs.inserts.iter().map(|(a, _)| *a).collect::<Vec<_>>(),
            vec![6, mid]
        );
        assert_eq!(rs.bytes.len(), hello.len() + 2 * RECORD_HEADER);
        // Same handshake bytes, three records.
        assert_eq!(record_bodies(&rs.bytes).unwrap(), &hello[RECORD_HEADER..]);
        assert_eq!(&rs.bytes[..3], &hello[..3]);
        assert_eq!(u16::from_be_bytes([rs.bytes[3], rs.bytes[4]]), 1);
        // The SNI is no longer in one piece.
        assert!(!rs.bytes.windows(name.len()).any(|w| w == name.as_bytes()));
        assert_eq!(rs.patches, vec![(3, 0), (4, 1)]);
    }

    #[test]
    fn split_record_on_a_partial_record() {
        // The record says 1000 bytes but only 100 are in this segment.
        let mut p = vec![0x16, 0x03, 0x01, 0x03, 0xe8, 0x01];
        p.resize(100, 0xaa);
        let rs = split_record(&p, &[50, 150]).unwrap();
        assert_eq!(rs.inserts.len(), 1, "cut beyond the segment ignored");
        let h = rs.inserts[0].1;
        assert_eq!(u16::from_be_bytes([h[3], h[4]]), 1000 + 5 - 50);
        assert_eq!(u16::from_be_bytes([rs.bytes[3], rs.bytes[4]]), 45);
        assert_eq!(rs.bytes.len(), 105);
        assert!(split_record(&p, &[200]).is_none());
        assert!(split_record(b"GET / HTTP/1.1", &[3]).is_none());
        assert!(split_record(&[0x16, 0x03, 0x01, 0, 0], &[1]).is_none());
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
