//! Minimal HTTP/1.x request detection.

const METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
];

pub fn is_request(p: &[u8]) -> bool {
    METHODS.iter().any(|m| p.starts_with(m))
}

/// Finds the value of the `Host` header. Returns its offset in `p` and the value.
pub fn find_host(p: &[u8]) -> Option<(usize, &str)> {
    find_host_header(p).map(|(_, off, h)| (off, h))
}

/// Like [`find_host`], but also returns the offset of the header name
/// (the `H` of `Host:`).
pub fn find_host_header(p: &[u8]) -> Option<(usize, usize, &str)> {
    let mut line_start = p.iter().position(|&b| b == b'\n')? + 1;
    while line_start < p.len() {
        let line_end = p[line_start..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(p.len(), |i| line_start + i);
        let line = &p[line_start..line_end];
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let mut start = line_start + 5;
            while start < line_end && (p[start] == b' ' || p[start] == b'\t') {
                start += 1;
            }
            let mut end = line_end;
            while end > start && (p[end - 1] == b'\r' || p[end - 1] == b' ') {
                end -= 1;
            }
            return std::str::from_utf8(&p[start..end])
                .ok()
                .map(|h| (line_start, start, h));
        }
        if line == b"\r" || line.is_empty() {
            return None; // end of headers
        }
        line_start = line_end + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_requests() {
        assert!(is_request(b"GET / HTTP/1.1\r\n"));
        assert!(is_request(b"POST /x HTTP/1.1\r\n"));
        assert!(!is_request(b"HTTP/1.1 200 OK\r\n"));
        assert!(!is_request(b"GETX"));
    }

    #[test]
    fn finds_host_case_insensitive() {
        let req = b"GET / HTTP/1.1\r\nUser-Agent: x\r\nhOsT:   example.com\r\n\r\n";
        let (off, host) = find_host(req).unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(&req[off..off + 11], b"example.com");
    }

    #[test]
    fn host_header_offsets() {
        let req = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
        let (name, value, host) = find_host_header(req).unwrap();
        assert_eq!(&req[name..name + 5], b"Host:");
        assert_eq!(&req[value..value + host.len()], b"a.example");
    }

    #[test]
    fn no_host() {
        assert!(find_host(b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\nHost: body").is_none());
        assert!(find_host(b"GET / HTTP/1.1").is_none());
    }
}
