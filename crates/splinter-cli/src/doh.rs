//! DNS-over-HTTPS client used to answer every DNS query of the system.

use splinter_core::{dns, DnsRedirect};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub struct DohClient {
    agent: ureq::Agent,
    urls: Vec<String>,
    preferred: AtomicUsize,
    fallback: Vec<SocketAddr>,
}

fn same_id(query: &[u8], answer: &[u8]) -> bool {
    dns::looks_like_response(answer) && dns::txid(query) == dns::txid(answer)
}

impl DohClient {
    pub fn new(urls: Vec<String>, fallback: &DnsRedirect) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(3)))
            .proxy(None)
            .user_agent("splinter")
            .build()
            .into();
        let mut fb: Vec<SocketAddr> = fallback.v4.map(SocketAddr::V4).into_iter().collect();
        fb.push(SocketAddr::from(([77, 88, 8, 1], 1253)));
        // IPv6 fallback last: it only helps where IPv4 DNS is filtered.
        fb.extend(fallback.v6.map(SocketAddr::V6));
        Self {
            agent,
            urls,
            preferred: AtomicUsize::new(0),
            fallback: fb,
        }
    }

    fn doh(&self, url: &str, query: &[u8]) -> Result<Vec<u8>, ureq::Error> {
        let mut resp = self
            .agent
            .post(url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .send(query)?;
        resp.body_mut().with_config().limit(65_535).read_to_vec()
    }

    fn plain(&self, query: &[u8]) -> Option<Vec<u8>> {
        for server in &self.fallback {
            let bind: SocketAddr = if server.is_ipv6() {
                (Ipv6Addr::UNSPECIFIED, 0).into()
            } else {
                (Ipv4Addr::UNSPECIFIED, 0).into()
            };
            let Ok(sock) = UdpSocket::bind(bind) else {
                continue;
            };
            if sock.set_read_timeout(Some(Duration::from_secs(2))).is_err() {
                continue;
            }
            if sock.send_to(query, server).is_err() {
                continue;
            }
            let mut buf = vec![0u8; 4096];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                if from == *server && same_id(query, &buf[..n]) {
                    buf.truncate(n);
                    return Some(buf);
                }
            }
        }
        None
    }

    /// Answers a DNS query: DoH resolvers in order (starting with the last
    /// one that worked), then plain DNS on the fallback resolvers.
    pub fn resolve(&self, query: &[u8]) -> Option<Vec<u8>> {
        let n = self.urls.len();
        let start = self.preferred.load(Ordering::Relaxed);
        for i in 0..n {
            let idx = (start + i) % n;
            match self.doh(&self.urls[idx], query) {
                Ok(answer) if same_id(query, &answer) => {
                    self.preferred.store(idx, Ordering::Relaxed);
                    return Some(answer);
                }
                Ok(_) => log::debug!("DoH {}: malformed answer", self.urls[idx]),
                Err(e) => log::debug!("DoH {}: {e}", self.urls[idx]),
            }
        }
        log::debug!("all DoH resolvers failed, using plain DNS fallback");
        self.plain(query)
    }
}
