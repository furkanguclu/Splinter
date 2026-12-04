//! DNS-over-HTTPS client used to answer every DNS query of the system.
//!
//! Every DNS query of the computer waits on this client, so it must never be
//! slow for long:
//! - answers are kept in a small RAM cache (per engine run, so it starts
//!   empty after a network change or restart) and repeated questions are
//!   answered without touching the network;
//! - the resolver that answered last is asked first; if it has not answered
//!   within [`HEDGE_AFTER`] (or it just failed, or nothing has answered yet)
//!   the other resolvers are asked in parallel and the first valid answer
//!   wins, and that resolver becomes the preferred one;
//! - each resolver gets a short timeout, resolvers that just failed are
//!   skipped for a while, IPv6 resolvers are skipped when there is no IPv6
//!   route, and one query never takes longer than [`QUERY_DEADLINE`].

use splinter_core::dns::{self, CacheKey};
use splinter_core::Strategy;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// Time one DoH request may take (connect + TLS + answer).
const SERVER_TIMEOUT: Duration = Duration::from_millis(1500);
/// Time one plain-DNS fallback server may take.
const PLAIN_TIMEOUT: Duration = Duration::from_millis(1200);
/// Upper bound for answering one query, all servers together.
const QUERY_DEADLINE: Duration = Duration::from_millis(4000);
/// How long a resolver that failed is skipped.
const DEAD_FOR: Duration = Duration::from_secs(30);
/// How often the "is there an IPv6 route" answer is refreshed.
const V6_RECHECK: Duration = Duration::from_secs(60);
/// How long the preferred resolver gets before the others join the race.
const HEDGE_AFTER: Duration = Duration::from_millis(220);
/// Answers kept in the RAM cache.
const CACHE_CAPACITY: usize = 1024;

struct CacheEntry {
    answer: Vec<u8>,
    stored: Instant,
    ttl: u32,
    last_used: Instant,
}

/// Small, thread-safe DNS answer cache with a fixed capacity.
struct AnswerCache {
    map: Mutex<HashMap<CacheKey, CacheEntry>>,
    capacity: usize,
}

impl AnswerCache {
    fn new(capacity: usize) -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            capacity,
        }
    }

    /// A ready-to-send reply to `query`, if a fresh answer is cached.
    fn get(&self, query: &[u8], now: Instant) -> Option<Vec<u8>> {
        let key = CacheKey::of(query)?;
        let mut map = self.map.lock().unwrap();
        let e = map.get_mut(&key)?;
        let elapsed = now.saturating_duration_since(e.stored).as_secs();
        if elapsed >= u64::from(e.ttl) {
            map.remove(&key);
            return None;
        }
        e.last_used = now;
        dns::cached_reply(&e.answer, query, elapsed as u32)
    }

    /// Stores `answer` if the caching rules allow it.
    fn put(&self, answer: &[u8], now: Instant) {
        let (Some(key), Some(ttl)) = (CacheKey::of(answer), dns::cache_ttl(answer)) else {
            return;
        };
        let mut map = self.map.lock().unwrap();
        if map.len() >= self.capacity && !map.contains_key(&key) {
            map.retain(|_, e| now.saturating_duration_since(e.stored).as_secs() < u64::from(e.ttl));
            if map.len() >= self.capacity {
                // Still full: drop the least recently used answer.
                if let Some(old) = map
                    .iter()
                    .min_by_key(|(_, e)| e.last_used)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&old);
                }
            }
        }
        map.insert(
            key,
            CacheEntry {
                answer: answer.to_vec(),
                stored: now,
                ttl,
                last_used: now,
            },
        );
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.lock().unwrap().len()
    }
}

pub struct DohClient {
    agent: ureq::Agent,
    urls: Vec<String>,
    /// Which URLs point at an IPv6 literal.
    url_is_v6: Vec<bool>,
    preferred: AtomicUsize,
    /// Until when each URL is considered down.
    dead_until: Mutex<Vec<Option<Instant>>>,
    fallback: Vec<SocketAddr>,
    v6_route: Mutex<(bool, Instant)>,
    cache: AnswerCache,
    /// True once any resolver has answered: until then every query races.
    warmed: AtomicBool,
}

fn same_id(query: &[u8], answer: &[u8]) -> bool {
    dns::looks_like_response(answer) && dns::txid(query) == dns::txid(answer)
}

/// True for `https://[2001:db8::1]/...`.
fn is_v6_url(url: &str) -> bool {
    url.split_once("://")
        .map(|(_, rest)| rest.starts_with('['))
        .unwrap_or(false)
}

/// Order in which to try `n` resolvers: starting at `start`, live ones
/// first; dead ones only if no live one is left (better a slow answer than
/// none). Resolvers in `skip` are never tried.
fn try_order(n: usize, start: usize, dead: &[bool], skip: &[bool]) -> Vec<usize> {
    let ring = (0..n).map(|i| (start + i) % n).filter(|&i| !skip[i]);
    let (live, down): (Vec<usize>, Vec<usize>) = ring.partition(|&i| !dead[i]);
    if live.is_empty() {
        down
    } else {
        live
    }
}

impl DohClient {
    pub fn new(strategy: &Strategy) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(SERVER_TIMEOUT))
            .proxy(None)
            .user_agent("splinter")
            .build()
            .into();
        let urls = strategy.doh.clone();
        let fallback = strategy.plain_dns_fallback();
        if strategy.dns.v4.is_some_and(|a| a.port() == dns::DNS_PORT)
            || strategy.dns.v6.is_some_and(|a| a.port() == dns::DNS_PORT)
        {
            log::warn!(
                "plain DNS fallback on port 53 is ignored while DoH is on (it would be captured again)"
            );
        }
        Self {
            agent,
            url_is_v6: urls.iter().map(|u| is_v6_url(u)).collect(),
            dead_until: Mutex::new(vec![None; urls.len()]),
            urls,
            preferred: AtomicUsize::new(0),
            fallback,
            v6_route: Mutex::new((splinter_core::probe::has_ipv6(), Instant::now())),
            cache: AnswerCache::new(CACHE_CAPACITY),
            warmed: AtomicBool::new(false),
        }
    }

    /// Cached answer to "does this computer have an IPv6 internet route".
    fn has_v6(&self) -> bool {
        let mut g = self.v6_route.lock().unwrap();
        if g.1.elapsed() >= V6_RECHECK {
            *g = (splinter_core::probe::has_ipv6(), Instant::now());
        }
        g.0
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

    fn mark(&self, idx: usize, ok: bool) {
        let mut d = self.dead_until.lock().unwrap();
        d[idx] = (!ok).then(|| Instant::now() + DEAD_FOR);
    }

    fn plain(&self, query: &[u8], deadline: Instant) -> Option<Vec<u8>> {
        let v6 = self.has_v6();
        for server in &self.fallback {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            if server.is_ipv6() && !v6 {
                continue;
            }
            let bind: SocketAddr = match server.ip() {
                IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
                IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            };
            let Ok(sock) = UdpSocket::bind(bind) else {
                continue;
            };
            let wait = PLAIN_TIMEOUT.min(left);
            if sock.set_read_timeout(Some(wait)).is_err() || sock.send_to(query, server).is_err() {
                continue;
            }
            let until = Instant::now() + wait;
            let mut buf = vec![0u8; 4096];
            while Instant::now() < until {
                match sock.recv_from(&mut buf) {
                    Ok((n, from)) if from == *server && same_id(query, &buf[..n]) => {
                        buf.truncate(n);
                        return Some(buf);
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
        None
    }

    /// Asks resolver `idx` on its own thread; the answer (or `None`) is
    /// sent to `tx`. Returns false if the thread could not be started.
    fn launch(
        self: &Arc<Self>,
        idx: usize,
        query: &Arc<[u8]>,
        tx: &mpsc::Sender<(usize, Option<Vec<u8>>)>,
    ) -> bool {
        let me = Arc::clone(self);
        let query = Arc::clone(query);
        let tx = tx.clone();
        std::thread::Builder::new()
            .name("splinter-doh-req".into())
            .spawn(move || {
                let answer = match me.doh(&me.urls[idx], &query) {
                    Ok(a) if same_id(&query, &a) => {
                        me.mark(idx, true);
                        Some(a)
                    }
                    Ok(_) => {
                        log::debug!("DoH {}: malformed answer", me.urls[idx]);
                        None
                    }
                    Err(e) => {
                        log::debug!("DoH {}: {e}", me.urls[idx]);
                        me.mark(idx, false);
                        None
                    }
                };
                let _ = tx.send((idx, answer));
            })
            .is_ok()
    }

    /// Hedged DoH: the preferred resolver first, the rest in parallel after
    /// [`HEDGE_AFTER`] (at once if the preferred one fails, or before any
    /// resolver has answered). The first valid answer wins.
    fn race(self: &Arc<Self>, query: &[u8], deadline: Instant) -> Option<Vec<u8>> {
        let n = self.urls.len();
        if n == 0 {
            return None;
        }
        let now = Instant::now();
        let dead: Vec<bool> = self
            .dead_until
            .lock()
            .unwrap()
            .iter()
            .map(|d| d.is_some_and(|t| t > now))
            .collect();
        let v6 = self.has_v6();
        let skip: Vec<bool> = self.url_is_v6.iter().map(|&is6| is6 && !v6).collect();
        let start = self.preferred.load(Ordering::Relaxed) % n;
        let order = try_order(n, start, &dead, &skip);
        let (first, rest) = order.split_first()?;

        let query: Arc<[u8]> = Arc::from(query);
        let (tx, rx) = mpsc::channel();
        let mut pending = usize::from(self.launch(*first, &query, &tx));
        let mut others_started = false;
        let start_others = |pending: &mut usize| {
            for &idx in rest {
                *pending += usize::from(self.launch(idx, &query, &tx));
            }
        };
        if !self.warmed.load(Ordering::Relaxed) || pending == 0 {
            start_others(&mut pending);
            others_started = true;
        }
        while pending > 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            let wait = if others_started {
                left
            } else {
                HEDGE_AFTER.min(left)
            };
            match rx.recv_timeout(wait) {
                Ok((idx, Some(answer))) => {
                    self.preferred.store(idx, Ordering::Relaxed);
                    self.warmed.store(true, Ordering::Relaxed);
                    return Some(answer);
                }
                Ok((_, None)) => {
                    pending -= 1;
                    if !others_started {
                        start_others(&mut pending);
                        others_started = true;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) if !others_started => {
                    log::debug!("preferred DoH resolver is slow, racing the others");
                    start_others(&mut pending);
                    others_started = true;
                }
                Err(_) => return None,
            }
        }
        None
    }

    /// Answers a DNS query: from the RAM cache, else by hedged DoH, else by
    /// plain DNS. Gives up after [`QUERY_DEADLINE`]; the system's resolver
    /// retries by itself.
    pub fn resolve(self: &Arc<Self>, query: &[u8]) -> Option<Vec<u8>> {
        if let Some(hit) = self.cache.get(query, Instant::now()) {
            return Some(hit);
        }
        let deadline = Instant::now() + QUERY_DEADLINE;
        let answer = self.race(query, deadline).or_else(|| {
            log::debug!("no DoH resolver answered, using plain DNS fallback");
            self.plain(query, deadline)
        })?;
        self.cache.put(&answer, Instant::now());
        Some(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal response to a query for `name` (one A record, TTL `ttl`).
    fn answer(txid: u16, name: &str, ttl: u32) -> Vec<u8> {
        let mut r = txid.to_be_bytes().to_vec();
        r.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        for label in name.split('.') {
            r.push(label.len() as u8);
            r.extend_from_slice(label.as_bytes());
        }
        r.extend_from_slice(&[0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1]);
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&[0, 4, 10, 0, 0, 1]);
        r
    }

    fn query_of(answer: &[u8], txid: u16) -> Vec<u8> {
        let end = answer.len() - 16;
        let mut q = answer[..end].to_vec();
        q[..2].copy_from_slice(&txid.to_be_bytes());
        q[2] = 0x01;
        q[3] = 0x00;
        q[6..8].copy_from_slice(&[0, 0]);
        q
    }

    #[test]
    fn cache_hits_expire_and_age() {
        let c = AnswerCache::new(8);
        let t0 = Instant::now();
        let a = answer(1, "example.com", 60);
        c.put(&a, t0);
        let q = query_of(&a, 0x7777);
        let hit = c.get(&q, t0 + Duration::from_secs(10)).unwrap();
        assert_eq!(&hit[..2], &[0x77, 0x77], "txid of the new query");
        let ttl_at = hit.len() - 10;
        assert_eq!(
            u32::from_be_bytes(hit[ttl_at..ttl_at + 4].try_into().unwrap()),
            50
        );
        assert!(c.get(&q, t0 + Duration::from_secs(60)).is_none(), "expired");
        assert_eq!(c.len(), 0, "expired entry removed");
    }

    #[test]
    fn cache_is_bounded() {
        let c = AnswerCache::new(3);
        let t0 = Instant::now();
        for (i, name) in ["a.com", "b.com", "c.com"].iter().enumerate() {
            c.put(&answer(1, name, 300), t0 + Duration::from_millis(i as u64));
        }
        // Touch a.com so b.com is the least recently used.
        assert!(c
            .get(
                &query_of(&answer(1, "a.com", 300), 2),
                t0 + Duration::from_secs(1)
            )
            .is_some());
        c.put(&answer(1, "d.com", 300), t0 + Duration::from_secs(2));
        assert_eq!(c.len(), 3);
        let t = t0 + Duration::from_secs(3);
        assert!(
            c.get(&query_of(&answer(1, "b.com", 300), 3), t).is_none(),
            "evicted"
        );
        assert!(c.get(&query_of(&answer(1, "d.com", 300), 3), t).is_some());
    }

    #[test]
    fn v6_urls() {
        assert!(is_v6_url("https://[2606:4700:4700::1111]/dns-query"));
        assert!(!is_v6_url("https://1.1.1.1/dns-query"));
        assert!(!is_v6_url("nonsense"));
    }

    #[test]
    fn order_prefers_live_resolvers() {
        let none = [false; 4];
        assert_eq!(try_order(4, 2, &none, &none), vec![2, 3, 0, 1]);
        let dead = [false, true, false, true];
        assert_eq!(try_order(4, 1, &dead, &none), vec![2, 0]);
        // All dead: still try them rather than give up at once.
        assert_eq!(try_order(2, 0, &[true, true], &[false, false]), vec![0, 1]);
        // Skipped ones (no IPv6 route) are never tried.
        assert_eq!(
            try_order(3, 0, &[false; 3], &[false, true, false]),
            vec![0, 2]
        );
        assert!(try_order(1, 0, &[false], &[true]).is_empty());
    }
}
