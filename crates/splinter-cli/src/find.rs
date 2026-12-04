//! Site tests and the automatic strategy finder.

use crate::runtime::Runner;
use anyhow::{bail, Result};
use splinter_core::probe::{self, ProbeConfig, SiteResult, CONTROL_SITES, DEFAULT_SITES};
use splinter_core::strategy::{Fooling, Marker, SplitPos};
use splinter_core::Strategy;
use std::net::IpAddr;
use std::time::Duration;

pub fn default_sites() -> Vec<String> {
    DEFAULT_SITES.iter().map(|s| s.to_string()).collect()
}

pub fn controls() -> Vec<String> {
    CONTROL_SITES.iter().map(|s| s.to_string()).collect()
}

/// Probes controls + `sites` with whatever is currently active on this machine.
pub fn test_sites(sites: &[String], cfg: &ProbeConfig) -> (Vec<SiteResult>, Vec<SiteResult>) {
    let mut all = controls();
    all.extend(sites.iter().cloned());
    let mut results = probe::probe_many(&all, cfg);
    let rest = results.split_off(CONTROL_SITES.len());
    (results, rest)
}

pub struct Candidate {
    pub name: String,
    pub strategy: Strategy,
}

/// Candidate strategies, least invasive first. DNS, UDP and port settings
/// come from `base`; every TCP desync setting (and any chain) is replaced.
pub fn candidates(base: &Strategy) -> Vec<Candidate> {
    let mk = |name: &str, f: &dyn Fn(&mut Strategy)| {
        let mut s = Strategy {
            split_at: 0,
            split_at_sni: false,
            split_pos: Vec::new(),
            reverse: false,
            fake_ttl: None,
            auto_ttl: None,
            fooling: Vec::new(),
            fake_repeats: 1,
            fake_split: false,
            host_case: false,
            host_mix: false,
            tlsrec_pos: Vec::new(),
            chain: Vec::new(),
            ..base.clone()
        };
        f(&mut s);
        Candidate {
            name: name.to_string(),
            strategy: s,
        }
    };
    let multi = || vec![SplitPos::abs(1), SplitPos::at(Marker::MidSld)];
    let mid = || vec![SplitPos::at(Marker::MidSld)];
    let mut v = vec![
        mk("split 2, reversed", &|s| {
            s.split_at = 2;
            s.reverse = true;
        }),
        mk("split inside SNI, reversed", &|s| {
            s.split_at = 2;
            s.split_at_sni = true;
            s.reverse = true;
        }),
        mk("split 1, reversed", &|s| {
            s.split_at = 1;
            s.reverse = true;
        }),
        mk("split at 1 + mid-domain, reversed (multidisorder)", &|s| {
            s.split_pos = multi();
            s.reverse = true;
        }),
        mk("split at host + mid-domain, reversed", &|s| {
            s.split_pos = vec![SplitPos::at(Marker::Host), SplitPos::at(Marker::MidSld)];
            s.reverse = true;
        }),
    ];
    for ttl in [5u8, 4, 3, 6, 7, 8, 10] {
        v.push(mk(&format!("split 2, reversed + decoy TTL {ttl}"), &|s| {
            s.split_at = 2;
            s.reverse = true;
            s.fake_ttl = Some(ttl);
        }));
    }
    v.push(mk("split 2, reversed + decoy with automatic TTL", &|s| {
        s.split_at = 2;
        s.reverse = true;
        s.auto_ttl = Some(1);
    }));
    v.push(mk("split 2, reversed + wrong-sequence decoy", &|s| {
        s.split_at = 2;
        s.reverse = true;
        s.fooling = vec![Fooling::BadSeq];
    }));
    v.push(mk("split 2, reversed + wrong-checksum decoy", &|s| {
        s.split_at = 2;
        s.reverse = true;
        s.fooling = vec![Fooling::BadSum];
    }));
    v.push(mk("split inside SNI, reversed + decoy TTL 5", &|s| {
        s.split_at = 2;
        s.split_at_sni = true;
        s.reverse = true;
        s.fake_ttl = Some(5);
    }));
    v.push(mk("multidisorder + 2 decoys TTL 5", &|s| {
        s.split_pos = multi();
        s.reverse = true;
        s.fake_ttl = Some(5);
        s.fake_repeats = 2;
    }));
    v.push(mk("multidisorder + 2 wrong-sequence decoys TTL 5", &|s| {
        s.split_pos = multi();
        s.reverse = true;
        s.fake_ttl = Some(5);
        s.fooling = vec![Fooling::BadSeq];
        s.fake_repeats = 2;
    }));
    v.push(mk(
        "decoy before every part, mid-domain (fakedsplit) TTL 5",
        &|s| {
            s.split_pos = vec![SplitPos::at(Marker::MidSld)];
            s.fake_split = true;
            s.fake_ttl = Some(5);
        },
    ));
    v.push(mk("decoy TTL 5 only", &|s| s.fake_ttl = Some(5)));
    // TLS record splitting requires tracking every TCP packet on TLS ports
    // for sequence/ACK translation, so try it last after first-packet-only methods.
    v.push(mk("TLS record split mid-domain (tlsrec)", &|s| {
        s.tlsrec_pos = mid();
    }));
    v.push(mk(
        "TLS record split at 1 + mid-domain, split 2, reversed",
        &|s| {
            s.tlsrec_pos = multi();
            s.split_at = 2;
            s.reverse = true;
        },
    ));
    v.push(mk(
        "TLS record split mid-domain + split 2, reversed + decoy TTL 5",
        &|s| {
            s.tlsrec_pos = mid();
            s.split_at = 2;
            s.reverse = true;
            s.fake_ttl = Some(5);
        },
    ));
    v
}

pub enum Progress<'a> {
    Resolving,
    Baseline,
    Blocked(&'a [String]),
    Trying {
        index: usize,
        total: usize,
        name: &'a str,
    },
    Tried {
        ok: usize,
        total: usize,
    },
}

pub struct FindReport {
    pub blocked: Vec<String>,
    pub best: Option<(Candidate, usize)>,
}

/// Finds the least invasive strategy that opens the most blocked sites.
/// Must run with no other DPI tool (or Splinter service) active.
pub fn find(
    base: &Strategy,
    sites: &[String],
    progress: &mut dyn FnMut(Progress),
) -> Result<FindReport> {
    let cfg = ProbeConfig::default();
    progress(Progress::Resolving);
    let mut all = controls();
    all.extend(sites.iter().cloned());
    let v6 = probe::has_ipv6();
    // Resolve in parallel: IPv4 always, IPv6 too when this network has it.
    let mut resolved: Vec<(String, IpAddr)> = std::thread::scope(|sc| {
        let jobs: Vec<_> = all
            .iter()
            .map(|h| {
                let cfg = &cfg;
                sc.spawn(move || {
                    let a = probe::resolve(h, cfg).ok().map(IpAddr::V4);
                    let aaaa = if v6 {
                        probe::resolve_v6(h, cfg).ok().map(IpAddr::V6)
                    } else {
                        None
                    };
                    [a, aaaa]
                        .into_iter()
                        .flatten()
                        .map(|ip| (h.clone(), ip))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        jobs.into_iter()
            .flat_map(|j| j.join().unwrap_or_default())
            .collect()
    });

    progress(Progress::Baseline);
    let timeout = Duration::from_secs(4);
    let baseline = probe::probe_known(&resolved, timeout);
    let is_control = |h: &str| CONTROL_SITES.contains(&h);
    let controls_ok = |want_v6: bool| {
        resolved
            .iter()
            .zip(&baseline)
            .filter(|((h, ip), o)| is_control(h) && ip.is_ipv6() == want_v6 && o.is_ok())
            .count()
    };
    let (ok_v4, ok_v6) = (controls_ok(false), controls_ok(true));
    if ok_v4 == 0 && ok_v6 == 0 {
        bail!(
            "no internet connection: even the control sites ({}) do not answer",
            CONTROL_SITES.join(", ")
        );
    }
    // Drop a family whose controls fail: that family is broken, not blocked.
    let keep = |ip: &IpAddr| if ip.is_ipv6() { ok_v6 > 0 } else { ok_v4 > 0 };
    let baseline: Vec<_> = resolved
        .iter()
        .zip(baseline)
        .filter(|((_, ip), _)| keep(ip))
        .map(|(_, o)| o)
        .collect();
    resolved.retain(|(_, ip)| keep(ip));
    let control_ok = ok_v4 + ok_v6;

    let blocked: Vec<(String, IpAddr)> = resolved
        .iter()
        .zip(&baseline)
        .filter(|((h, _), o)| !is_control(h) && !o.is_ok())
        .map(|(site, _)| site.clone())
        .collect();
    let blocked_names: Vec<String> = blocked.iter().map(|(h, ip)| label(h, ip)).collect();
    progress(Progress::Blocked(&blocked_names));
    if blocked.is_empty() {
        return Ok(FindReport {
            blocked: blocked_names,
            best: None,
        });
    }

    // Every round also re-checks the controls so a strategy that breaks
    // normal sites is never chosen.
    let controls: Vec<(String, IpAddr)> = resolved
        .iter()
        .filter(|(h, _)| is_control(h))
        .cloned()
        .collect();
    let mut round = blocked.clone();
    round.extend(controls.iter().cloned());

    let list = candidates(base);
    let total = list.len();
    let mut best: Option<(Candidate, usize)> = None;
    for (index, cand) in list.into_iter().enumerate() {
        progress(Progress::Trying {
            index,
            total,
            name: &cand.name,
        });
        let runner = Runner::start(cand.strategy.clone())?;
        std::thread::sleep(Duration::from_millis(300));
        let outcomes = probe::probe_known(&round, timeout);
        runner.stop();
        let (b, c) = outcomes.split_at(blocked.len());
        let controls_fine = c.iter().filter(|o| o.is_ok()).count() >= control_ok.min(c.len());
        let ok = if controls_fine {
            b.iter().filter(|o| o.is_ok()).count()
        } else {
            0
        };
        progress(Progress::Tried {
            ok,
            total: blocked.len(),
        });
        if best.as_ref().is_none_or(|(_, s)| ok > *s) {
            best = Some((cand, ok));
        }
        if ok == blocked.len() {
            break;
        }
    }
    Ok(FindReport {
        blocked: blocked_names,
        best: best.filter(|(_, s)| *s > 0),
    })
}

/// Display name of a probed site: `host`, or `host (IPv6)`.
pub fn label(host: &str, ip: &IpAddr) -> String {
    if ip.is_ipv6() {
        format!("{host} (IPv6)")
    } else {
        host.to_string()
    }
}

pub fn print_results(controls: &[SiteResult], sites: &[SiteResult]) {
    let line = |r: &SiteResult| {
        let ip = r.ip.map_or("-".to_string(), |i| i.to_string());
        println!("  {:<24} {:<16} {}", r.host, ip, r.outcome.label());
    };
    println!("Control sites:");
    controls.iter().for_each(line);
    println!("Test sites:");
    sites.iter().for_each(line);
    let ok = sites.iter().filter(|r| r.outcome.is_ok()).count();
    println!("\n{ok}/{} test sites reachable.", sites.len());
    if controls.iter().all(|r| !r.outcome.is_ok()) {
        println!("Control sites failed too: check your internet connection.");
    } else if ok < sites.len() {
        println!("Some sites are blocked. Start Splinter (or run `splinter find`) and test again.");
    }
}
