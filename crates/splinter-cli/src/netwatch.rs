//! Tells networks apart, so the service can notice a switch (Wi-Fi to cable,
//! one Wi-Fi to another) and use, or find, the right settings for each.
//!
//! A network is identified by the interface Windows routes internet traffic
//! through, the /24 of its IPv4 address and, on Wi-Fi, the network name.
//! Nothing is sent: a connected UDP socket only asks the OS for a route.

#![cfg_attr(not(windows), allow(dead_code))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetId {
    /// Stable key used in `splinter-networks.toml`.
    pub key: String,
    /// Name to show (Wi-Fi name, else the interface).
    pub label: String,
}

const PROBE_V4: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const PROBE_V6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

fn local_ip(target: IpAddr) -> Option<IpAddr> {
    let bind: SocketAddr = match target {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let s = UdpSocket::bind(bind).ok()?;
    s.connect((target, 53)).ok()?;
    let ip = s.local_addr().ok()?.ip();
    let usable = match ip {
        IpAddr::V4(a) => !a.is_unspecified() && !a.is_loopback() && !a.is_link_local(),
        IpAddr::V6(a) => splinter_core::probe::is_global_v6(a),
    };
    usable.then_some(ip)
}

/// Cheap fingerprint (no process spawned): interface + address prefix.
/// `None` when offline.
pub fn quick_key() -> Option<String> {
    let v4 = local_ip(IpAddr::V4(PROBE_V4));
    let v6 = local_ip(IpAddr::V6(PROBE_V6));
    let prefix = match (v4, v6) {
        (Some(IpAddr::V4(a)), _) => {
            let o = a.octets();
            format!("{}.{}.{}", o[0], o[1], o[2])
        }
        (_, Some(IpAddr::V6(a))) => {
            let s = a.segments();
            format!("{:x}:{:x}:{:x}", s[0], s[1], s[2])
        }
        _ => return None,
    };
    Some(format!("if{}-{prefix}", best_interface().unwrap_or(0)))
}

/// Full identity of the current network, `None` when offline.
pub fn current() -> Option<NetId> {
    let quick = quick_key()?;
    let ssid = wifi_name();
    let key = match &ssid {
        Some(s) => format!("{quick}-{s}"),
        None => quick.clone(),
    };
    let label = ssid.unwrap_or_else(|| match best_interface() {
        Some(i) => format!("network adapter #{i}"),
        None => "this network".to_string(),
    });
    Some(NetId { key, label })
}

#[cfg(windows)]
fn best_interface() -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterface;
    let dest = u32::from_ne_bytes(PROBE_V4.octets());
    let mut idx = 0u32;
    // SAFETY: plain out-parameter call.
    let r = unsafe { GetBestInterface(dest, &mut idx) };
    (r == 0).then_some(idx)
}

#[cfg(not(windows))]
fn best_interface() -> Option<u32> {
    None
}

/// Name of the connected Wi-Fi network, from `netsh wlan show interfaces`.
#[cfg(windows)]
fn wifi_name() -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("netsh")
        .args(["wlan", "show", "interfaces"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    parse_ssid(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(not(windows))]
fn wifi_name() -> Option<String> {
    None
}

/// Finds `SSID : name` (not `BSSID`) in netsh output. The label is not
/// translated by Windows, so this works on every display language.
pub fn parse_ssid(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        let v = v.trim();
        (k.trim() == "SSID" && !v.is_empty()).then(|| v.to_string())
    })
}

/// Debounced change detector. Call [`Watcher::poll`] every few seconds.
pub struct Watcher {
    current: Option<NetId>,
    quick: Option<String>,
    candidate: Option<(Option<String>, u8)>,
}

pub enum Change {
    /// Connected to a different network (or reconnected after being offline).
    Joined(NetId),
    /// No internet route at all.
    Offline,
}

/// How many consecutive polls a new fingerprint must be seen before it counts.
const STABLE_POLLS: u8 = 2;

impl Watcher {
    pub fn new() -> Self {
        let current = current();
        let quick = quick_key();
        Self {
            current,
            quick,
            candidate: None,
        }
    }

    pub fn network(&self) -> Option<&NetId> {
        self.current.as_ref()
    }

    pub fn poll(&mut self) -> Option<Change> {
        self.poll_with(quick_key(), current)
    }

    fn poll_with(
        &mut self,
        quick: Option<String>,
        full: impl FnOnce() -> Option<NetId>,
    ) -> Option<Change> {
        if quick == self.quick {
            // Back to the same fingerprint after a short blip: a quick switch
            // between two Wi-Fi networks on the same subnet looks like this,
            // so check the full identity once.
            let blip = self.candidate.take().is_some();
            if !blip || quick.is_none() {
                return None;
            }
            let net = full()?;
            if self.current.as_ref() == Some(&net) {
                return None;
            }
            self.current = Some(net.clone());
            return Some(Change::Joined(net));
        }
        let seen = match &self.candidate {
            Some((q, n)) if *q == quick => n + 1,
            _ => 1,
        };
        if seen < STABLE_POLLS {
            self.candidate = Some((quick, seen));
            return None;
        }
        self.candidate = None;
        self.quick = quick.clone();
        if quick.is_none() {
            return Some(Change::Offline);
        }
        let net = full()?;
        if self.current.as_ref() == Some(&net) {
            // Same network after a short drop: nothing to do.
            return None;
        }
        self.current = Some(net.clone());
        Some(Change::Joined(net))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssid_from_netsh() {
        let text = "\r\n    Name                   : Wi-Fi\r\n    SSID                   : Home Net\r\n    BSSID                  : aa:bb:cc:dd:ee:ff\r\n";
        assert_eq!(parse_ssid(text).as_deref(), Some("Home Net"));
        assert_eq!(
            parse_ssid("There is no wireless interface on the system."),
            None
        );
        assert_eq!(parse_ssid("    SSID : \r\n"), None);
    }

    fn net(k: &str) -> NetId {
        NetId {
            key: k.into(),
            label: k.into(),
        }
    }

    #[test]
    fn watcher_debounces_and_reports() {
        let mut w = Watcher {
            current: Some(net("a")),
            quick: Some("qa".into()),
            candidate: None,
        };
        assert!(w.poll_with(Some("qa".into()), || unreachable!()).is_none());
        // A new fingerprint must be seen twice.
        assert!(w.poll_with(Some("qb".into()), || unreachable!()).is_none());
        match w.poll_with(Some("qb".into()), || Some(net("b"))) {
            Some(Change::Joined(n)) => assert_eq!(n.key, "b"),
            _ => panic!("expected Joined"),
        }
        assert_eq!(w.network().unwrap().key, "b");
        // Offline, then back on the same network: no Joined.
        assert!(w.poll_with(None, || unreachable!()).is_none());
        assert!(matches!(
            w.poll_with(None, || unreachable!()),
            Some(Change::Offline)
        ));
        assert!(w.poll_with(Some("qb".into()), || unreachable!()).is_none());
        assert!(w.poll_with(Some("qb".into()), || Some(net("b"))).is_none());
        // A blip that goes away is ignored if the network is the same...
        assert!(w.poll_with(Some("qc".into()), || unreachable!()).is_none());
        assert!(w.poll_with(Some("qb".into()), || Some(net("b"))).is_none());
        assert!(w.poll_with(Some("qb".into()), || unreachable!()).is_none());
        // ...but noticed if it was a switch to another Wi-Fi on the same subnet.
        assert!(w.poll_with(None, || unreachable!()).is_none());
        match w.poll_with(Some("qb".into()), || Some(net("b2"))) {
            Some(Change::Joined(n)) => assert_eq!(n.key, "b2"),
            _ => panic!("expected Joined"),
        }
    }
}
