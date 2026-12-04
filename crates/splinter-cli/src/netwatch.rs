//! Tells networks apart, so the service can notice a switch (Wi-Fi to cable,
//! one Wi-Fi to another) and use, or find, the right settings for each.
//!
//! A network is identified by the interface Windows routes internet traffic
//! through, the /24 of its IPv4 address and, on Wi-Fi, the network name.
//! Nothing is sent: a connected UDP socket only asks the OS for a route.
//! The Wi-Fi name comes from the native WLAN API (UTF-16, no subprocess),
//! so names with Turkish letters stay intact.
//!
//! Nothing is polled while the network is quiet: Windows tells Splinter when
//! an interface or an IP address changes (`NotifyIpInterfaceChange`,
//! `NotifyUnicastIpAddressChange`), and only then is the network looked at
//! again for a short while, until the change has settled.

#![cfg_attr(not(windows), allow(dead_code))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Interface and address change notifications received so far.
static EVENTS: AtomicU64 = AtomicU64::new(0);

/// After a change notification, the network is checked on every poll for
/// this long (DHCP, routes and Wi-Fi association take a few seconds).
const SETTLE: Duration = Duration::from_secs(20);

/// Registered change notifications; cancelled on drop.
#[cfg(windows)]
pub struct Subscription {
    /// Notification handles (stored as integers so the watcher stays `Send`).
    handles: Vec<usize>,
}

#[cfg(not(windows))]
pub struct Subscription;

#[cfg(windows)]
mod notify {
    use super::EVENTS;
    use std::ffi::c_void;
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    };

    // Both run on a system thread and only bump a counter.
    /// # Safety
    /// Called by Windows with valid (unused) arguments.
    pub(super) unsafe extern "system" fn on_interface(
        _ctx: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _kind: MIB_NOTIFICATION_TYPE,
    ) {
        EVENTS.fetch_add(1, Ordering::Relaxed);
    }

    /// # Safety
    /// Called by Windows with valid (unused) arguments.
    pub(super) unsafe extern "system" fn on_address(
        _ctx: *const c_void,
        _row: *const MIB_UNICASTIPADDRESS_ROW,
        _kind: MIB_NOTIFICATION_TYPE,
    ) {
        EVENTS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Asks Windows for interface and address change notifications.
/// `None` if neither could be registered (the watcher then polls).
#[cfg(windows)]
pub fn subscribe() -> Option<Subscription> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        NotifyIpInterfaceChange, NotifyUnicastIpAddressChange,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    let mut handles = Vec::new();
    // SAFETY: the callbacks are plain functions that live for the whole
    // program and only touch a static; the handles are cancelled on drop.
    unsafe {
        let mut h: HANDLE = null_mut();
        let r =
            NotifyIpInterfaceChange(AF_UNSPEC, Some(notify::on_interface), null(), false, &mut h);
        if r == 0 && !h.is_null() {
            handles.push(h as usize);
        } else {
            log::debug!("NotifyIpInterfaceChange failed: {r}");
        }
        let mut h: HANDLE = null_mut();
        let r = NotifyUnicastIpAddressChange(
            AF_UNSPEC,
            Some(notify::on_address),
            null(),
            false,
            &mut h,
        );
        if r == 0 && !h.is_null() {
            handles.push(h as usize);
        } else {
            log::debug!("NotifyUnicastIpAddressChange failed: {r}");
        }
    }
    (!handles.is_empty()).then_some(Subscription { handles })
}

#[cfg(not(windows))]
pub fn subscribe() -> Option<Subscription> {
    None
}

#[cfg(windows)]
impl Drop for Subscription {
    fn drop(&mut self) {
        use windows_sys::Win32::NetworkManagement::IpHelper::CancelMibChangeNotify2;
        for &h in &self.handles {
            // SAFETY: each handle came from a successful Notify* call and is
            // cancelled exactly once.
            unsafe { CancelMibChangeNotify2(h as _) };
        }
    }
}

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

/// Name of the connected Wi-Fi network, read with the WLAN API.
#[cfg(windows)]
fn wifi_name() -> Option<String> {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        wlan_interface_state_connected, wlan_intf_opcode_current_connection, WlanCloseHandle,
        WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface,
        WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST,
    };
    const WLAN_API_VERSION_2: u32 = 2;
    // SAFETY: standard WLAN API use; every buffer the API allocates is freed
    // with WlanFreeMemory and the client handle is closed before returning.
    unsafe {
        let mut negotiated = 0u32;
        let mut client: HANDLE = null_mut();
        if WlanOpenHandle(WLAN_API_VERSION_2, null(), &mut negotiated, &mut client) != 0 {
            return None; // no WLAN service (e.g. a desktop without Wi-Fi)
        }
        let mut found = None;
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = null_mut();
        if WlanEnumInterfaces(client, null(), &mut list) == 0 && !list.is_null() {
            let count = (*list).dwNumberOfItems as usize;
            let first: *const WLAN_INTERFACE_INFO =
                std::ptr::addr_of!((*list).InterfaceInfo).cast();
            for i in 0..count {
                let info = &*first.add(i);
                if info.isState != wlan_interface_state_connected {
                    continue;
                }
                let mut size = 0u32;
                let mut data: *mut c_void = null_mut();
                let r = WlanQueryInterface(
                    client,
                    &info.InterfaceGuid,
                    wlan_intf_opcode_current_connection,
                    null(),
                    &mut size,
                    &mut data,
                    null_mut(),
                );
                if r == 0 && !data.is_null() {
                    let attrs = &*data.cast::<WLAN_CONNECTION_ATTRIBUTES>();
                    let ssid = &attrs.wlanAssociationAttributes.dot11Ssid;
                    let len = (ssid.uSSIDLength as usize).min(ssid.ucSSID.len());
                    found = decode_ssid(&ssid.ucSSID[..len], &attrs.strProfileName);
                    WlanFreeMemory(data);
                }
                if found.is_some() {
                    break;
                }
            }
            WlanFreeMemory(list.cast());
        }
        WlanCloseHandle(client, null());
        found
    }
}

#[cfg(not(windows))]
fn wifi_name() -> Option<String> {
    None
}

/// The Wi-Fi name from its raw SSID bytes, which are UTF-8 on nearly every
/// router. If they are not (some old routers use a legacy code page), use
/// the profile name Windows keeps for the network, which is proper UTF-16.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn decode_ssid(raw: &[u8], profile: &[u16]) -> Option<String> {
    if let Ok(s) = std::str::from_utf8(raw) {
        if !s.is_empty() {
            return Some(s.to_string());
        }
    }
    let end = profile
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(profile.len());
    let name = String::from_utf16_lossy(&profile[..end]);
    if !name.is_empty() {
        return Some(name);
    }
    (!raw.is_empty()).then(|| String::from_utf8_lossy(raw).into_owned())
}

/// Debounced change detector. Call [`Watcher::poll`] every few seconds; it
/// only looks at the network after Windows reported a change.
pub struct Watcher {
    current: Option<NetId>,
    quick: Option<String>,
    candidate: Option<(Option<String>, u8)>,
    /// `None`: notifications unavailable, every poll checks the network.
    sub: Option<Subscription>,
    /// Notification count already acted on.
    seen: u64,
    /// Keep checking until then (a change is settling).
    watch_until: Option<Instant>,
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
        let sub = subscribe();
        if sub.is_none() {
            log::warn!("network change notifications unavailable; checking every few seconds");
        }
        let seen = EVENTS.load(Ordering::Relaxed);
        let current = current();
        let quick = quick_key();
        Self {
            current,
            quick,
            candidate: None,
            sub,
            seen,
            watch_until: None,
        }
    }

    pub fn network(&self) -> Option<&NetId> {
        self.current.as_ref()
    }

    pub fn poll(&mut self) -> Option<Change> {
        if !self.should_check(EVENTS.load(Ordering::Relaxed), Instant::now()) {
            return None;
        }
        self.poll_with(quick_key(), current)
    }

    /// True if the network should be looked at now: always without
    /// notifications; otherwise while a reported change settles, or while a
    /// new fingerprint still waits for confirmation.
    fn should_check(&mut self, events: u64, now: Instant) -> bool {
        if self.sub.is_none() {
            return true;
        }
        if events != self.seen {
            self.seen = events;
            self.watch_until = Some(now + SETTLE);
        }
        if self.watch_until.is_some_and(|u| now >= u) {
            self.watch_until = None;
        }
        self.watch_until.is_some() || self.candidate.is_some()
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
    fn ssid_decoding_keeps_turkish_letters() {
        let utf8 = "TürkTelekom_Şahin".as_bytes();
        assert_eq!(decode_ssid(utf8, &[]).as_deref(), Some("TürkTelekom_Şahin"));
        // CP1254 "Ş" (0xDE) is not UTF-8: the UTF-16 profile name is used.
        let profile: Vec<u16> = "Ev Ağı".encode_utf16().chain([0, 0, 0]).collect();
        assert_eq!(
            decode_ssid(&[b'E', 0xDE], &profile).as_deref(),
            Some("Ev Ağı")
        );
        // Neither usable: lossy, but never empty-handed when bytes exist.
        assert!(decode_ssid(&[0xff], &[0]).is_some());
        assert_eq!(decode_ssid(&[], &[0]), None);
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
            sub: None,
            seen: 0,
            watch_until: None,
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

    #[test]
    fn checks_only_after_a_change_is_reported() {
        let mut w = Watcher {
            current: Some(net("a")),
            quick: Some("qa".into()),
            candidate: None,
            sub: Some(test_subscription()),
            seen: 7,
            watch_until: None,
        };
        let t = Instant::now();
        // Quiet network: nothing is looked at, however often we poll.
        assert!(!w.should_check(7, t));
        assert!(!w.should_check(7, t + Duration::from_secs(600)));
        // A notification opens a settling window...
        assert!(w.should_check(9, t));
        assert!(w.should_check(9, t + SETTLE - Duration::from_secs(1)));
        // ...which closes on its own.
        assert!(!w.should_check(9, t + SETTLE));
        // A fingerprint waiting for confirmation keeps checks going.
        w.candidate = Some((Some("qb".into()), 1));
        assert!(w.should_check(9, t + SETTLE * 2));
        // Without notifications every poll checks (old behaviour).
        w.sub = None;
        w.candidate = None;
        assert!(w.should_check(9, t));
    }

    #[cfg(windows)]
    fn test_subscription() -> Subscription {
        Subscription {
            handles: Vec::new(),
        }
    }

    #[cfg(not(windows))]
    fn test_subscription() -> Subscription {
        Subscription
    }
}
