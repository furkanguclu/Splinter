//! Windows service: `splinter install`, `uninstall`, `start`, `stop`, and
//! the hidden `service-run` entry point used by the Service Control Manager.

use crate::config;
use crate::find;
use crate::netwatch::{self, NetId};
use crate::runtime::Runner;
use crate::settings::{self, Source, SvcPhase};
use anyhow::{Context, Result};
use splinter_core::Strategy;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "Splinter";
const DISPLAY_NAME: &str = "Splinter";
const DESCRIPTION: &str =
    "Splinter DPI circumvention (open source). Stop or uninstall it from the Splinter app.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    NotInstalled,
    Stopped,
    Starting,
    Running,
    Stopping,
}

fn manager(write: bool) -> Result<ServiceManager> {
    let mut access = ServiceManagerAccess::CONNECT;
    if write {
        access |= ServiceManagerAccess::CREATE_SERVICE;
    }
    ServiceManager::local_computer(None::<&str>, access)
        .context("cannot open the Service Control Manager (run as Administrator)")
}

fn info(auto_start: bool) -> Result<ServiceInfo> {
    Ok(ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: if auto_start {
            ServiceStartType::AutoStart
        } else {
            ServiceStartType::OnDemand
        },
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe()?,
        launch_arguments: vec![OsString::from("service-run")],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    })
}

pub fn state() -> State {
    let Ok(m) = manager(false) else {
        return State::NotInstalled;
    };
    let Ok(svc) = m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) else {
        return State::NotInstalled;
    };
    match svc.query_status().map(|s| s.current_state) {
        Ok(ServiceState::Running) => State::Running,
        Ok(ServiceState::StartPending) => State::Starting,
        Ok(ServiceState::StopPending) => State::Stopping,
        _ => State::Stopped,
    }
}

pub fn auto_start() -> bool {
    manager(false)
        .ok()
        .and_then(|m| {
            m.open_service(SERVICE_NAME, ServiceAccess::QUERY_CONFIG)
                .ok()
        })
        .and_then(|s| s.query_config().ok())
        .is_some_and(|c| c.start_type == ServiceStartType::AutoStart)
}

/// Fails fast if `WinDivert.dll` or `WinDivert64.sys` is missing next to `splinter.exe`.
pub fn check_driver_files() -> Result<()> {
    let dir = config::exe_dir();
    let missing = splinter_windivert::missing_files(&dir);
    if !missing.is_empty() {
        anyhow::bail!(
            "{} not found next to splinter.exe ({}). Extract the whole ZIP folder and keep splinter.exe, WinDivert.dll and WinDivert64.sys together",
            missing.join(" and "),
            dir.display()
        );
    }
    Ok(())
}

/// Extracts the executable path from `QUERY_SERVICE_CONFIGW::lpBinaryPathName`
/// (e.g. `"C:\Program Files\Splinter\splinter.exe" service-run`).
fn service_exe(binary_path_name: &Path) -> PathBuf {
    let raw = binary_path_name.to_string_lossy();
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return PathBuf::from(&rest[..end]);
        }
    }
    if let Some(exe) = s.strip_suffix(" service-run") {
        return PathBuf::from(exe.trim());
    }
    PathBuf::from(s.split_whitespace().next().unwrap_or(s))
}

fn same_exe(a: &Path, b: &Path) -> bool {
    if !a.is_file() || !b.is_file() {
        return false;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => {
            ca.to_string_lossy().to_lowercase() == cb.to_string_lossy().to_lowercase()
        }
        _ => a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase(),
    }
}

/// True if the installed service's binary path points at this `splinter.exe`.
pub fn points_to_current_exe() -> bool {
    let Ok(cur) = std::env::current_exe() else {
        return false;
    };
    manager(false)
        .ok()
        .and_then(|m| {
            m.open_service(SERVICE_NAME, ServiceAccess::QUERY_CONFIG)
                .ok()
        })
        .and_then(|s| s.query_config().ok())
        .is_some_and(|c| same_exe(&service_exe(&c.executable_path), &cur))
}

/// Creates or updates the service so it points at this splinter.exe.
pub fn install(auto_start: bool) -> Result<()> {
    check_driver_files()?;
    let m = manager(true)?;
    let info = info(auto_start)?;
    let svc = match m.open_service(SERVICE_NAME, ServiceAccess::all()) {
        Ok(svc) => {
            svc.change_config(&info)
                .context("updating the Splinter service")?;
            svc
        }
        Err(_) => m
            .create_service(&info, ServiceAccess::all())
            .context("creating the Splinter service")?,
    };
    let _ = svc.set_description(DESCRIPTION);
    set_recovery(&svc);
    if let Err(e) = crate::autostart::refresh_if_enabled() {
        log::warn!("could not update the sign-in task path: {e:#}");
    }
    Ok(())
}

/// Lets Windows restart the service if it crashes or stops with an error.
fn set_recovery(svc: &windows_service::service::Service) {
    let restart = |secs| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(secs),
    };
    let actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(5), restart(15), restart(60)]),
    };
    if let Err(e) = svc.update_failure_actions(actions) {
        log::debug!("could not set service recovery actions: {e}");
    }
    if let Err(e) = svc.set_failure_actions_on_non_crash_failures(true) {
        log::debug!("could not enable recovery on errors: {e}");
    }
}

/// Turns "start with Windows" on or off. Before the service exists the
/// choice is only remembered and applied when it is installed on the
/// first connect ([`install_first`]), instead of installing it early.
pub fn set_auto_start(auto_start: bool) -> Result<()> {
    if state() == State::NotInstalled {
        let mut prefs = settings::load();
        prefs.start_with_windows = Some(auto_start);
        return settings::save(&prefs);
    }
    install(auto_start)
}

/// Installs the service on the first connect, honouring a "start with
/// Windows" choice made before (on by default, like most VPN apps).
pub fn install_first() -> Result<()> {
    install(settings::load().start_with_windows.unwrap_or(true))
}

fn wait_for(target: State, timeout: Duration) -> bool {
    let end = Instant::now() + timeout;
    while Instant::now() < end {
        if state() == target {
            return true;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    false
}

pub fn start() -> Result<()> {
    check_driver_files()?;
    if state() == State::NotInstalled {
        install(false)?;
    } else if !points_to_current_exe() {
        // Splinter was moved or updated in another folder: point the existing
        // service (and sign-in tray task, if enabled) at this exe, keeping the
        // user's "start with Windows" setting.
        let keep_auto = auto_start();
        log::info!("updating the Splinter service path to this executable");
        stop()?;
        install(keep_auto)?;
    }
    let m = manager(false)?;
    // Services installed by older versions get the recovery settings too.
    if let Ok(svc) = m.open_service(
        SERVICE_NAME,
        ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
    ) {
        set_recovery(&svc);
    }
    let svc = m.open_service(
        SERVICE_NAME,
        ServiceAccess::START | ServiceAccess::QUERY_STATUS,
    )?;
    if svc.query_status()?.current_state != ServiceState::Running {
        svc.start::<&str>(&[])
            .context("starting the Splinter service")?;
    }
    if !wait_for(State::Running, Duration::from_secs(10)) {
        anyhow::bail!(
            "the Splinter service did not start. See {}",
            config::exe_dir().join("splinter.log").display()
        );
    }
    Ok(())
}

pub fn stop() -> Result<()> {
    let m = manager(false)?;
    let Ok(svc) = m.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
    ) else {
        return Ok(());
    };
    if svc.query_status()?.current_state != ServiceState::Stopped {
        let _ = svc.stop();
        wait_for(State::Stopped, Duration::from_secs(10));
    }
    Ok(())
}

/// Stops and deletes the service, and removes the "open in the tray at
/// sign-in" task so nothing of Splinter starts with Windows any more.
pub fn uninstall() -> Result<()> {
    stop()?;
    let m = manager(false)?;
    if let Ok(svc) = m.open_service(SERVICE_NAME, ServiceAccess::DELETE) {
        svc.delete().context("deleting the Splinter service")?;
    }
    if let Err(e) = crate::autostart::set(false) {
        log::warn!("could not remove the sign-in task: {e:#}");
    }
    Ok(())
}

/// True if the GoodbyeDPI service is running (two DPI tools conflict).
pub fn goodbyedpi_running() -> bool {
    manager(false)
        .ok()
        .and_then(|m| {
            m.open_service("GoodbyeDPI", ServiceAccess::QUERY_STATUS)
                .ok()
        })
        .and_then(|s| s.query_status().ok())
        .is_some_and(|s| s.current_state == ServiceState::Running)
}

pub fn stop_goodbyedpi() -> Result<()> {
    let m = manager(false)?;
    let svc = m.open_service(
        "GoodbyeDPI",
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
    )?;
    svc.stop()?;
    Ok(())
}

// ---- service process ----

define_windows_service!(ffi_service_main, service_main);

/// Entry point for `splinter service-run` (called by Windows, not by users).
pub fn run_dispatcher() -> Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .context("must be started by Windows as a service")?;
    Ok(())
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        log::error!("service failed: {e:#}");
    }
}

fn status(state: ServiceState, exit: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: Duration::from_secs(5),
        process_id: None,
    }
}

/// How often the service checks the engine and the network.
const TICK: Duration = Duration::from_secs(3);
/// Longest wait between two restart attempts of a failing engine.
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Wait before retrying a finder run that failed (e.g. no internet yet).
const FIND_RETRY: Duration = Duration::from_secs(60);
const FIND_ATTEMPTS: u32 = 3;

type FindJob = JoinHandle<Result<(Strategy, String)>>;

/// Keeps the engine running: restarts it after failures and switches (or
/// searches) settings when the computer moves to another network.
struct Supervisor {
    runner: Option<Runner>,
    watcher: netwatch::Watcher,
    finder: Option<(NetId, FindJob)>,
    /// Network waiting for a finder retry, attempts so far and when to retry.
    retry: Option<(NetId, u32, Instant)>,
    failures: u32,
    next_restart: Instant,
    /// Where the running settings came from (shown by the app).
    source: Source,
}

fn net_label(net: Option<&NetId>) -> String {
    net.map(|n| n.label.clone()).unwrap_or_default()
}

impl Supervisor {
    fn new() -> Self {
        Self {
            runner: None,
            watcher: netwatch::Watcher::new(),
            finder: None,
            retry: None,
            failures: 0,
            next_restart: Instant::now(),
            source: Source::Default,
        }
    }

    fn label(&self) -> String {
        net_label(self.watcher.network())
    }

    /// (Re)starts the engine with the settings for the current network.
    fn start_engine(&mut self) -> Result<()> {
        self.runner = None; // stops the old one first
        let (strategy, why, source) = settings::strategy_for(self.watcher.network());
        log::info!("starting ({why}): {}", crate::describe(&strategy));
        self.runner = Some(Runner::start(strategy)?);
        self.source = source;
        settings::write_status(SvcPhase::Running, &self.label(), source);
        Ok(())
    }

    fn stop(&mut self) {
        if let Some(r) = self.runner.take() {
            let st = r.stop();
            log::info!("engine stopped: {st:?}");
        }
    }

    fn tick(&mut self) {
        let prefs = settings::load();
        if self.finder_tick() {
            return;
        }
        self.health_tick(prefs.auto_reconnect);
        self.network_tick(prefs.auto_find_on_network_change);
        self.retry_tick(prefs.auto_find_on_network_change);
    }

    /// Handles a running finder. Returns true while it is still busy.
    fn finder_tick(&mut self) -> bool {
        let done = self.finder.as_ref().is_some_and(|(_, j)| j.is_finished());
        if !done {
            return self.finder.is_some();
        }
        let (net, job) = self.finder.take().expect("checked");
        match job.join() {
            Ok(Ok((strategy, note))) => {
                log::info!("network {}: {note}", net.label);
                if let Err(e) = settings::save_profile(&net, &strategy, &note) {
                    log::warn!("could not save network settings: {e:#}");
                }
                self.retry = None;
            }
            Ok(Err(e)) => {
                let attempts = match &self.retry {
                    Some((n, a, _)) if n.key == net.key => a + 1,
                    _ => 1,
                };
                log::warn!(
                    "could not find settings for {} (attempt {attempts}): {e:#}",
                    net.label
                );
                self.retry = (attempts < FIND_ATTEMPTS)
                    .then(|| (net.clone(), attempts, Instant::now() + FIND_RETRY));
            }
            Err(_) => log::error!("the settings finder crashed"),
        }
        if let Err(e) = self.start_engine() {
            log::error!("could not restart the engine: {e:#}");
        }
        false
    }

    fn health_tick(&mut self, auto_reconnect: bool) {
        let alive = self.runner.as_ref().is_some_and(Runner::is_alive);
        if alive {
            if self.failures > 0 && Instant::now() > self.next_restart + MAX_BACKOFF {
                self.failures = 0;
            }
            return;
        }
        if self.runner.is_some() {
            log::warn!("the packet engine stopped unexpectedly");
            self.runner = None;
        }
        if !auto_reconnect || Instant::now() < self.next_restart {
            return;
        }
        match self.start_engine() {
            Ok(()) => log::info!("reconnected"),
            Err(e) => {
                self.failures += 1;
                let wait = Duration::from_secs(1 << self.failures.min(6)).min(MAX_BACKOFF);
                log::warn!("reconnect failed ({e:#}); next try in {}s", wait.as_secs());
                self.next_restart = Instant::now() + wait;
            }
        }
    }

    fn network_tick(&mut self, auto_find: bool) {
        match self.watcher.poll() {
            None => {}
            Some(netwatch::Change::Offline) => {
                log::info!("network connection lost; waiting");
            }
            Some(netwatch::Change::Joined(net)) => {
                log::info!("network changed: {} ({})", net.label, net.key);
                self.retry = None;
                if settings::profile_for(&net).is_none() && auto_find {
                    self.spawn_finder(net);
                } else if let Err(e) = self.start_engine() {
                    // Picks up the saved profile; also flushes the DNS cache.
                    log::error!("could not restart the engine: {e:#}");
                }
            }
        }
    }

    fn retry_tick(&mut self, auto_find: bool) {
        let due = matches!(&self.retry, Some((_, _, at)) if Instant::now() >= *at);
        if !due {
            return;
        }
        let still_here = self.watcher.network().map(|n| n.key.clone())
            == self.retry.as_ref().map(|(n, _, _)| n.key.clone());
        if !auto_find || !still_here {
            self.retry = None;
            return;
        }
        let (net, attempts, _) = self.retry.clone().expect("checked");
        // Keep the attempt count, `finder_tick` adds one on failure.
        self.retry = Some((net.clone(), attempts, Instant::now() + FIND_RETRY));
        self.spawn_finder(net);
    }

    /// Stops the engine and searches settings for `net` in the background.
    fn spawn_finder(&mut self, net: NetId) {
        log::info!("searching the best settings for {}", net.label);
        self.stop();
        settings::write_status(SvcPhase::Finding, &net.label, self.source);
        let base = config::load_or_default();
        let job = std::thread::Builder::new()
            .name("splinter-find".into())
            .spawn(move || -> Result<(Strategy, String)> {
                // Give DHCP, DNS and routes a moment after the switch.
                std::thread::sleep(Duration::from_secs(3));
                let report = find::find(&base, &find::default_sites(), &mut |p| {
                    if let find::Progress::Trying { index, total, name } = p {
                        log::info!("[{}/{total}] {name}", index + 1);
                    }
                })?;
                Ok(match report.best {
                    Some((cand, ok)) => (
                        cand.strategy,
                        format!(
                            "found automatically: {} ({ok}/{} blocked sites open)",
                            cand.name,
                            report.blocked.len()
                        ),
                    ),
                    None if report.blocked.is_empty() => {
                        (base, "nothing blocked here, default settings".to_string())
                    }
                    None => (
                        base,
                        "no method helped (sites may be blocked by IP), default settings"
                            .to_string(),
                    ),
                })
            });
        match job {
            Ok(j) => self.finder = Some((net, j)),
            Err(e) => {
                log::error!("could not start the finder: {e}");
                let _ = self.start_engine();
            }
        }
    }
}

fn run_service() -> Result<()> {
    let (tx, rx) = mpsc::channel();
    let handle = service_control_handler::register(SERVICE_NAME, move |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    handle.set_service_status(status(ServiceState::StartPending, 0))?;
    let mut sup = Supervisor::new();
    if let Err(e) = sup.start_engine() {
        log::error!("could not start: {e:#}");
        // A non-zero exit lets Windows' recovery actions retry later.
        handle.set_service_status(status(ServiceState::Stopped, 1))?;
        return Err(e);
    }
    log::info!("service running");
    handle.set_service_status(status(ServiceState::Running, 0))?;
    while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(TICK) {
        sup.tick();
        let gone = sup.runner.is_none() && sup.finder.is_none();
        if gone && !settings::load().auto_reconnect {
            log::warn!("engine stopped and automatic reconnect is off; stopping the service");
            settings::write_status(SvcPhase::Stopped, &sup.label(), sup.source);
            // Exit code 0: a clean stop, so Windows does not restart it either.
            handle.set_service_status(status(ServiceState::Stopped, 0))?;
            return Ok(());
        }
    }
    handle.set_service_status(status(ServiceState::StopPending, 0))?;
    sup.stop();
    settings::write_status(SvcPhase::Stopped, &sup.label(), sup.source);
    log::info!("service stopped");
    handle.set_service_status(status(ServiceState::Stopped, 0))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_service_binary_path_variants() {
        assert_eq!(
            service_exe(Path::new(r"C:\Apps\Splinter\splinter.exe service-run")),
            PathBuf::from(r"C:\Apps\Splinter\splinter.exe")
        );
        assert_eq!(
            service_exe(Path::new(
                r#""C:\Program Files\Splinter\splinter.exe" service-run"#
            )),
            PathBuf::from(r"C:\Program Files\Splinter\splinter.exe")
        );
        assert_eq!(
            service_exe(Path::new(
                r#""C:\İndirilenler\splinter 0.2.4\splinter.exe" service-run"#
            )),
            PathBuf::from(r"C:\İndirilenler\splinter 0.2.4\splinter.exe")
        );
        assert_eq!(
            service_exe(Path::new(r"C:\My Folder\splinter.exe service-run")),
            PathBuf::from(r"C:\My Folder\splinter.exe")
        );
        assert_eq!(
            service_exe(Path::new(r#""C:\Splinter\splinter.exe""#)),
            PathBuf::from(r"C:\Splinter\splinter.exe")
        );
    }

    #[test]
    fn compares_existing_and_missing_exe_paths() {
        let cur = std::env::current_exe().unwrap();
        assert!(same_exe(&cur, &cur));
        let missing = cur.with_file_name("does-not-exist-splinter.exe");
        assert!(!same_exe(&missing, &cur));
        assert!(!same_exe(&cur, &missing));
    }
}
