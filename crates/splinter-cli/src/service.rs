//! Windows service: `splinter install`, `uninstall`, `start`, `stop`, and
//! the hidden `service-run` entry point used by the Service Control Manager.

use crate::config;
use crate::runtime::Runner;
use anyhow::{Context, Result};
use std::ffi::OsString;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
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

/// Creates or updates the service so it points at this splinter.exe.
pub fn install(auto_start: bool) -> Result<()> {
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
    Ok(())
}

pub fn set_auto_start(auto_start: bool) -> Result<()> {
    install(auto_start)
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
    if state() == State::NotInstalled {
        install(false)?;
    }
    let m = manager(false)?;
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

pub fn uninstall() -> Result<()> {
    stop()?;
    let m = manager(false)?;
    if let Ok(svc) = m.open_service(SERVICE_NAME, ServiceAccess::DELETE) {
        svc.delete().context("deleting the Splinter service")?;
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
    let strategy = config::load_or_default();
    let runner = match Runner::start(strategy) {
        Ok(r) => r,
        Err(e) => {
            log::error!("could not start: {e:#}");
            handle.set_service_status(status(ServiceState::Stopped, 1))?;
            return Err(e);
        }
    };
    log::info!("service running");
    handle.set_service_status(status(ServiceState::Running, 0))?;
    let _ = rx.recv();
    handle.set_service_status(status(ServiceState::StopPending, 0))?;
    let st = runner.stop();
    log::info!("service stopped: {st:?}");
    handle.set_service_status(status(ServiceState::Stopped, 0))?;
    Ok(())
}
