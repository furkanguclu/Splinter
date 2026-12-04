//! Opens the app silently in the tray when the user signs in.
//!
//! The app needs Administrator rights, and a normal "Run" registry entry
//! would show a UAC prompt at every sign-in. A Task Scheduler task with
//! "run with highest privileges" starts it elevated without a prompt.
//! It is started through `conhost --headless`, so no console window flashes.

use anyhow::{bail, Context, Result};
use std::os::windows::process::CommandExt;
use std::process::Command;

const TASK_NAME: &str = "Splinter tray";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn schtasks(args: &[&str]) -> Result<std::process::Output> {
    Command::new("schtasks")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("running schtasks")
}

/// True if the sign-in task exists.
pub fn enabled() -> bool {
    schtasks(&["/Query", "/TN", TASK_NAME]).is_ok_and(|o| o.status.success())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn current_user() -> String {
    let user = std::env::var("USERNAME").unwrap_or_default();
    match std::env::var("USERDOMAIN") {
        Ok(d) if !d.is_empty() => format!("{d}\\{user}"),
        _ => user,
    }
}

fn task_xml(exe: &str, dir: &str, user: &str) -> String {
    let (exe, dir, user) = (xml_escape(exe), xml_escape(dir), xml_escape(user));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Shows the Splinter icon in the tray when you sign in. Remove it from the Splinter app.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
      <Delay>PT5S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%SystemRoot%\System32\conhost.exe</Command>
      <Arguments>--headless &quot;{exe}&quot; gui --tray</Arguments>
      <WorkingDirectory>{dir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// If the sign-in task is enabled, updates it to point at this `splinter.exe`.
pub fn refresh_if_enabled() -> Result<()> {
    if enabled() {
        set(true)?;
    }
    Ok(())
}

/// Creates or removes the sign-in task.
pub fn set(on: bool) -> Result<()> {
    if !on {
        if enabled() {
            let out = schtasks(&["/Delete", "/F", "/TN", TASK_NAME])?;
            if !out.status.success() {
                bail!(
                    "could not remove the sign-in task: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    let dir = crate::config::exe_dir();
    let xml = task_xml(
        &exe.to_string_lossy(),
        &dir.to_string_lossy(),
        &current_user(),
    );
    // schtasks wants the file in the encoding its header names: UTF-16 LE + BOM.
    let mut bytes = vec![0xff, 0xfe];
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let path = std::env::temp_dir().join(format!("splinter-task-{}.xml", std::process::id()));
    std::fs::write(&path, bytes).context("writing the task file")?;
    let path_s = path.to_string_lossy().to_string();
    let out = schtasks(&["/Create", "/F", "/TN", TASK_NAME, "/XML", &path_s]);
    let _ = std::fs::remove_file(&path);
    let out = out?;
    if !out.status.success() {
        bail!(
            "could not create the sign-in task: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}
