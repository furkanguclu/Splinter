//! Administrator check, self-elevation and console handling for the GUI.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn is_elevated() -> bool {
    // SAFETY: standard token query on our own process; handle is closed.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Starts this exe again with the UAC prompt. Returns true if it was launched.
pub fn relaunch_as_admin(args: &str) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let verb = wide(OsStr::new("runas"));
    let file = wide(exe.as_os_str());
    let params = wide(OsStr::new(args));
    // SAFETY: all strings are NUL-terminated UTF-16 buffers that outlive the call.
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    r as usize > 32
}

/// Closes the console window if it was created just for us (double-click),
/// but keeps it when Splinter was started from an existing terminal.
pub fn hide_own_console() {
    // SAFETY: plain Win32 calls without pointers we own beyond the call.
    unsafe {
        let mut pids = [0u32; 4];
        let count = GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32);
        if count == 1 {
            FreeConsole();
        }
    }
}

/// Lets a second copy of the app ask the first one to show its window.
pub struct ShowSignal(usize);

impl ShowSignal {
    /// Blocks until another copy of the app is started. Returns false if
    /// there is nothing to wait on.
    pub fn wait(&self) -> bool {
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        if self.0 == 0 {
            return false;
        }
        // SAFETY: the handle stays open for the life of the process.
        unsafe { WaitForSingleObject(self.0 as HANDLE, u32::MAX) == 0 }
    }
}

/// Claims the single-instance slot. Returns `None` if the app is already
/// running in this session; that copy has then been asked to show itself.
pub fn claim_instance() -> Option<ShowSignal> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};
    let name = wide(OsStr::new("Local\\SplinterAppShow"));
    // SAFETY: NUL-terminated name; the handle is kept (first copy) or closed.
    unsafe {
        let h = CreateEventW(std::ptr::null(), 0, 0, name.as_ptr());
        if h.is_null() {
            return Some(ShowSignal(0));
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            SetEvent(h);
            CloseHandle(h);
            return None;
        }
        Some(ShowSignal(h as usize))
    }
}
