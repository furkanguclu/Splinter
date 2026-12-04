//! Minimal bindings to WinDivert 2.x (<https://reqrypt.org/windivert.html>).
//!
//! `WinDivert.dll` is loaded at runtime instead of being linked. This keeps
//! the build free of the WinDivert SDK, and keeps Splinter's own code under
//! its permissive license while WinDivert (LGPLv3) stays a separate,
//! replaceable library shipped next to the executable.
//!
//! The crate compiles on every OS so the workspace can be tested anywhere,
//! but it is only functional on Windows (x86_64).

use std::ffi::{c_char, c_void, CString};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

type Handle = *mut c_void;
#[allow(clippy::manual_dangling_ptr)]
const INVALID_HANDLE: Handle = -1isize as Handle;

/// WinDivert version these bindings were written and tested against.
pub const REQUIRED_VERSION: &str = "2.2.2";
/// Official download page for that version.
pub const DOWNLOAD_URL: &str = "https://github.com/basil00/WinDivert/releases/tag/v2.2.2";
/// Files that must sit next to splinter.exe.
pub const REQUIRED_FILES: [&str; 2] = ["WinDivert.dll", "WinDivert64.sys"];

/// `WINDIVERT_LAYER_NETWORK`
pub const LAYER_NETWORK: i32 = 0;
/// `WINDIVERT_FLAG_DROP`: matching packets are dropped in the kernel.
pub const FLAG_DROP: u64 = 0x0002;
const SHUTDOWN_BOTH: i32 = 0x3;
/// `WINDIVERT_BATCH_MAX`: most packets one `WinDivertSendEx` call takes.
pub const BATCH_MAX: usize = 0xFF;

/// `WINDIVERT_PARAM`: driver queue settings of a handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Param {
    /// Packets that may wait for `recv` (default 4096, 32 ..= 16384).
    QueueLength = 0,
    /// Milliseconds a packet may wait before it can be dropped (default 2000, 100 ..= 16000).
    QueueTime = 1,
    /// Bytes that may wait (default 4 MiB, 64 KiB ..= 32 MiB).
    QueueSize = 2,
}

impl Param {
    /// Largest value the driver accepts.
    pub const fn max(self) -> u64 {
        match self {
            Param::QueueLength => 16_384,
            Param::QueueTime => 16_000,
            Param::QueueSize => 33_554_432,
        }
    }
}

/// `WINDIVERT_ADDRESS` (80 bytes). Only the bits Splinter needs are exposed.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Address {
    pub timestamp: i64,
    bits: u32,
    reserved2: u32,
    data: [u8; 64],
}

const _: () = assert!(std::mem::size_of::<Address>() == 80);

impl Default for Address {
    fn default() -> Self {
        Self {
            timestamp: 0,
            bits: 0,
            reserved2: 0,
            data: [0; 64],
        }
    }
}

impl Address {
    const OUTBOUND: u32 = 1 << 17;
    const IPV6: u32 = 1 << 20;
    const CHECKSUMS: u32 = 0b111 << 21; // IPChecksum | TCPChecksum | UDPChecksum

    pub fn outbound(&self) -> bool {
        self.bits & Self::OUTBOUND != 0
    }

    /// Flips the direction, e.g. to inject a locally built reply inbound.
    pub fn set_outbound(&mut self, outbound: bool) {
        if outbound {
            self.bits |= Self::OUTBOUND;
        } else {
            self.bits &= !Self::OUTBOUND;
        }
    }

    pub fn ipv6(&self) -> bool {
        self.bits & Self::IPV6 != 0
    }

    /// Marks all checksums as already valid (we compute them ourselves).
    pub fn set_checksums_valid(&mut self) {
        self.bits |= Self::CHECKSUMS;
    }
}

type OpenFn = unsafe extern "C" fn(*const c_char, i32, i16, u64) -> Handle;
type RecvFn = unsafe extern "C" fn(Handle, *mut c_void, u32, *mut u32, *mut Address) -> i32;
type SendFn = unsafe extern "C" fn(Handle, *const c_void, u32, *mut u32, *const Address) -> i32;
type SendExFn = unsafe extern "C" fn(
    Handle,
    *const c_void,
    u32,
    *mut u32,
    u64,
    *const Address,
    u32,
    *mut c_void,
) -> i32;
type SetParamFn = unsafe extern "C" fn(Handle, i32, u64) -> i32;
type ShutdownFn = unsafe extern "C" fn(Handle, i32) -> i32;
type CloseFn = unsafe extern "C" fn(Handle) -> i32;
type CompileFn =
    unsafe extern "C" fn(*const c_char, i32, *mut c_char, u32, *mut *const c_char, *mut u32) -> i32;

/// The loaded `WinDivert.dll`.
pub struct Library {
    open: OpenFn,
    recv: RecvFn,
    send: SendFn,
    send_ex: SendExFn,
    set_param: SetParamFn,
    shutdown: ShutdownFn,
    close: CloseFn,
    compile: CompileFn,
    path: PathBuf,
    _lib: libloading::Library,
}

/// Errors with a human readable hint for the common WinDivert failures.
#[derive(Debug)]
pub enum Error {
    MissingFiles {
        dir: PathBuf,
        missing: Vec<&'static str>,
    },
    Load {
        path: PathBuf,
        source: libloading::Error,
    },
    Open {
        code: Option<i32>,
        hint: &'static str,
    },
    InvalidFilter {
        message: String,
        position: u32,
    },
    Io(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::MissingFiles { dir, missing } => write!(
                f,
                "missing WinDivert file(s): {}\n\
                 Expected them in: {}\n\
                 Splinter needs these two files from WinDivert {REQUIRED_VERSION} (64-bit) next to splinter.exe:\n  \
                 - WinDivert.dll\n  \
                 - WinDivert64.sys\n\
                 Get them from the `x64` folder of WinDivert-{REQUIRED_VERSION}-A.zip:\n  \
                 {DOWNLOAD_URL}",
                missing.join(", "),
                dir.display()
            ),
            Error::Load { path, source } => write!(
                f,
                "could not load {} ({source}). Make sure it is the 64-bit (x64) WinDivert {REQUIRED_VERSION} DLL",
                path.display()
            ),
            Error::Open { code, hint } => match code {
                Some(c) => write!(f, "WinDivertOpen failed (error {c}): {hint}"),
                None => write!(f, "WinDivertOpen failed: {hint}"),
            },
            Error::InvalidFilter { message, position } => {
                write!(f, "invalid WinDivert filter at position {position}: {message}")
            }
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

fn open_hint(code: Option<i32>) -> &'static str {
    match code {
        Some(2) => {
            "WinDivert64.sys was not found. Put it next to WinDivert.dll and splinter.exe \
                    (from the x64 folder of WinDivert-2.2.2-A.zip)"
        }
        Some(5) => "access denied. Run Splinter from an Administrator terminal",
        Some(87) => "invalid parameter (bad filter or flags)",
        Some(577) | Some(1275) => {
            "the WinDivert driver could not be loaded (driver signature/security software). \
             Check your antivirus or Secure Boot / HVCI settings"
        }
        Some(654) => {
            "an incompatible WinDivert driver version is already loaded. \
                      Stop other WinDivert tools (e.g. `sc stop GoodbyeDPI`) and reboot if needed"
        }
        Some(1060) => "the WinDivert service does not exist or was removed. Try again or reboot",
        Some(1753) => "the Base Filtering Engine service is disabled",
        _ => "unknown error",
    }
}

/// Returns which of [`REQUIRED_FILES`] are missing from `dir`.
pub fn missing_files(dir: &Path) -> Vec<&'static str> {
    REQUIRED_FILES
        .into_iter()
        .filter(|f| !dir.join(f).is_file())
        .collect()
}

impl Library {
    /// Loads `WinDivert.dll` from the directory of the running executable.
    /// Fails with [`Error::MissingFiles`] if the DLL or the driver is not there.
    pub fn load() -> Result<Arc<Library>, Error> {
        let dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));
        let missing = missing_files(&dir);
        if !missing.is_empty() {
            return Err(Error::MissingFiles { dir, missing });
        }
        Self::load_from(&dir.join("WinDivert.dll"))
    }

    pub fn load_from(path: &Path) -> Result<Arc<Library>, Error> {
        let err = |source| Error::Load {
            path: path.to_path_buf(),
            source,
        };
        // SAFETY: loading WinDivert.dll runs its DllMain, which is trusted.
        unsafe {
            let lib = libloading::Library::new(path).map_err(err)?;
            let open = *lib.get::<OpenFn>(b"WinDivertOpen\0").map_err(err)?;
            let recv = *lib.get::<RecvFn>(b"WinDivertRecv\0").map_err(err)?;
            let send = *lib.get::<SendFn>(b"WinDivertSend\0").map_err(err)?;
            let send_ex = *lib.get::<SendExFn>(b"WinDivertSendEx\0").map_err(err)?;
            let set_param = *lib.get::<SetParamFn>(b"WinDivertSetParam\0").map_err(err)?;
            let shutdown = *lib.get::<ShutdownFn>(b"WinDivertShutdown\0").map_err(err)?;
            let close = *lib.get::<CloseFn>(b"WinDivertClose\0").map_err(err)?;
            let compile = *lib
                .get::<CompileFn>(b"WinDivertHelperCompileFilter\0")
                .map_err(err)?;
            Ok(Arc::new(Library {
                open,
                recv,
                send,
                send_ex,
                set_param,
                shutdown,
                close,
                compile,
                path: path.to_path_buf(),
                _lib: lib,
            }))
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Checks a filter string without opening the driver.
    pub fn check_filter(&self, filter: &str, layer: i32) -> Result<(), Error> {
        let c = CString::new(filter).map_err(|e| Error::Io(io::Error::other(e)))?;
        let mut err_str: *const c_char = std::ptr::null();
        let mut err_pos: u32 = 0;
        // SAFETY: valid NUL-terminated filter; output object buffer not requested.
        let ok = unsafe {
            (self.compile)(
                c.as_ptr(),
                layer,
                std::ptr::null_mut(),
                0,
                &mut err_str,
                &mut err_pos,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let message = if err_str.is_null() {
            "unknown".to_string()
        } else {
            // SAFETY: WinDivert returns a static NUL-terminated string.
            unsafe { std::ffi::CStr::from_ptr(err_str) }
                .to_string_lossy()
                .into_owned()
        };
        Err(Error::InvalidFilter {
            message,
            position: err_pos,
        })
    }
}

/// An open WinDivert handle. Safe to share between threads: `recv` and
/// `send` may be called concurrently, and `shutdown` unblocks a pending `recv`.
pub struct WinDivert {
    lib: Arc<Library>,
    handle: Handle,
}

// SAFETY: WinDivert handles are kernel handles usable from any thread.
unsafe impl Send for WinDivert {}
unsafe impl Sync for WinDivert {}

impl WinDivert {
    pub fn open(
        lib: &Arc<Library>,
        filter: &str,
        layer: i32,
        priority: i16,
        flags: u64,
    ) -> Result<Self, Error> {
        lib.check_filter(filter, layer)?;
        let c = CString::new(filter).map_err(|e| Error::Io(io::Error::other(e)))?;
        // SAFETY: valid filter string; the DLL validates the other arguments.
        let handle = unsafe { (lib.open)(c.as_ptr(), layer, priority, flags) };
        if handle == INVALID_HANDLE || handle.is_null() {
            let code = io::Error::last_os_error().raw_os_error();
            return Err(Error::Open {
                code,
                hint: open_hint(code),
            });
        }
        Ok(Self {
            lib: Arc::clone(lib),
            handle,
        })
    }

    /// Blocks until a packet arrives. Returns its length and address.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut addr = Address::default();
        let mut len: u32 = 0;
        // SAFETY: buffer and out-pointers are valid for the duration of the call.
        let ok = unsafe {
            (self.lib.recv)(
                self.handle,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut len,
                &mut addr,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((len as usize, addr))
    }

    pub fn send(&self, packet: &[u8], addr: &Address) -> io::Result<()> {
        let mut sent: u32 = 0;
        // SAFETY: packet and address are valid for the duration of the call.
        let ok = unsafe {
            (self.lib.send)(
                self.handle,
                packet.as_ptr().cast(),
                packet.len() as u32,
                &mut sent,
                addr,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Sends several packets, in order, with as few driver calls as possible
    /// (`WinDivertSendEx` batches of up to [`BATCH_MAX`]). All use `addr`.
    pub fn send_batch(&self, packets: &[Vec<u8>], addr: &Address) -> io::Result<()> {
        match packets {
            [] => Ok(()),
            [one] => self.send(one, addr),
            _ => {
                let mut buf = Vec::new();
                for chunk in packets.chunks(BATCH_MAX) {
                    let (data, addrs) = batch(chunk, addr, &mut buf);
                    let mut sent: u32 = 0;
                    // SAFETY: `data` holds the packets back to back and
                    // `addrs` one address per packet; both outlive the
                    // synchronous call (no OVERLAPPED).
                    let ok = unsafe {
                        (self.lib.send_ex)(
                            self.handle,
                            data.as_ptr().cast(),
                            data.len() as u32,
                            &mut sent,
                            0,
                            addrs.as_ptr(),
                            std::mem::size_of_val(addrs.as_slice()) as u32,
                            std::ptr::null_mut(),
                        )
                    };
                    if ok == 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            }
        }
    }

    /// Changes a driver queue setting; values above the maximum are capped.
    pub fn set_param(&self, param: Param, value: u64) -> io::Result<()> {
        // SAFETY: plain value call on a valid handle.
        let ok = unsafe { (self.lib.set_param)(self.handle, param as i32, value.min(param.max())) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Stops the handle; a blocked `recv` returns with an error.
    pub fn shutdown(&self) {
        // SAFETY: handle is valid until drop.
        unsafe { (self.lib.shutdown)(self.handle, SHUTDOWN_BOTH) };
    }
}

/// Packs `packets` back to back into `buf` (reused between calls) and
/// returns it with one copy of `addr` per packet.
fn batch<'a>(
    packets: &[Vec<u8>],
    addr: &Address,
    buf: &'a mut Vec<u8>,
) -> (&'a [u8], Vec<Address>) {
    buf.clear();
    for p in packets {
        buf.extend_from_slice(p);
    }
    (buf.as_slice(), vec![*addr; packets.len()])
}

impl Drop for WinDivert {
    fn drop(&mut self) {
        // SAFETY: handle is valid and closed exactly once.
        unsafe { (self.lib.close)(self.handle) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_bits() {
        let mut a = Address::default();
        assert!(!a.outbound());
        a.bits |= Address::OUTBOUND;
        assert!(a.outbound());
        a.set_outbound(false);
        assert!(!a.outbound());
        a.set_checksums_valid();
        assert_eq!(a.bits >> 21 & 0b111, 0b111);
    }

    #[test]
    fn reports_missing_files() {
        let dir = std::env::temp_dir().join(format!("splinter-wd-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            missing_files(&dir),
            vec!["WinDivert.dll", "WinDivert64.sys"]
        );
        std::fs::write(dir.join("WinDivert.dll"), b"x").unwrap();
        assert_eq!(missing_files(&dir), vec!["WinDivert64.sys"]);
        let msg = Error::MissingFiles {
            dir: dir.clone(),
            missing: missing_files(&dir),
        }
        .to_string();
        assert!(msg.contains("WinDivert64.sys") && msg.contains(DOWNLOAD_URL));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn batches_are_packed_back_to_back() {
        let mut a = Address::default();
        a.set_outbound(true);
        let mut buf = Vec::new();
        let pkts = vec![vec![1u8, 2, 3], vec![4], vec![5, 6]];
        let (data, addrs) = batch(&pkts, &a, &mut buf);
        assert_eq!(data, &[1, 2, 3, 4, 5, 6]);
        assert_eq!(addrs.len(), 3);
        assert!(addrs.iter().all(Address::outbound));
        assert_eq!(std::mem::size_of_val(addrs.as_slice()), 3 * 80);
        assert_eq!(Param::QueueLength.max(), 16_384);
        assert_eq!(Param::QueueSize as i32, 2);
    }

    #[test]
    fn hints_exist() {
        assert!(open_hint(Some(5)).contains("Administrator"));
    }
}
