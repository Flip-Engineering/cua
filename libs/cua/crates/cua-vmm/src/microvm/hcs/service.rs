//! Service Control Manager support for the dedicated Hyper-V provider.

use std::ffi::{OsStr, c_void};
use std::io;
use std::mem::size_of;
use std::ptr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT,
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SERVICE_SPECIFIC_ERROR,
};
use windows_sys::Win32::System::Services::*;

use super::wide;
use crate::{Result, VmmError};

// DELETE from SECURITY access masks.
const DELETE: u32 = 0x0001_0000;
const INTERVAL: Duration = Duration::from_millis(150);
const WAIT: Duration = Duration::from_secs(60);

/// The SCM entry and its expected virtual account and protected host command.
pub struct Service {
    name: String,
    account: String,
    command: String,
}

impl Service {
    pub fn new(name: String, command: String) -> Result<Self> {
        if !name.starts_with("FlipMyFlipHcs-")
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(VmmError::invalid("invalid My Flip service name"));
        }
        Ok(Self {
            account: format!("NT SERVICE\\{name}"),
            name,
            command,
        })
    }

    /// The passwordless virtual Windows account created with the service.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Create only this service. An existing entry must match the protected
    /// command and account recorded by setup.
    pub fn install(&self) -> Result<()> {
        let manager = Handle::manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
        if self.open(&manager, 0)?.is_some() {
            return Ok(());
        }
        let name = wide(OsStr::new(&self.name))?;
        let account = wide(OsStr::new(&self.account))?;
        let command = wide(OsStr::new(&self.command))?;
        let dependencies = "vmcompute\0\0".encode_utf16().collect::<Vec<_>>();
        // SAFETY: the SCM handle and NUL-terminated input strings live through this call.
        let handle = unsafe {
            CreateServiceW(
                manager.0,
                name.as_ptr(),
                name.as_ptr(),
                SERVICE_QUERY_CONFIG,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                command.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                dependencies.as_ptr(),
                account.as_ptr(),
                ptr::null(),
            )
        };
        Handle::from_raw(handle)?;
        Ok(())
    }

    /// Wait until the service has reported that its daemon is serving.
    pub fn start(&self) -> Result<()> {
        let manager = Handle::manager(SC_MANAGER_CONNECT)?;
        let handle = self
            .open(&manager, SERVICE_START | SERVICE_QUERY_STATUS)?
            .ok_or_else(|| VmmError::other("the My Flip service has not been installed"))?;
        // SAFETY: handle is open and no service arguments are passed.
        if unsafe { StartServiceW(handle.0, 0, ptr::null()) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
                return Err(error.into());
            }
        }
        handle.wait_for(SERVICE_RUNNING, SERVICE_STOPPED)
    }

    /// Stop the exact recorded service. Missing means the stop already happened.
    pub fn stop(&self) -> Result<()> {
        let manager = Handle::manager(SC_MANAGER_CONNECT)?;
        let Some(handle) = self.open(&manager, SERVICE_STOP | SERVICE_QUERY_STATUS)? else {
            return Ok(());
        };
        let mut status = SERVICE_STATUS::default();
        // SAFETY: valid SCM service handle and writable status output.
        if unsafe { ControlService(handle.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
                return Err(error.into());
            }
        }
        handle.wait_for(SERVICE_STOPPED, 0)
    }

    /// Remove only the exact stopped service. Does not touch its disks.
    pub fn delete(&self) -> Result<()> {
        let manager = Handle::manager(SC_MANAGER_CONNECT)?;
        let Some(handle) = self.open(&manager, DELETE | SERVICE_QUERY_STATUS)? else {
            return Ok(());
        };
        if handle.status()?.dwCurrentState != SERVICE_STOPPED {
            return Err(VmmError::other(
                "the My Flip service must be stopped before deletion",
            ));
        }
        // SAFETY: handle is open with delete permission.
        if unsafe { DeleteService(handle.0) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }

    fn open(&self, manager: &Handle, access: u32) -> Result<Option<Handle>> {
        let name = wide(OsStr::new(&self.name))?;
        // SAFETY: handle lives through the call and name is NUL-terminated.
        let handle =
            unsafe { OpenServiceW(manager.0, name.as_ptr(), access | SERVICE_QUERY_CONFIG) };
        let handle = match Handle::from_raw(handle) {
            Ok(handle) => handle,
            Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        let (command, account) = handle.configuration()?;
        if command != self.command || !account.eq_ignore_ascii_case(&self.account) {
            return Err(VmmError::invalid(
                "an unrelated Windows service uses the My Flip service name",
            ));
        }
        Ok(Some(handle))
    }
}

struct Handle(SC_HANDLE);

impl Handle {
    fn from_raw(raw: SC_HANDLE) -> io::Result<Self> {
        if raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw))
        }
    }

    fn manager(access: u32) -> io::Result<Self> {
        // SAFETY: both null arguments select the local active services database.
        Self::from_raw(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), access) })
    }

    fn configuration(&self) -> Result<(String, String)> {
        let mut length = 0;
        // SAFETY: query the required buffer length without writing a config.
        unsafe { QueryServiceConfigW(self.0, ptr::null_mut(), 0, &mut length) };
        if length == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut buffer = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
        let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        // SAFETY: aligned writable buffer of at least length bytes and a valid service handle.
        if unsafe { QueryServiceConfigW(self.0, config, length, &mut length) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: SCM fills the structure and returns its strings within the live buffer.
        let config = unsafe { &*config };
        Ok((
            wide_text(config.lpBinaryPathName),
            wide_text(config.lpServiceStartName),
        ))
    }

    fn status(&self) -> Result<SERVICE_STATUS_PROCESS> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut length = 0;
        // SAFETY: the status structure has the layout requested by SC_STATUS_PROCESS_INFO.
        if unsafe {
            QueryServiceStatusEx(
                self.0,
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut length,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(status)
    }

    fn wait_for(&self, wanted: u32, fail: u32) -> Result<()> {
        let deadline = Instant::now() + WAIT;
        loop {
            let status = self.status()?;
            if status.dwCurrentState == wanted {
                return Ok(());
            }
            if status.dwCurrentState == fail {
                return Err(VmmError::other(format!(
                    "the My Flip service exited before it was ready (Windows error {})",
                    status.dwWin32ExitCode
                )));
            }
            if Instant::now() >= deadline {
                return Err(VmmError::other(
                    "the My Flip service did not change state in time",
                ));
            }
            std::thread::sleep(INTERVAL);
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns an SCM handle.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn wide_text(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    // SAFETY: caller obtained a pointer to a NUL-terminated SCM string in its own buffer.
    unsafe {
        let mut len = 0;
        while *pointer.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(pointer, len))
    }
}

type Serve = Box<dyn FnOnce(&Ready, watch::Receiver<bool>) -> Result<()> + Send>;
static LAUNCH: Mutex<Option<(Vec<u16>, Serve)>> = Mutex::new(None);
static STOP: Mutex<Option<watch::Sender<bool>>> = Mutex::new(None);

/// Enter the SCM dispatcher. The callback runs on the service's own thread
/// and reports readiness after binding the daemon and writing discovery.
pub fn dispatch(
    name: &str,
    serve: impl FnOnce(&Ready, watch::Receiver<bool>) -> Result<()> + Send + 'static,
) -> Result<()> {
    let mut name = wide(OsStr::new(name))?;
    *LAUNCH.lock().unwrap_or_else(|p| p.into_inner()) = Some((name.clone(), Box::new(serve)));
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table and service name remain live until the dispatcher exits.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        let e = io::Error::last_os_error();
        LAUNCH.lock().unwrap_or_else(|p| p.into_inner()).take();
        if e.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT as i32) {
            return Err(VmmError::invalid(
                "start the My Flip service through Windows Service Control Manager",
            ));
        }
        return Err(e.into());
    }
    Ok(())
}

/// Service state reporting for the callback.
pub struct Ready(SERVICE_STATUS_HANDLE);

impl Ready {
    pub fn running(&self) -> Result<()> {
        self.status(
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            0,
        )
    }

    pub fn stopping(&self) -> Result<()> {
        self.status(SERVICE_STOP_PENDING, 0, 0)
    }

    fn status(&self, state: u32, controls: u32, error: u32) -> Result<()> {
        let pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: if error == 0 {
                0
            } else {
                ERROR_SERVICE_SPECIFIC_ERROR
            },
            dwServiceSpecificExitCode: error,
            dwCheckPoint: u32::from(pending),
            dwWaitHint: if pending { 30_000 } else { 0 },
        };
        // SAFETY: handle was registered by the SCM and points to this service's status.
        if unsafe { SetServiceStatus(self.0, &status) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let Some((name, serve)) = LAUNCH.lock().unwrap_or_else(|p| p.into_inner()).take() else {
        return;
    };
    let (sender, receiver) = watch::channel(false);
    *STOP.lock().unwrap_or_else(|p| p.into_inner()) = Some(sender);
    // SAFETY: the name is NUL-terminated and the callback uses process-owned state.
    let status =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), ptr::null()) };
    if status.is_null() {
        STOP.lock().unwrap_or_else(|p| p.into_inner()).take();
        return;
    }
    let ready = Ready(status);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ready.status(SERVICE_START_PENDING, 0, 0)?;
        serve(&ready, receiver)
    }));
    let error = u32::from(!matches!(result, Ok(Ok(()))));
    if let Ok(Err(e)) = result {
        tracing::error!(error = %e, "My Flip service stopped");
    }
    let _ = ready.status(SERVICE_STOPPED, 0, error);
    STOP.lock().unwrap_or_else(|p| p.into_inner()).take();
}

unsafe extern "system" fn control(command: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match command {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(sender) = STOP.lock().unwrap_or_else(|p| p.into_inner()).as_ref() {
                sender.send_replace(true);
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}
