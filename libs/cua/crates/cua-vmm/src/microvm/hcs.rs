//! Windows Host Compute Service lifecycle for a Linux VM with private disks.

use std::ffi::{CStr, c_void};
use std::os::windows::ffi::OsStrExt as _;
use std::path::Path;
use std::ptr::{self, NonNull};
use std::time::Duration;

use serde_json::{Value, json};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE, LocalFree};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};

use crate::{Result, VmmError};

mod disk;
pub use disk::raw_to_vhdx;
pub mod platform;

type Handle = *mut c_void;
type OperationCallback = Option<unsafe extern "system" fn(Handle, *mut c_void)>;
type CreateOperation = unsafe extern "system" fn(*mut c_void, OperationCallback) -> Handle;
type CloseHandle = unsafe extern "system" fn(Handle);
type WaitOperation = unsafe extern "system" fn(Handle, u32, *mut *mut u16) -> i32;
type GetServiceProperties = unsafe extern "system" fn(*const u16, *mut *mut u16) -> i32;
type CreateSystem =
    unsafe extern "system" fn(*const u16, *const u16, Handle, *const c_void, *mut Handle) -> i32;
type ChangeSystem = unsafe extern "system" fn(Handle, Handle, *const u16) -> i32;

/// The input to a cold boot. The service supplies only regular files from
/// its own storage, and keeps the writable VHDX across VM instances.
pub struct Guest<'a> {
    pub kernel: &'a Path,
    pub initrd: &'a Path,
    pub base: &'a Path,
    pub writable: &'a Path,
    pub service_sid: &'a str,
    pub memory_mb: u64,
    pub cpus: u32,
}

impl Guest<'_> {
    fn configuration(&self) -> Result<Value> {
        for path in [self.kernel, self.initrd, self.base, self.writable] {
            if !path.is_absolute() || !path.is_file() || path.to_str().is_none() {
                return Err(VmmError::invalid(format!(
                    "Hyper-V needs an absolute, regular UTF-8 asset path: {}",
                    path.display()
                )));
            }
        }
        if self.base == self.writable || self.cpus == 0 || self.memory_mb == 0 {
            return Err(VmmError::invalid(
                "Hyper-V requires separate base and writable disks, CPUs and memory",
            ));
        }
        let sid = self.service_sid.strip_prefix("S-1-");
        if !sid.is_some_and(|sid| {
            sid.split('-')
                .all(|part| !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit()))
        }) {
            return Err(VmmError::invalid(
                "Hyper-V requires a numeric Windows service SID",
            ));
        }
        let access = format!("D:P(A;;FA;;;SY)(A;;FA;;;{})", self.service_sid);
        Ok(json!({
            "Owner": "flip-space",
            "SchemaVersion": {"Major": 2, "Minor": 3},
            "ShouldTerminateOnLastHandleClosed": true,
            "VirtualMachine": {
                "StopOnReset": true,
                "Chipset": {
                    "UseUtc": true,
                    "LinuxKernelDirect": {
                        "KernelFilePath": self.kernel,
                        "InitRdPath": self.initrd,
                        "KernelCmdLine": format!("console=hvc0 {}", cua_microvm_init::HCS_SCSI_LAYOUT),
                    }
                },
                "ComputeTopology": {
                    "Memory": {"SizeInMB": self.memory_mb, "AllowOvercommit": true},
                    "Processor": {"Count": self.cpus}
                },
                "Devices": {
                    "Scsi": {"0": {"Attachments": {
                        "0": {"Type": "VirtualDisk", "Path": self.base, "ReadOnly": true},
                        "1": {"Type": "VirtualDisk", "Path": self.writable, "ReadOnly": false}
                    }}},
                    "HvSocket": {"HvSocketConfig": {
                        "DefaultBindSecurityDescriptor": access,
                        "DefaultConnectSecurityDescriptor": access
                    }}
                }
            }
        }))
    }
}

struct Library(HMODULE);

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: this owns the reference acquired by LoadLibraryExW.
        if !self.0.is_null() {
            unsafe { FreeLibrary(self.0) };
        }
    }
}

/// The HCS library shipped with Windows. Loading only from System32 keeps
/// the owner-controlled release directory out of the DLL search path.
pub struct ComputeCore {
    _library: Library,
    create_operation: CreateOperation,
    close_operation: CloseHandle,
    wait: WaitOperation,
    properties: GetServiceProperties,
    create: CreateSystem,
    close_system: CloseHandle,
    start: ChangeSystem,
    system_properties: ChangeSystem,
    shutdown: ChangeSystem,
    terminate: ChangeSystem,
}

impl ComputeCore {
    pub fn load() -> Result<Self> {
        let dll = wide("computecore.dll".as_ref())?;
        // SAFETY: NUL-terminated DLL name and an explicit system-only search path.
        let library = Library(unsafe {
            LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
        });
        if library.0.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let get = |name: &CStr| {
            // SAFETY: the library stays loaded for the entire lifetime of the function pointers.
            unsafe { GetProcAddress(library.0, name.as_ptr().cast()) }
                .ok_or_else(|| VmmError::other(format!("Windows ComputeCore is missing {name:?}")))
        };
        // SAFETY: each named export's signature is defined in ComputeCore.h.
        let core = unsafe {
            Self {
                create_operation: std::mem::transmute::<_, CreateOperation>(get(
                    c"HcsCreateOperation",
                )?),
                close_operation: std::mem::transmute::<_, CloseHandle>(get(c"HcsCloseOperation")?),
                wait: std::mem::transmute::<_, WaitOperation>(get(c"HcsWaitForOperationResult")?),
                properties: std::mem::transmute::<_, GetServiceProperties>(get(
                    c"HcsGetServiceProperties",
                )?),
                create: std::mem::transmute::<_, CreateSystem>(get(c"HcsCreateComputeSystem")?),
                close_system: std::mem::transmute::<_, CloseHandle>(get(c"HcsCloseComputeSystem")?),
                start: std::mem::transmute::<_, ChangeSystem>(get(c"HcsStartComputeSystem")?),
                system_properties: std::mem::transmute::<_, ChangeSystem>(get(
                    c"HcsGetComputeSystemProperties",
                )?),
                shutdown: std::mem::transmute::<_, ChangeSystem>(get(c"HcsShutDownComputeSystem")?),
                terminate: std::mem::transmute::<_, ChangeSystem>(get(
                    c"HcsTerminateComputeSystem",
                )?),
                _library: library,
            }
        };
        Ok(core)
    }

    /// Read the HCS schema versions without changing the machine or any VM.
    pub fn basic_properties(&self) -> Result<Value> {
        let query = wide(r#"{"PropertyTypes":["Basic"]}"#.as_ref())?;
        let mut result = ptr::null_mut();
        // SAFETY: valid UTF-16 string and writable pointer; HCS owns the returned string.
        let status = unsafe { (self.properties)(query.as_ptr(), &mut result) };
        let document = Document(result);
        document.check("HcsGetServiceProperties", status)?;
        Ok(serde_json::from_str(&document.text())?)
    }

    /// Create a system and keep its controlling handle. If the create
    /// fails or the process exits, closing the last handle ends the VM.
    pub fn create(&self, id: &str, guest: &Guest<'_>, timeout: Duration) -> Result<System<'_>> {
        let id = wide(id.as_ref())?;
        let configuration = wide(guest.configuration()?.to_string().as_ref())?;
        let operation = self.operation()?;
        let mut system = ptr::null_mut();
        // SAFETY: strings and operation are live, and the out pointer points to writable storage.
        let status = unsafe {
            (self.create)(
                id.as_ptr(),
                configuration.as_ptr(),
                operation.handle.as_ptr(),
                ptr::null(),
                &mut system,
            )
        };
        let system = NonNull::new(system).map(|handle| System { handle, core: self });
        Document(ptr::null_mut()).check("HcsCreateComputeSystem", status)?;
        operation.wait("HcsCreateComputeSystem", timeout)?;
        system.ok_or_else(|| VmmError::other("Windows returned no HCS compute-system handle"))
    }

    fn operation(&self) -> Result<Operation<'_>> {
        // SAFETY: a null context and absent callback make a synchronous-wait operation.
        let handle = unsafe { (self.create_operation)(ptr::null_mut(), None) };
        let handle = NonNull::new(handle)
            .ok_or_else(|| VmmError::other("Windows could not allocate an HCS operation"))?;
        Ok(Operation { handle, core: self })
    }
}

/// A compute system handle that keeps one VM alive.
pub struct System<'a> {
    handle: NonNull<c_void>,
    core: &'a ComputeCore,
}

impl System<'_> {
    /// The running VM's GUID (the Hyper-V socket destination, not the HCS name).
    pub fn runtime_id(&self, timeout: Duration) -> Result<String> {
        let operation = self.core.operation()?;
        // SAFETY: both handles are live. A null query asks for the basic properties.
        let status = unsafe {
            (self.core.system_properties)(
                self.handle.as_ptr(),
                operation.handle.as_ptr(),
                ptr::null(),
            )
        };
        let name = "HcsGetComputeSystemProperties";
        Document(ptr::null_mut()).check(name, status)?;
        let doc = operation.document(name, timeout)?;
        let properties: Value = serde_json::from_str(&doc.text())?;
        properties["RuntimeId"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| VmmError::other("HCS did not return the VM RuntimeId"))
    }

    pub fn start(&self, timeout: Duration) -> Result<()> {
        self.run(self.core.start, "HcsStartComputeSystem", timeout)
    }

    pub fn shutdown(&self, timeout: Duration) -> Result<()> {
        self.run(self.core.shutdown, "HcsShutDownComputeSystem", timeout)
    }

    pub fn terminate(&self, timeout: Duration) -> Result<()> {
        self.run(self.core.terminate, "HcsTerminateComputeSystem", timeout)
    }

    fn run(&self, action: ChangeSystem, name: &str, timeout: Duration) -> Result<()> {
        let operation = self.core.operation()?;
        // SAFETY: both handles are live, with the reserved options pointer null.
        let status =
            unsafe { action(self.handle.as_ptr(), operation.handle.as_ptr(), ptr::null()) };
        Document(ptr::null_mut()).check(name, status)?;
        operation.wait(name, timeout)
    }
}

impl Drop for System<'_> {
    fn drop(&mut self) {
        // SAFETY: this is the owning handle from HcsCreateComputeSystem.
        unsafe { (self.core.close_system)(self.handle.as_ptr()) };
    }
}

struct Operation<'a> {
    handle: NonNull<c_void>,
    core: &'a ComputeCore,
}

impl Operation<'_> {
    fn wait(&self, name: &str, timeout: Duration) -> Result<()> {
        self.document(name, timeout).map(|_| ())
    }

    fn document(&self, name: &str, timeout: Duration) -> Result<Document> {
        // Reserve MAX for the Win32 INFINITE sentinel.
        let ms = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        let mut output = ptr::null_mut();
        // SAFETY: the operation and the output pointer remain valid for the call.
        let status = unsafe { (self.core.wait)(self.handle.as_ptr(), ms, &mut output) };
        let document = Document(output);
        document.check(name, status)?;
        Ok(document)
    }
}

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        // SAFETY: this owns the handle from HcsCreateOperation.
        unsafe { (self.core.close_operation)(self.handle.as_ptr()) };
    }
}

struct Document(*mut u16);

impl Document {
    fn text(&self) -> String {
        if self.0.is_null() {
            return String::new();
        }
        // SAFETY: HCS returns a NUL-terminated wide string, owned by this wrapper.
        unsafe {
            let mut len = 0;
            while *self.0.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(self.0, len))
        }
    }

    fn check(&self, name: &str, status: i32) -> Result<()> {
        if status >= 0 {
            Ok(())
        } else {
            Err(VmmError::other(format!(
                "{name} failed (HRESULT 0x{:08x}): {}",
                status as u32,
                self.text()
            )))
        }
    }
}

impl Drop for Document {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: HCS allocated this string and transfers LocalFree ownership to the caller.
            unsafe { LocalFree(self.0.cast()) };
        }
    }
}

fn wide(text: &std::ffi::OsStr) -> Result<Vec<u16>> {
    let mut text: Vec<_> = text.encode_wide().collect();
    if text.contains(&0) {
        return Err(VmmError::invalid(
            "HCS does not support embedded NUL characters",
        ));
    }
    text.push(0);
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_only_attaches_the_two_private_scsi_disks() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = dir.path().join("kernel");
        let initrd = dir.path().join("initrd.cpio");
        let base = dir.path().join("base.vhdx");
        let writable = dir.path().join("space.vhdx");
        for path in [&kernel, &initrd, &base, &writable] {
            std::fs::write(path, b"fixture").unwrap();
        }
        let guest = Guest {
            kernel: &kernel,
            initrd: &initrd,
            base: &base,
            writable: &writable,
            service_sid: "S-1-5-80-42",
            memory_mb: 1024,
            cpus: 2,
        };
        let config = guest.configuration().unwrap();
        let vm = &config["VirtualMachine"];
        let devices = &vm["Devices"];
        assert_eq!(config["ShouldTerminateOnLastHandleClosed"], true);
        assert_eq!(devices.as_object().unwrap().len(), 2);
        assert_eq!(devices["Scsi"]["0"]["Attachments"]["0"]["ReadOnly"], true);
        assert_eq!(devices["Scsi"]["0"]["Attachments"]["1"]["ReadOnly"], false);
        assert_eq!(
            devices["HvSocket"]["HvSocketConfig"]["DefaultConnectSecurityDescriptor"],
            "D:P(A;;FA;;;SY)(A;;FA;;;S-1-5-80-42)"
        );
        assert_eq!(
            vm["Chipset"]["LinuxKernelDirect"]["KernelCmdLine"],
            "console=hvc0 cua.block=scsi"
        );
    }
}
