//! Windows Host Compute Service lifecycle for a Linux VM with private disks.

use std::collections::BTreeMap;
use std::ffi::{CStr, c_void};
use std::net::Ipv4Addr;
use std::os::windows::ffi::OsStrExt as _;
use std::path::Path;
use std::ptr::{self, NonNull};
use std::sync::Arc;
use std::time::Duration;

use cua_microvm_init::{BootConfig, Request};
use serde_json::{Value, json};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE, LocalFree};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};

use crate::{Result, VmmError};

use super::agent::Agent;

mod disk;
pub use disk::raw_to_vhdx;
pub mod platform;
mod release;
pub use release::GuestAssets;
mod runtime;
pub use runtime::HcsRuntime;
pub mod security;
pub mod service;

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

// The module reference is process-wide. No caller can unload it while a
// ComputeCore or a System holds its reference.
unsafe impl Send for Library {}
unsafe impl Sync for Library {}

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
    fn create(
        self: &Arc<Self>,
        id: &str,
        configuration: Value,
        timeout: Duration,
    ) -> Result<System> {
        let id = wide(id.as_ref())?;
        let configuration = wide(configuration.to_string().as_ref())?;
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
        let system = NonNull::new(system).map(|handle| System {
            handle,
            core: self.clone(),
        });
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
struct System {
    handle: NonNull<c_void>,
    core: Arc<ComputeCore>,
}

// HCS system handles belong to the process. The owning handle can move
// between threads, and the module stays loaded throughout its lifetime.
unsafe impl Send for System {}

impl System {
    /// The running VM's GUID (the Hyper-V socket destination, not the HCS name).
    fn runtime_id(&self, timeout: Duration) -> Result<String> {
        self.properties(timeout)?["RuntimeId"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| VmmError::other("HCS did not return the VM RuntimeId"))
    }

    fn properties(&self, timeout: Duration) -> Result<Value> {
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
        Ok(serde_json::from_str(&doc.text())?)
    }

    fn start(&self, timeout: Duration) -> Result<()> {
        self.run(self.core.start, "HcsStartComputeSystem", timeout)
    }

    fn shutdown(&self, timeout: Duration) -> Result<()> {
        self.run(self.core.shutdown, "HcsShutDownComputeSystem", timeout)
    }

    fn terminate(&self, timeout: Duration) -> Result<()> {
        self.run(self.core.terminate, "HcsTerminateComputeSystem", timeout)
    }

    fn is_stopped(&self, timeout: Duration) -> Result<bool> {
        Ok(self.properties(timeout)?["State"].as_str() == Some("Stopped"))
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

/// One running HCS guest. Losing this handle ends the compute system, but
/// the disks belong to the provider and remain available for its next boot.
pub struct RunningGuest {
    system: System,
    agent: Agent,
    forwards: BTreeMap<u16, PortForward>,
}

struct PortForward {
    host_port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for PortForward {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RunningGuest {
    /// Cold boot from the provider's existing disks and send the workload
    /// to the guest init over Hyper-V sockets.
    pub async fn start(
        id: &str,
        guest: &Guest<'_>,
        boot: BootConfig,
        timeout: Duration,
    ) -> Result<Self> {
        let config = guest.configuration()?;
        let id = id.to_owned();
        let (system, runtime_id) = tokio::task::spawn_blocking(move || -> Result<_> {
            let hcs = Arc::new(ComputeCore::load()?);
            let system = hcs.create(&id, config, timeout)?;
            system.start(timeout)?;
            let runtime_id = system.runtime_id(timeout)?;
            Ok((system, runtime_id))
        })
        .await
        .map_err(|e| VmmError::other(e.to_string()))??;
        let agent = Agent::hyperv(runtime_id);
        agent.wait(timeout, || true).await?;
        agent.request(&Request::Boot(boot), timeout).await?;
        Ok(Self {
            system,
            agent,
            forwards: BTreeMap::new(),
        })
    }

    pub fn agent(&self) -> &Agent {
        &self.agent
    }

    /// Publish a requested guest port on an ephemeral host loopback port.
    pub async fn publish(&mut self, guest_port: u16) -> Result<u16> {
        if let Some(forward) = self.forwards.get(&guest_port) {
            return Ok(forward.host_port);
        }
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let host_port = listener.local_addr()?.port();
        let agent = self.agent.clone();
        let task = tokio::spawn(async move {
            let mut active = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    connection = listener.accept(), if active.len() < 128 => {
                        let Ok((tcp, _)) = connection else { return };
                        let agent = agent.clone();
                        active.spawn(async move { agent.forward(guest_port, tcp).await });
                    }
                    _ = active.join_next(), if !active.is_empty() => {}
                }
            }
        });
        self.forwards
            .insert(guest_port, PortForward { host_port, task });
        Ok(host_port)
    }

    /// Give the workload time to stop and the filesystem time to sync before
    /// closing the controlling handle. Fall back to HCS if init has exited.
    pub async fn stop(mut self) -> Result<()> {
        self.forwards.clear();
        let timeout = Duration::from_secs(15);
        let graceful = self
            .agent
            .request(
                &Request::Shutdown { grace_secs: 10 },
                Duration::from_secs(3),
            )
            .await
            .is_ok();
        tokio::task::spawn_blocking(move || {
            let system = self.system;
            if graceful {
                let deadline = std::time::Instant::now() + timeout;
                while std::time::Instant::now() < deadline {
                    if system.is_stopped(Duration::from_secs(2)).unwrap_or(false) {
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
            }
            system
                .shutdown(timeout)
                .or_else(|_| system.terminate(timeout))
        })
        .await
        .map_err(|e| VmmError::other(e.to_string()))?
    }
}

impl Drop for System {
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
    use crate::exec::{ExecRequest, GuestExec};
    use crate::microvm::agent::VsockExec;
    use crate::microvm::rootfs::{SCRATCH_TEMPLATE, expand_template};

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

    #[tokio::test]
    #[ignore = "requires an elevated Windows Hyper-V guest and native HCS boot assets"]
    async fn the_guest_agent_and_writable_disk_survive_a_second_boot() {
        let assets = std::env::var_os("CUA_TEST_HCS_ASSETS")
            .map(std::path::PathBuf::from)
            .expect("CUA_TEST_HCS_ASSETS must point to kernel, initrd.cpio and base.squashfs");
        let sid = std::env::var("CUA_TEST_HCS_SID").expect("the SID of this test account");
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("scratch.ext4");
        let base = dir.path().join("base.vhdx");
        let disk = dir.path().join("space.vhdx");
        raw_to_vhdx(&assets.join("base.squashfs"), &base).unwrap();
        expand_template(SCRATCH_TEMPLATE, &raw, 1 << 30).unwrap();
        raw_to_vhdx(&raw, &disk).unwrap();
        let guest = Guest {
            kernel: &assets.join("kernel"),
            initrd: &assets.join("initrd.cpio"),
            base: &base,
            writable: &disk,
            service_sid: &sid,
            memory_mb: 512,
            cpus: 2,
        };
        let id = format!(
            "cua-hcs-test-{}-{}",
            std::process::id(),
            dir.path().file_name().unwrap().to_string_lossy()
        );
        let limit = Duration::from_secs(60);
        let start = || {
            RunningGuest::start(
                &id,
                &guest,
                BootConfig {
                    argv: vec!["/bin/sleep".into(), "600".into()],
                    ..BootConfig::default()
                },
                limit,
            )
        };
        let mut vm = start().await.unwrap();
        let executor = VsockExec {
            agent: vm.agent().clone(),
        };
        executor
            .exec(ExecRequest::sh(
                "printf %s owner-data >/owner-data && /bin/busybox httpd -p 127.0.0.1:8080 -h /",
            ))
            .await
            .unwrap()
            .check("write data in the guest")
            .unwrap();
        let port = vm.publish(8080).await.unwrap();
        assert_eq!(vm.publish(8080).await.unwrap(), port);
        let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        client
            .write_all(b"GET /owner-data HTTP/1.0\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(limit, client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.ends_with(b"owner-data"));
        vm.stop().await.unwrap();

        let vm = start().await.unwrap();
        let executor = VsockExec {
            agent: vm.agent().clone(),
        };
        let data = executor
            .exec(ExecRequest::sh("cat /owner-data"))
            .await
            .unwrap()
            .check("read data after the guest restarts")
            .unwrap();
        vm.stop().await.unwrap();
        assert_eq!(data.stdout, b"owner-data");
    }
}
