//! Passive GPU inventory. The only native getters run in the fixed early CPU
//! helper entry, never in the driver or during ordinary CPU-provider startup.
//! Runtime support, measured API features and rendered results remain separate.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

pub const HELPER_ARGUMENT: &str = "--myflip-passive-gpu-inventory-json";

/// Fixed CLI lookup environment. Its packaged QEMU closure uses relative
/// ELF/Mach-O rpaths; it needs no inherited preload, library or vendor override.
/// The ordinary bundled Lume is staged in this same private CUA_HOME.
pub(crate) fn runtime_environment(
    command: &mut Command,
    cli: &Path,
    home: &Path,
) -> std::io::Result<()> {
    let runtime = cli
        .parent()
        .filter(|p| p.is_absolute())
        .ok_or_else(|| std::io::Error::other("packaged runtime directory unavailable"))?;
    if !home.is_absolute() {
        return Err(std::io::Error::other("private runtime home unavailable"));
    }
    let mut paths = vec![runtime.join("qemu/bin"), runtime.to_owned()];
    command.env_clear();
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| std::io::Error::other("Windows OS loader directory unavailable"))?;
        paths.push(root.join("System32"));
        paths.push(root.clone());
        command
            .env("SystemRoot", root)
            .env("USERPROFILE", home)
            .env("LOCALAPPDATA", home.join("cache/localappdata"))
            .env("APPDATA", home.join("cache/appdata"))
            .env("TEMP", home.join("cache"))
            .env("TMP", home.join("cache"));
    }
    #[cfg(unix)]
    paths.extend(["/usr/bin", "/bin", "/usr/sbin", "/sbin"].map(PathBuf::from));
    command
        .env(
            "PATH",
            std::env::join_paths(paths).map_err(std::io::Error::other)?,
        )
        .env("HOME", home)
        .env("CUA_HOME", home)
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("TMPDIR", home.join("cache"))
        .env("DO_NOT_TRACK", "1")
        .env("CUA_TELEMETRY", "0")
        .env("CUA_HOST_ACCELERATOR_PROBE", "0")
        .env("CUA_POOL_WARM", "0")
        .env("CUA_QEMU_WARM", "0")
        .env("CUA_SPACES_WARM", "0")
        .env("CUA_CHANNEL", "local")
        .env("CUA_ENV", "prod")
        .env("CUA_RUNTIME_LUME", "builtin")
        .env("LUME_HOME", home.join("vmm/lume/guests"))
        .env("LUME_TELEMETRY_ENABLED", "false")
        .env("DOCKER_CONFIG", home.join("registry-auth"))
        .env("CUA_REGISTRY_CRED_HELPERS", "0")
        .env("CUA_REGISTRY_AWS_CLI", "0");
    Ok(())
}

/// Existing operator deadline, shared with the fixed runtime-options command.
/// There is no adapter, batch or string truncation ceiling.
pub fn deadline() -> Duration {
    Duration::from_secs(
        std::env::var("FLIP_GPU_PROBE_TIMEOUT_SECONDS")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|n| *n > 0)
            .unwrap_or(30),
    )
}

pub fn unknown(reason: &str) -> Value {
    json!({"schema_version":1,"status":"unknown","source":"passive_os_metadata",
        "inventory_scope":"unknown","complete":false,"adapters":[],"reason":reason,
        "native_api_features":{"status":"unmeasured","opengl":null,"vulkan":null,
            "metal":null,"direct3d":null},"render_verified":false})
}

fn inventory(source: &str, scope: &str, adapters: Vec<Value>, issues: Vec<String>) -> Value {
    let mut value = unknown("Cached metadata does not measure native API features or rendering.");
    value["source"] = json!(source);
    value["inventory_scope"] = json!(scope);
    value["status"] = json!(if adapters.is_empty() {
        "unknown"
    } else {
        "partial"
    });
    value["adapters"] = json!(adapters);
    value["issues"] = json!(issues);
    value
}

/// Called before build-info, CLI parsing, SDK, graphics, listeners or driver init.
/// No caller-controlled paths, programs or extra arguments are accepted.
pub fn early_entry() -> Option<i32> {
    let args: Vec<_> = std::env::args_os().collect();
    match helper_mode(&args)? {
        0 => {}
        code => return Some(code),
    }
    let report = collect();
    use std::io::Write as _;
    Some(
        match serde_json::to_writer(std::io::stdout().lock(), &report)
            .and_then(|_| std::io::stdout().flush().map_err(serde_json::Error::io))
        {
            Ok(()) => 0,
            Err(_) => 1,
        },
    )
}

fn helper_mode(args: &[std::ffi::OsString]) -> Option<i32> {
    if args.get(1).is_none_or(|s| s != HELPER_ARGUMENT) {
        None
    } else {
        Some(if args.len() == 2 { 0 } else { 2 })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Running,
    Uncertain,
    Reaped,
}

struct Job {
    cancel: CancellationToken,
    phase: watch::Sender<Phase>,
    result: Mutex<Option<Result<Value, String>>>,
    #[cfg(test)]
    reap_gate: Option<Arc<tokio::sync::Notify>>,
}

#[derive(Default)]
struct State {
    closing: bool,
    active: Option<Arc<Job>>,
}

/// Per-server held-child custody. A worker owns the actual Child even after a
/// request is cancelled. Uncertain reaping retains that worker/slot and files;
/// it cannot authorize shutdown, replacement or a successful maintenance ACK.
#[derive(Default)]
pub struct Custody {
    state: Mutex<State>,
    #[cfg(test)]
    reap_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
}

struct CancelOnDrop(Arc<Job>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel.cancel();
    }
}

impl Custody {
    pub async fn probe(&self, home: &Path, remaining: Duration) -> Result<Value, String> {
        let executable =
            std::env::current_exe().map_err(|_| "metadata helper identity unavailable")?;
        let mut command = Command::new(executable);
        command.arg(HELPER_ARGUMENT).env_clear();
        // Windows needs its OS loader location; credentials, vendor-selection
        // overrides, preload variables and user PATH never enter this helper.
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        command
            .env("CUA_HOST_ACCELERATOR_PROBE", "0")
            .env("CUA_SPACES_WARM", "0")
            .env("CUA_TELEMETRY", "0")
            .env("DO_NOT_TRACK", "1")
            .stdin(Stdio::null());
        #[cfg(unix)]
        command.process_group(0);
        self.run(command, home, remaining, CaptureKind::Inventory)
            .await
    }

    /// HostTools alone supplies the fixed CPU-only runtime-options command.
    pub(crate) async fn runtime_options(
        &self,
        command: Command,
        home: &Path,
        remaining: Duration,
    ) -> Result<Value, String> {
        self.run(command, home, remaining, CaptureKind::RuntimeOptions)
            .await
    }

    async fn run(
        &self,
        mut command: Command,
        home: &Path,
        bound: Duration,
        kind: CaptureKind,
    ) -> Result<Value, String> {
        if bound.is_zero() {
            return Err("GPU discovery deadline elapsed".into());
        }
        // Serialize admission and spawn with shutdown; no child can appear
        // between an empty-custody check and an acknowledged driver shutdown.
        let job = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| "metadata custody unavailable")?;
            if state.closing {
                return Err("metadata helper is shutting down".into());
            }
            if state
                .active
                .as_ref()
                .is_some_and(|j| *j.phase.borrow() != Phase::Reaped)
            {
                return Err("metadata helper cleanup is pending".into());
            }
            let capture =
                Capture::create(home).map_err(|_| "private metadata capture unavailable")?;
            command
                .stdout(Stdio::from(
                    capture
                        .stdout
                        .try_clone()
                        .map_err(|_| "metadata stdout unavailable")?,
                ))
                .stderr(Stdio::from(
                    capture
                        .stderr
                        .try_clone()
                        .map_err(|_| "metadata stderr unavailable")?,
                ));
            // No kill_on_drop shortcut: the worker retains custody through wait.
            let child = command
                .spawn()
                .map_err(|_| "metadata helper could not start")?;
            let (phase, _) = watch::channel(Phase::Running);
            let job = Arc::new(Job {
                cancel: CancellationToken::new(),
                phase,
                result: Mutex::new(None),
                #[cfg(test)]
                reap_gate: self.reap_gate.lock().unwrap().clone(),
            });
            state.active = Some(job.clone());
            tokio::spawn(reap(child, capture, job.clone(), bound, kind));
            job
        };
        let _cancel = CancelOnDrop(job.clone());
        let mut phase = job.phase.subscribe();
        let wait = async {
            while *phase.borrow_and_update() == Phase::Running {
                phase
                    .changed()
                    .await
                    .map_err(|_| "metadata custody worker unavailable")?;
            }
            if *phase.borrow() != Phase::Reaped {
                return Err("metadata helper cleanup is pending".to_string());
            }
            job.result
                .lock()
                .map_err(|_| "metadata result unavailable")?
                .clone()
                .unwrap_or_else(|| Err("metadata result unavailable".into()))
        };
        tokio::time::timeout(bound, wait)
            .await
            .map_err(|_| "metadata helper timed out".to_string())?
    }

    /// The authenticated shutdown RPC MUST await this before returning success
    /// or cancelling the driver. It never executes a native getter itself.
    pub async fn shutdown(&self) -> Result<(), String> {
        self.settle(deadline()).await
    }

    /// A shutdown token can also come from a local signal. Keep the driver
    /// and real child custody alive if a prior bounded reap was uncertain.
    /// This waits asynchronously for child exit, not inside a native getter.
    pub async fn drain_before_exit(&self) {
        let active = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.closing = true;
            state.active.clone()
        };
        if let Some(job) = active {
            job.cancel.cancel();
            let mut phase = job.phase.subscribe();
            loop {
                if *phase.borrow_and_update() == Phase::Reaped {
                    return;
                }
                if phase.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        }
    }

    async fn settle(&self, bound: Duration) -> Result<(), String> {
        let active = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| "metadata custody unavailable")?;
            state.closing = true;
            state.active.clone()
        };
        let Some(job) = active else {
            return Ok(());
        };
        job.cancel.cancel();
        let mut phase = job.phase.subscribe();
        let wait = async {
            loop {
                let value = *phase.borrow_and_update();
                match value {
                    Phase::Reaped => return Ok(()),
                    Phase::Uncertain => {
                        return Err(
                            "metadata child exit is unconfirmed; files retained".to_string()
                        );
                    }
                    Phase::Running => {}
                }
                phase
                    .changed()
                    .await
                    .map_err(|_| "metadata custody worker unavailable".to_string())?;
            }
        };
        tokio::time::timeout(bound, wait)
            .await
            .map_err(|_| "metadata child exit is unconfirmed; files retained".to_string())?
    }
}

#[derive(Clone, Copy)]
enum CaptureKind {
    RuntimeOptions,
    Inventory,
}
struct Capture {
    id: String,
    stdout: File,
    stderr: File,
}
impl Capture {
    fn create(home: &Path) -> std::io::Result<Self> {
        let host = home.join("host");
        crate::myflip_vm_access::validate_private_directory(&host)
            .map_err(std::io::Error::other)?;
        let id = uuid::Uuid::new_v4().to_string();
        let directory = host.join(format!("gpu-metadata-{id}"));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt as _;
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = std::fs::DirBuilder::new();
        builder.create(&directory)?;
        crate::myflip_vm_access::validate_private_directory(&directory)
            .map_err(std::io::Error::other)?;
        let open = |name| {
            let mut options = OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            options.open(directory.join(name))
        };
        Ok(Self {
            id,
            stdout: open("stdout.json")?,
            stderr: open("stderr")?,
        })
    }
    fn finish(mut self, success: bool, kind: CaptureKind) -> Result<Value, String> {
        self.stdout
            .sync_all()
            .map_err(|_| "metadata capture could not sync")?;
        self.stderr
            .sync_all()
            .map_err(|_| "metadata capture could not sync")?;
        use std::io::{Read as _, Seek as _, SeekFrom};
        let read = |file: &mut File| -> std::io::Result<Vec<u8>> {
            file.seek(SeekFrom::Start(0))?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            Ok(bytes)
        };
        // Read the held original handles, not a path reopened after child exit.
        let stdout = read(&mut self.stdout).map_err(|_| "metadata capture unavailable")?;
        let stderr = read(&mut self.stderr).map_err(|_| "metadata capture unavailable")?;
        if matches!(kind, CaptureKind::RuntimeOptions) {
            if !success {
                return Err(
                    "the fixed local runtime-options command failed; private capture retained"
                        .into(),
                );
            }
            return serde_json::from_slice(&stdout).map_err(|_| "the fixed local runtime-options command returned invalid JSON; private capture retained".into());
        }
        let mut value: Value = if success {
            serde_json::from_slice(&stdout).unwrap_or_else(|_| {
                unknown("Invalid passive metadata JSON; full private capture retained.")
            })
        } else {
            unknown("Passive metadata helper failed; full private capture retained.")
        };
        if value.get("schema_version") != Some(&json!(1))
            || !value.get("adapters").is_some_and(Value::is_array)
            || value.get("render_verified") != Some(&Value::Bool(false))
        {
            value = unknown("Invalid passive metadata schema; full private capture retained.");
        }
        value["capture"] = json!({"id":self.id,"stdout_bytes":stdout.len(),
            "stdout_sha256":format!("{:x}",Sha256::digest(&stdout)),"stderr_bytes":stderr.len(),
            "stderr_sha256":format!("{:x}",Sha256::digest(&stderr))});
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_dispatch_accepts_only_one_exact_internal_flag() {
        let args = |s: &[&str]| {
            s.iter()
                .map(|value| std::ffi::OsString::from(*value))
                .collect::<Vec<_>>()
        };
        assert_eq!(helper_mode(&args(&["spacesd"])), None);
        assert_eq!(helper_mode(&args(&["spacesd", HELPER_ARGUMENT])), Some(0));
        assert_eq!(
            helper_mode(&args(&["spacesd", HELPER_ARGUMENT, "/caller/path"])),
            Some(2)
        );
        assert_eq!(helper_mode(&args(&["spacesd", "--caller-command"])), None);
    }

    // Re-executed test fixture, not a native collector or a GPU process.
    #[test]
    fn held_cpu_child_fixture() {
        if let Some(path) = std::env::var_os("FLIP_METADATA_ENV_REPORT") {
            let environment: std::collections::BTreeMap<_, _> = std::env::vars_os()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.to_string_lossy().into_owned(),
                    )
                })
                .collect();
            std::fs::write(path, serde_json::to_vec(&environment).unwrap()).unwrap();
            return;
        }
        if std::env::var_os("FLIP_METADATA_CPU_FIXTURE").is_none() {
            return;
        }
        println!("CPU-only held child");
        loop {
            std::thread::park();
        }
    }

    fn command() -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "myflip_gpu_inventory::tests::held_cpu_child_fixture",
                "--nocapture",
            ])
            .env("FLIP_METADATA_CPU_FIXTURE", "1")
            .stdin(Stdio::null());
        #[cfg(unix)]
        command.process_group(0);
        command
    }
    fn home() -> tempfile::TempDir {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join("host")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(
                home.path().join("host"),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        home
    }
    async fn admitted(custody: &Custody) {
        tokio::time::timeout(deadline(), async {
            loop {
                if custody.state.lock().unwrap().active.is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    async fn unrelated() -> Child {
        command()
            .kill_on_drop(true)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }
    async fn clean_cpu_child(mut child: Child) {
        child.start_kill().unwrap();
        child.wait().await.unwrap();
    }

    #[tokio::test]
    async fn fixed_cli_child_scrubs_preload_vendor_and_tokens_retaining_packaged_paths() {
        let home = home();
        let cli = home.path().join("packaged/runtime/cua");
        let report = home.path().join("environment.json");
        let mut child = command();
        let hostile = [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
            "GBM_BACKEND",
            "DRI_PRIME",
            "__NV_PRIME_RENDER_OFFLOAD",
            "__GLX_VENDOR_LIBRARY_NAME",
            "VK_ICD_FILENAMES",
            "VK_DRIVER_FILES",
            "NVIDIA_VISIBLE_DEVICES",
            "NVIDIA_DRIVER_CAPABILITIES",
            "CUDA_VISIBLE_DEVICES",
            "GITHUB_TOKEN",
            "CUA_DAEMON_TOKEN",
            "CUA_REGISTRY_USERNAME",
            "CUA_REGISTRY_PASSWORD",
            "DOCKER_AUTH_CONFIG",
            "CUA_RUNTIME_VM_PATH",
            "HTTPS_PROXY",
        ];
        for key in hostile {
            child.env(key, "hostile-fixture-value");
        }
        child.env("PATH", "hostile-helper-search-directory");
        runtime_environment(&mut child, &cli, home.path()).unwrap();
        // This CPU-only libtest entry reports env and exits, with no native getter.
        child
            .env("FLIP_METADATA_ENV_REPORT", &report)
            .kill_on_drop(true)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = child.spawn().unwrap();
        assert!(child.wait().await.unwrap().success());
        let seen: Value = serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
        for key in hostile {
            assert!(seen.get(key).is_none(), "inherited {key}");
        }
        let paths: Vec<_> = std::env::split_paths(seen["PATH"].as_str().unwrap()).collect();
        assert_eq!(paths[0], cli.parent().unwrap().join("qemu/bin"));
        assert_eq!(paths[1], cli.parent().unwrap());
        assert!(
            !paths
                .iter()
                .any(|p| p == Path::new("hostile-helper-search-directory"))
        );
        assert_eq!(seen["CUA_HOME"], home.path().to_str().unwrap());
        assert_eq!(seen["HOME"], home.path().to_str().unwrap());
        assert_eq!(
            seen["LUME_HOME"],
            home.path().join("vmm/lume/guests").to_str().unwrap()
        );
        assert_eq!(seen["CUA_HOST_ACCELERATOR_PROBE"], "0");
    }

    #[tokio::test]
    async fn cancelled_request_reaps_held_helper_and_preserves_unrelated_child_and_capture() {
        let home = home();
        let custody = Arc::new(Custody::default());
        let foreign = unrelated().await;
        let path = home.path().to_owned();
        let owned = custody.clone();
        let query = tokio::spawn(async move {
            owned
                .run(command(), &path, deadline(), CaptureKind::Inventory)
                .await
        });
        admitted(&custody).await;
        query.abort();
        let _ = query.await;
        custody.shutdown().await.unwrap();
        assert!(
            *custody
                .state
                .lock()
                .unwrap()
                .active
                .as_ref()
                .unwrap()
                .phase
                .borrow()
                == Phase::Reaped
        );
        let mut foreign = foreign;
        assert!(foreign.try_wait().unwrap().is_none());
        let paths: Vec<_> = std::fs::read_dir(home.path().join("host"))
            .unwrap()
            .collect();
        assert_eq!(paths.len(), 1);
        let capture = paths[0].as_ref().unwrap().path();
        assert!(capture.join("stdout.json").is_file());
        assert!(capture.join("stderr").is_file());
        clean_cpu_child(foreign).await;
    }

    #[tokio::test]
    async fn uncertain_shutdown_refuses_success_preserves_custody_then_confirms_actual_reap() {
        let home = home();
        let custody = Arc::new(Custody::default());
        // Test-only barrier makes a real held child's wait unavailable until
        // explicitly released; no timing assumption about SIGKILL/reap speed.
        let gate = Arc::new(tokio::sync::Notify::new());
        *custody.reap_gate.lock().unwrap() = Some(gate.clone());
        let mut foreign = unrelated().await;
        let path = home.path().to_owned();
        let owned = custody.clone();
        let query =
            tokio::spawn(async move { owned.runtime_options(command(), &path, deadline()).await });
        admitted(&custody).await;
        assert!(custody.settle(Duration::ZERO).await.is_err());
        assert!(custody.state.lock().unwrap().active.is_some());
        assert!(custody.state.lock().unwrap().closing);
        assert!(
            std::fs::read_dir(home.path().join("host"))
                .unwrap()
                .next()
                .is_some()
        );
        gate.notify_one();
        custody.shutdown().await.unwrap();
        assert!(
            *custody
                .state
                .lock()
                .unwrap()
                .active
                .as_ref()
                .unwrap()
                .phase
                .borrow()
                == Phase::Reaped
        );
        assert!(
            custody
                .run(command(), home.path(), deadline(), CaptureKind::Inventory)
                .await
                .is_err()
        );
        assert!(foreign.try_wait().unwrap().is_none());
        let _ = query.await;
        clean_cpu_child(foreign).await;
    }

    #[tokio::test]
    async fn server_exit_drain_waits_for_real_helper_exit() {
        let home = home();
        let custody = Arc::new(Custody::default());
        let path = home.path().to_owned();
        let owned = custody.clone();
        let query = tokio::spawn(async move {
            owned
                .run(command(), &path, deadline(), CaptureKind::Inventory)
                .await
        });
        admitted(&custody).await;
        tokio::time::timeout(deadline(), custody.drain_before_exit())
            .await
            .unwrap();
        assert!(
            *custody
                .state
                .lock()
                .unwrap()
                .active
                .as_ref()
                .unwrap()
                .phase
                .borrow()
                == Phase::Reaped
        );
        let _ = query.await;
    }

    #[tokio::test]
    async fn positively_empty_custody_shutdown_is_idempotent() {
        let custody = Custody::default();
        custody.shutdown().await.unwrap();
        custody.shutdown().await.unwrap();
    }

    #[test]
    fn unknown_inventory_never_asserts_zero_hardware_or_native_api_support() {
        let report = unknown("fixture denied");
        assert_eq!(report["status"], "unknown");
        assert_eq!(report["complete"], false);
        assert_eq!(report["render_verified"], false);
        assert!(report["native_api_features"]["vulkan"].is_null());
        assert!(report.get("gpu_count").is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn synthetic_drm_snapshot_deduplicates_all_nodes_and_never_reads_devices_or_probes() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let drm = root.path().join("drm");
        let pci = root.path().join("pci");
        let driver = root.path().join("driver");
        std::fs::create_dir(&drm).unwrap();
        std::fs::create_dir(&pci).unwrap();
        std::fs::create_dir(&driver).unwrap();
        std::fs::create_dir(driver.join("module")).unwrap();
        std::fs::write(pci.join("vendor"), "0x1234\n").unwrap();
        std::fs::write(pci.join("device"), "0xabcd\n").unwrap();
        std::fs::write(driver.join("module/version"), "fixture-driver\n").unwrap();
        symlink(&driver, pci.join("driver")).unwrap();
        for node in ["card0", "renderD128"] {
            std::fs::create_dir(drm.join(node)).unwrap();
            symlink(&pci, drm.join(node).join("device")).unwrap();
        }
        std::fs::create_dir(drm.join("card0-DP-1")).unwrap();
        let result = linux_inventory(&drm);
        assert_eq!(result["adapters"].as_array().unwrap().len(), 1);
        assert_eq!(result["adapters"][0]["pci_vendor_id"], "0x1234");
        assert_eq!(result["adapters"][0]["driver"]["version"], "fixture-driver");
        assert_eq!(
            result["adapters"][0]["drm_nodes"],
            json!(["card0", "renderD128"])
        );
        assert_eq!(result["complete"], false);
        assert_eq!(result["status"], "partial");
    }
}

async fn reap(
    mut child: Child,
    capture: Capture,
    job: Arc<Job>,
    bound: Duration,
    kind: CaptureKind,
) {
    #[cfg(test)]
    if let Some(gate) = &job.reap_gate {
        gate.notified().await;
    }
    let first = tokio::select! {
        result = child.wait() => Some(result),
        _ = job.cancel.cancelled() => None,
        _ = tokio::time::sleep(bound) => None,
    };
    let status = if let Some(result) = first {
        result
    } else {
        // Only the fixed CPU-only runtime command and early helper are admitted.
        // start_kill uses the held Child, never a saved numeric PID or process group.
        let _ = child.start_kill();
        match tokio::time::timeout(deadline(), child.wait()).await {
            Ok(result) => result,
            Err(_) => {
                job.phase.send_replace(Phase::Uncertain);
                // Keep custody and files alive asynchronously even after timeout.
                child.wait().await
            }
        }
    };
    let Ok(status) = status else {
        job.phase.send_replace(Phase::Uncertain);
        // Unknown wait errors cannot become a detached child or a maintenance ACK.
        std::future::pending::<()>().await;
        return;
    };
    // File sync/read/JSON work also stays off the driver's async executor.
    // Keep custody while it completes; an unconfirmed worker cannot enable ACK.
    let result = tokio::task::spawn_blocking(move || capture.finish(status.success(), kind))
        .await
        .unwrap_or_else(|_| Err("metadata capture worker failed; private files retained".into()));
    if let Ok(mut slot) = job.result.lock() {
        *slot = Some(result);
    }
    job.phase.send_replace(Phase::Reaped);
}

#[cfg(target_os = "linux")]
fn collect() -> Value {
    linux_inventory(Path::new("/sys/class/drm"))
}

#[cfg(target_os = "linux")]
fn linux_inventory(root: &Path) -> Value {
    let mut adapters = Vec::new();
    let mut issues = Vec::new();
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) => return unknown(&format!("DRM cached metadata unavailable: {error}")),
    };
    let mut nodes = std::collections::BTreeMap::<PathBuf, Vec<String>>::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                issues.push(e.to_string());
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        let suffix = name
            .strip_prefix("renderD")
            .or_else(|| name.strip_prefix("card"));
        if !suffix.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())) {
            continue;
        }
        match std::fs::canonicalize(entry.path().join("device")) {
            Ok(device) => nodes.entry(device).or_default().push(name),
            Err(e) => issues.push(format!("{name}: {e}")),
        }
    }
    for (device, mut drm_nodes) in nodes {
        drm_nodes.sort();
        let text = |field: &str| {
            std::fs::read_to_string(device.join(field))
                .ok()
                .map(|s| s.trim().to_owned())
        };
        let driver = std::fs::canonicalize(device.join("driver")).ok();
        let driver_name = driver
            .as_ref()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str());
        let version = std::fs::read_to_string(device.join("driver/module/version"))
            .ok()
            .map(|s| s.trim().to_owned());
        adapters.push(json!({"identity":{"kind":"sysfs_device_path","value":device.to_str(),"scope":"host_boot"},
            "name":null,"pci_vendor_id":text("vendor"),"pci_device_id":text("device"),
            "pci_subsystem_vendor_id":text("subsystem_vendor"),"pci_subsystem_device_id":text("subsystem_device"),
            "driver":{"identifier":driver_name,"version":version},"drm_nodes":drm_nodes,
            "unknown_fields":["marketing_name","native_api_features"],"render_verified":false}));
    }
    inventory(
        "linux_drm_sysfs_cached_properties",
        "DRM class records; other adapters may be unexposed",
        adapters,
        issues,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn collect() -> Value {
    unknown("Passive adapter metadata is unavailable on this operating system.")
}

// Platform getters below only copy cached registry properties. They must not
// create a graphics context, open a GPU device/user client or load vendor APIs.

#[cfg(target_os = "macos")]
fn collect() -> Value {
    darwin::inventory()
}

#[cfg(target_os = "macos")]
mod darwin {
    use super::*;
    use std::ffi::{c_char, c_void};
    type Cf = *const c_void;
    const UTF8: u32 = 0x08000100; // kCFStringEncodingUTF8
    #[repr(C)]
    struct Range {
        location: isize,
        length: isize,
    }
    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IOServiceMatching(name: *const c_char) -> *mut c_void;
        fn IOServiceGetMatchingServices(
            port: u32,
            matching: *mut c_void,
            iterator: *mut u32,
        ) -> i32;
        fn IOIteratorNext(iterator: u32) -> u32;
        fn IOObjectRelease(object: u32) -> i32;
        fn IORegistryEntryGetRegistryEntryID(entry: u32, id: *mut u64) -> i32;
        fn IORegistryEntryCreateCFProperties(
            entry: u32,
            properties: *mut Cf,
            allocator: Cf,
            options: u32,
        ) -> i32;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(value: Cf);
        fn CFGetTypeID(value: Cf) -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFDataGetTypeID() -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFStringCreateWithCString(allocator: Cf, text: *const c_char, encoding: u32) -> Cf;
        fn CFStringGetLength(value: Cf) -> isize;
        fn CFStringGetBytes(
            value: Cf,
            range: Range,
            encoding: u32,
            loss_byte: u8,
            external: u8,
            buffer: *mut u8,
            capacity: isize,
            used: *mut isize,
        ) -> isize;
        fn CFDataGetLength(value: Cf) -> isize;
        fn CFDataGetBytePtr(value: Cf) -> *const u8;
        fn CFNumberGetValue(value: Cf, kind: isize, output: *mut c_void) -> u8;
        fn CFDictionaryGetValue(dictionary: Cf, key: Cf) -> Cf;
    }
    struct OwnedCf(Cf);
    impl Drop for OwnedCf {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CFRelease(self.0);
                }
            }
        }
    }
    struct Io(u32);
    impl Drop for Io {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    IOObjectRelease(self.0);
                }
            }
        }
    }

    // Allocation derives from the property API's complete encoded length. A
    // changing/unrepresentable property is unknown, never silently truncated.
    fn property(dictionary: Cf, key: &std::ffi::CStr) -> Option<Value> {
        unsafe {
            let key = OwnedCf(CFStringCreateWithCString(
                std::ptr::null(),
                key.as_ptr(),
                UTF8,
            ));
            if key.0.is_null() {
                return None;
            }
            let value = CFDictionaryGetValue(dictionary, key.0);
            if value.is_null() {
                return None;
            }
            let kind = CFGetTypeID(value);
            if kind == CFStringGetTypeID() {
                let length = CFStringGetLength(value);
                let mut size = 0;
                if CFStringGetBytes(
                    value,
                    Range {
                        location: 0,
                        length,
                    },
                    UTF8,
                    0,
                    0,
                    std::ptr::null_mut(),
                    0,
                    &mut size,
                ) != length
                {
                    return None;
                }
                let size_usize = usize::try_from(size).ok()?;
                let mut bytes = Vec::new();
                bytes.try_reserve_exact(size_usize).ok()?;
                bytes.resize(size_usize, 0);
                let mut used = 0;
                if CFStringGetBytes(
                    value,
                    Range {
                        location: 0,
                        length,
                    },
                    UTF8,
                    0,
                    0,
                    bytes.as_mut_ptr(),
                    size,
                    &mut used,
                ) != length
                    || used != size
                {
                    return None;
                }
                return String::from_utf8(bytes).ok().map(|s| json!(s));
            }
            if kind == CFDataGetTypeID() {
                let size = usize::try_from(CFDataGetLength(value)).ok()?;
                let ptr = CFDataGetBytePtr(value);
                if size > 0 && ptr.is_null() {
                    return None;
                }
                let bytes = if size == 0 {
                    &[][..]
                } else {
                    std::slice::from_raw_parts(ptr, size)
                };
                // Registry data is preserved in full even if it is not text.
                return Some(json!({"hex":hex::encode(bytes)}));
            }
            if kind == CFNumberGetTypeID() {
                let mut number = 0_i64;
                if CFNumberGetValue(value, 4, (&mut number as *mut i64).cast()) != 0 {
                    return Some(json!(number));
                }
            }
            None
        }
    }
    fn text(value: &Value) -> Option<String> {
        if let Some(text) = value.as_str() {
            return Some(text.to_owned());
        }
        let bytes = hex::decode(value.get("hex")?.as_str()?).ok()?;
        String::from_utf8(bytes)
            .ok()
            .map(|s| s.trim_end_matches('\0').to_owned())
    }
    pub(super) fn inventory() -> Value {
        let mut rows = std::collections::BTreeMap::new();
        let mut issues = Vec::new();
        // Cached class coverage is explicitly partial. IOPCIDevice adds GPU
        // identity on Intel; IOGPU/IOAccelerator cover non-PCI Apple devices.
        for class in [c"IOPCIDevice", c"IOGPU", c"IOAccelerator"] {
            unsafe {
                let matching = IOServiceMatching(class.as_ptr());
                if matching.is_null() {
                    issues.push("IORegistry matching dictionary unavailable".into());
                    continue;
                }
                let mut iterator = 0;
                // This API consumes the matching dictionary, including on error.
                let code = IOServiceGetMatchingServices(0, matching, &mut iterator);
                if code != 0 {
                    issues.push(format!("IORegistry enumeration failed: {code}"));
                    continue;
                }
                let iterator = Io(iterator);
                loop {
                    let entry = Io(IOIteratorNext(iterator.0));
                    if entry.0 == 0 {
                        break;
                    }
                    let mut id = 0;
                    if IORegistryEntryGetRegistryEntryID(entry.0, &mut id) != 0 {
                        issues.push("IORegistry identity unavailable".into());
                        continue;
                    }
                    let mut props = std::ptr::null();
                    let code =
                        IORegistryEntryCreateCFProperties(entry.0, &mut props, std::ptr::null(), 0);
                    let props = OwnedCf(props);
                    if code != 0 || props.0.is_null() {
                        issues.push(format!("IORegistry properties unavailable: {code}"));
                        continue;
                    }
                    let mut values = serde_json::Map::new();
                    for key in [
                        c"model",
                        c"name",
                        c"vendor-id",
                        c"device-id",
                        c"class-code",
                        c"CFBundleIdentifier",
                        c"CFBundleVersion",
                        c"IOClass",
                    ] {
                        if let Some(value) = property(props.0, key) {
                            values.insert(key.to_string_lossy().into_owned(), value);
                        }
                    }
                    if class == c"IOPCIDevice" {
                        let code = values.get("class-code").and_then(|v| {
                            v.as_u64().and_then(|v| u32::try_from(v).ok()).or_else(|| {
                                v.get("hex")
                                    .and_then(Value::as_str)
                                    .and_then(|s| hex::decode(s).ok())
                                    .and_then(|b| {
                                        b.get(..3)
                                            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], 0]))
                                    })
                            })
                        });
                        if code.is_none_or(|c| (c >> 16) & 0xff != 3) {
                            continue;
                        }
                    }
                    rows.entry(id).or_insert_with(|| json!({
                        "identity":{"kind":"ioregistry_entry_id","value":id.to_string(),"scope":"host_boot"},
                        "name":values.get("model").or_else(|| values.get("name")).and_then(text),
                        "driver":{"identifier":values.get("CFBundleIdentifier"),"version":values.get("CFBundleVersion")},
                        "cached_properties":values,"unknown_fields":["native_api_features"],"render_verified":false}));
                }
            }
        }
        super::inventory(
            "macos_ioregistry_cached_properties",
            "IOPCIDevice display class, IOGPU and IOAccelerator; coverage is partial",
            rows.into_values().collect(),
            issues,
        )
    }
}

#[cfg(windows)]
fn collect() -> Value {
    windows::inventory()
}

#[cfg(windows)]
mod windows {
    use super::*;
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::*;
    use windows_sys::Win32::Foundation::{
        ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Registry::*;
    const DISPLAY: windows_sys::core::GUID = windows_sys::core::GUID {
        data1: 0x4d36e968,
        data2: 0xe325,
        data3: 0x11ce,
        data4: [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18],
    };
    struct Devices(HDEVINFO);
    impl Drop for Devices {
        fn drop(&mut self) {
            unsafe {
                SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }
    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
    fn buffer(size: u32) -> Option<Vec<u8>> {
        let size = usize::try_from(size).ok()?;
        let mut value = Vec::new();
        value.try_reserve_exact(size).ok()?;
        value.resize(size, 0);
        Some(value)
    }
    fn strings(bytes: &[u8]) -> Option<Vec<String>> {
        if bytes.len() % 2 != 0 {
            return None;
        }
        let words: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect();
        words
            .split(|w| *w == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16)
            .collect::<Result<Vec<_>, _>>()
            .ok()
    }
    fn property(
        devices: HDEVINFO,
        device: &mut SP_DEVINFO_DATA,
        property: u32,
    ) -> Option<Vec<String>> {
        unsafe {
            let mut required = 0;
            let mut kind = 0;
            SetupDiGetDeviceRegistryPropertyW(
                devices,
                device,
                property,
                &mut kind,
                std::ptr::null_mut(),
                0,
                &mut required,
            );
            if GetLastError() != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
            let mut bytes = buffer(required)?;
            if SetupDiGetDeviceRegistryPropertyW(
                devices,
                device,
                property,
                &mut kind,
                bytes.as_mut_ptr(),
                required,
                &mut required,
            ) == 0
                || ![REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ].contains(&kind)
            {
                return None;
            }
            bytes.truncate(usize::try_from(required).ok()?);
            strings(&bytes)
        }
    }
    fn registry(key: HKEY, name: &str) -> Option<String> {
        let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        unsafe {
            let mut size = 0;
            let mut kind = 0;
            if RegQueryValueExW(
                key,
                name.as_ptr(),
                std::ptr::null(),
                &mut kind,
                std::ptr::null_mut(),
                &mut size,
            ) != 0
            {
                return None;
            }
            let mut bytes = buffer(size)?;
            if RegQueryValueExW(
                key,
                name.as_ptr(),
                std::ptr::null(),
                &mut kind,
                bytes.as_mut_ptr(),
                &mut size,
            ) != 0
                || ![REG_SZ, REG_EXPAND_SZ].contains(&kind)
            {
                return None;
            }
            bytes.truncate(usize::try_from(size).ok()?);
            strings(&bytes)?.into_iter().next()
        }
    }
    pub(super) fn inventory() -> Value {
        let mut adapters = Vec::new();
        let mut issues = Vec::new();
        unsafe {
            let devices = SetupDiGetClassDevsW(
                &DISPLAY,
                std::ptr::null(),
                std::ptr::null_mut(),
                DIGCF_PRESENT,
            );
            if devices == INVALID_HANDLE_VALUE as HDEVINFO {
                return unknown("Cached Display-class enumeration unavailable.");
            }
            let devices = Devices(devices);
            let mut index: u32 = 0;
            loop {
                let mut device: SP_DEVINFO_DATA = std::mem::zeroed();
                device.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
                if SetupDiEnumDeviceInfo(devices.0, index, &mut device) == 0 {
                    let error = GetLastError();
                    if error != ERROR_NO_MORE_ITEMS {
                        issues.push(format!("Display-class enumeration failed: {error}"));
                    }
                    break;
                }
                let name = property(devices.0, &mut device, SPDRP_FRIENDLYNAME)
                    .or_else(|| property(devices.0, &mut device, SPDRP_DEVICEDESC));
                let hardware = property(devices.0, &mut device, SPDRP_HARDWAREID);
                let mut required = 0;
                SetupDiGetDeviceInstanceIdW(
                    devices.0,
                    &mut device,
                    std::ptr::null_mut(),
                    0,
                    &mut required,
                );
                let identity = if GetLastError() == ERROR_INSUFFICIENT_BUFFER {
                    let mut words = Vec::new();
                    if words.try_reserve_exact(required as usize).is_ok() {
                        words.resize(required as usize, 0_u16);
                        if SetupDiGetDeviceInstanceIdW(
                            devices.0,
                            &mut device,
                            words.as_mut_ptr(),
                            required,
                            &mut required,
                        ) != 0
                        {
                            let end = words.iter().position(|w| *w == 0).unwrap_or(words.len());
                            String::from_utf16(&words[..end]).ok()
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                let raw = SetupDiOpenDevRegKey(
                    devices.0,
                    &mut device,
                    DICS_FLAG_GLOBAL,
                    0,
                    DIREG_DRV,
                    KEY_QUERY_VALUE,
                );
                let (version, provider) = if raw == INVALID_HANDLE_VALUE {
                    (None, None)
                } else {
                    let key = Key(raw);
                    (
                        registry(key.0, "DriverVersion"),
                        registry(key.0, "ProviderName"),
                    )
                };
                adapters.push(json!({"identity":{"kind":"pnp_device_instance_id","value":identity,"scope":"os_device_installation"},
                    "name":name.and_then(|s| s.into_iter().next()),"hardware_ids":hardware,
                    "driver":{"identifier":property(devices.0,&mut device,SPDRP_DRIVER).and_then(|s| s.into_iter().next()),
                        "version":version,"provider":provider},"unknown_fields":["native_api_features"],"render_verified":false}));
                let Some(next) = index.checked_add(1) else {
                    issues.push("SetupDi index range exhausted".into());
                    break;
                };
                index = next;
            }
        }
        super::inventory(
            "windows_setupdi_cached_display_properties",
            "Present Display-class PnP records; software and unexposed adapters may differ",
            adapters,
            issues,
        )
    }
}
