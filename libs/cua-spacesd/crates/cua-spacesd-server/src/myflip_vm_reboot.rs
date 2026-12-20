//! Fixed out-of-band restart of an existing guest in this private provider.
//! The enclosing MCP provider authenticates the current environment-token owner;
//! only the owner workspace and local guest id come from its internal request.
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;

use crate::myflip_vm_access::{read_access, read_qemu_state, verify_lume_060, AccessError};

// The pinned SDK QMP transport uses these same connect and request deadlines.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebootError {
    Access(AccessError),
    InvalidState,
    UnsupportedRuntime,
    NotRunning,
    Unavailable,
    IdentityMismatch,
    RestartFailed,
}
impl fmt::Display for RebootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Access(error) => error.fmt(f),
            Self::InvalidState => f.write_str("the private VM restart state is invalid"),
            Self::UnsupportedRuntime => f.write_str(
                "this guest runtime does not support out-of-band restart in this connector",
            ),
            Self::NotRunning => f.write_str(
                "this existing VM is stopped; an out-of-band reset requires a running VM",
            ),
            Self::Unavailable => {
                f.write_str("this existing VM's private control channel is unavailable")
            }
            Self::IdentityMismatch => {
                f.write_str("the VM control channel does not match this owned guest's disk")
            }
            Self::RestartFailed => f.write_str(
                "the VM did not acknowledge the restart; check this existing guest before retrying",
            ),
        }
    }
}
impl std::error::Error for RebootError {}

#[derive(Deserialize)]
struct QemuState {
    name: String,
    kind: String,
    disk: PathBuf,
    qmp_port: Option<u16>,
    #[serde(default)]
    qmp_socket: Option<String>,
    pid: Option<u32>,
}

/// Reset the existing guest hardware through its fixed private QMP control
/// channel. No guest shell, physical-host reboot, host shell, VM creation,
/// deletion, credential rotation, or caller-selected QMP operation is involved.
pub async fn reboot(
    private_home: &Path,
    pinned_cli: &Path,
    space: &str,
    workspace: &str,
) -> Result<Value, RebootError> {
    let access = read_access(private_home, space, workspace).map_err(RebootError::Access)?;
    let runtime = access
        .pointer("/space/runtime")
        .and_then(Value::as_str)
        .ok_or(RebootError::InvalidState)?;
    match runtime {
        "lume" => {
            verify_lume_060(private_home, space, workspace).map_err(RebootError::Access)?;
            return reboot_lume(private_home, pinned_cli, space).await;
        }
        "qemu" => {}
        _ => return Err(RebootError::UnsupportedRuntime),
    }
    let name = access
        .pointer("/space/name")
        .and_then(Value::as_str)
        .ok_or(RebootError::InvalidState)?
        .to_owned();
    let bytes = read_qemu_state(private_home, space, workspace).map_err(RebootError::Access)?;
    let state: QemuState = serde_json::from_slice(&bytes).map_err(|_| RebootError::InvalidState)?;
    if state.name != name || state.kind != "instance" {
        return Err(RebootError::InvalidState);
    }

    if state.pid.is_none_or(|pid| pid == 0) {
        return Err(RebootError::NotRunning);
    }
    let guest_dir = private_home.join("vmm/qemu").join(&name);
    let disk = owned_disk(&guest_dir, &state.disk)?;
    let mut qmp = Qmp::connect(&state).await?;
    let reported = qmp.execute("query-name", 2).await?;
    let reported_name = reported
        .get("name")
        .and_then(Value::as_str)
        .ok_or(RebootError::IdentityMismatch)?;
    // A claimed pool VM keeps its process's original pool name. Its affirmative
    // owned-disk identity below is required for both ordinary and pooled guests.
    if reported_name != name && !reported_name.starts_with("cua-pool-") {
        return Err(RebootError::IdentityMismatch);
    }
    let blocks = qmp.execute("query-block", 3).await?;
    if !has_owned_disk(private_home, &disk, &blocks) {
        return Err(RebootError::IdentityMismatch);
    }
    if read_qemu_state(private_home, space, workspace).map_err(RebootError::Access)? != bytes {
        return Err(RebootError::Access(AccessError::ConcurrentChange));
    }
    reset(&mut qmp).await?;
    Ok(json!({"space":space,"rebooted":true,"runtime":"qemu","state":"booting"}))
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
async fn reboot_lume(
    private_home: &Path,
    pinned_cli: &Path,
    space: &str,
) -> Result<Value, RebootError> {
    // LocalProvider installs/signature-verifies official Lume 0.6.0 in this
    // private SDK cache. That pinned engine has no memory-suspend facility:
    // the SDK stop + run(existing) sequence boots this same disk afresh.
    let status = lume_command(private_home, pinned_cli, space)?
        .status()
        .await
        .map_err(|_| RebootError::Unavailable)?;
    if !status.success() {
        return Err(RebootError::RestartFailed);
    }
    Ok(json!({"space":space,"rebooted":true,"runtime":"lume","state":"booting"}))
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
async fn reboot_lume(
    _private_home: &Path,
    _pinned_cli: &Path,
    _space: &str,
) -> Result<Value, RebootError> {
    Err(RebootError::UnsupportedRuntime)
}

#[cfg(any(all(target_os = "macos", target_arch = "aarch64"), all(test, unix)))]
fn lume_command(
    private_home: &Path,
    pinned_cli: &Path,
    space: &str,
) -> Result<tokio::process::Command, RebootError> {
    if !absolute_without_parent(pinned_cli) {
        return Err(RebootError::InvalidState);
    }
    let runtime = pinned_cli.parent().ok_or(RebootError::InvalidState)?;
    let mut paths = vec![runtime.join("qemu/bin")];
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    let mut command = tokio::process::Command::new(pinned_cli);
    command
        .args(["--embedded", "--state-dir"])
        .arg(private_home.join("sandboxes"))
        .args(["sb", "restart", space, "--local"])
        .current_dir(private_home)
        .env(
            "PATH",
            std::env::join_paths(paths).map_err(|_| RebootError::InvalidState)?,
        )
        .env("CUA_HOME", private_home)
        .env("XDG_CACHE_HOME", private_home.join("cache"))
        .env("DO_NOT_TRACK", "1")
        .env("CUA_TELEMETRY", "0")
        .env("CUA_HOST_ACCELERATOR_PROBE", "0")
        .env("CUA_CHANNEL", "local")
        .env("CUA_ENV", "prod")
        .env("CUA_RUNTIME_LUME", "builtin")
        .env("LUME_HOME", private_home.join("vmm/lume/guests"))
        .env("LUME_TELEMETRY_ENABLED", "false")
        .env_remove("CUA_DAEMON")
        .env_remove("CUA_DAEMON_TOKEN")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    for (key, _) in std::env::vars_os() {
        if key
            .to_str()
            .is_some_and(|key| key.starts_with("CUA_REGISTRY_"))
        {
            command.env_remove(key);
        }
    }
    for key in [
        "CUA_REGISTRY_USERNAME",
        "CUA_REGISTRY_PASSWORD",
        "CUA_REGISTRY_HOST",
        "GITHUB_TOKEN",
        "GITHUB_ACTOR",
        "GH_TOKEN",
        "DOCKER_AUTH_CONFIG",
        "REGISTRY_AUTH_FILE",
    ] {
        command.env_remove(key);
    }
    command
        .env("DOCKER_CONFIG", private_home.join("registry-auth"))
        .env("CUA_REGISTRY_CRED_HELPERS", "0")
        .env("CUA_REGISTRY_AWS_CLI", "0");
    // A disconnected request must not kill the lifecycle command between its
    // stop and start phases. The existing runtime supplies its boot deadlines.
    command.kill_on_drop(false);
    Ok(command)
}

fn absolute_without_parent(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
}

fn owned_disk(guest_dir: &Path, disk: &Path) -> Result<PathBuf, RebootError> {
    if !absolute_without_parent(disk) || !disk.starts_with(guest_dir) {
        return Err(RebootError::InvalidState);
    }
    let guest = std::fs::canonicalize(guest_dir).map_err(|_| RebootError::InvalidState)?;
    let disk = std::fs::canonicalize(disk).map_err(|_| RebootError::InvalidState)?;
    if !disk.starts_with(&guest) || !disk.is_file() {
        return Err(RebootError::InvalidState);
    }
    Ok(disk)
}

fn has_owned_disk(private_home: &Path, expected: &Path, blocks: &Value) -> bool {
    let root = private_home.join("vmm/qemu");
    blocks.as_array().is_some_and(|blocks| {
        blocks.iter().any(|block| {
            let Some(file) = block.pointer("/inserted/file").and_then(Value::as_str) else {
                return false;
            };
            let path = Path::new(file);
            // The SDK's pool aliases live under this same private runtime root.
            // Paths outside it, driver JSON and relative paths fail closed.
            absolute_without_parent(path)
                && path.starts_with(&root)
                && std::fs::canonicalize(path).is_ok_and(|path| path == expected)
        })
    })
}

async fn reset(qmp: &mut Qmp) -> Result<(), RebootError> {
    qmp.execute("system_reset", 4).await?;
    // A reset also works when the CPU was paused. Continue only after QEMU
    // acknowledged a real hardware reset, never as a substitute for one.
    qmp.execute("cont", 5).await?;
    Ok(())
}

// SDK 0.10 creates a random endpoint in a current-owner private temporary
// directory. A recorded endpoint never authorizes a caller-selected transport.
#[cfg(unix)]
async fn local_control(endpoint: &str) -> Result<Box<dyn ControlStream>, RebootError> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    let path = Path::new(
        endpoint
            .strip_prefix("unix:")
            .ok_or(RebootError::InvalidState)?,
    );
    if !absolute_without_parent(path) {
        return Err(RebootError::InvalidState);
    }
    let parent = path.parent().ok_or(RebootError::InvalidState)?;
    let uid = unsafe { libc::geteuid() };
    let prefix = format!("cua-qmp-{uid}");
    let directory = parent
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(RebootError::InvalidState)?;
    let suffix_valid = directory == prefix
        || directory
            .strip_prefix(&(prefix + "-"))
            .is_some_and(|suffix| hex(suffix, 12));
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".sock"));
    if !suffix_valid
        || !filename.is_some_and(|name| hex(name, 16))
        || parent.parent().and_then(|path| path.canonicalize().ok())
            != std::env::temp_dir().canonicalize().ok()
    {
        return Err(RebootError::InvalidState);
    }
    let before = std::fs::symlink_metadata(parent).map_err(|_| RebootError::Unavailable)?;
    let socket = std::fs::symlink_metadata(path).map_err(|_| RebootError::Unavailable)?;
    if !before.is_dir()
        || before.uid() != uid
        || before.mode() & 0o077 != 0
        || !socket.file_type().is_socket()
        || socket.uid() != uid
    {
        return Err(RebootError::InvalidState);
    }
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::UnixStream::connect(path))
        .await
        .map_err(|_| RebootError::Unavailable)?
        .map_err(|_| RebootError::Unavailable)?;
    let after = std::fs::symlink_metadata(parent).map_err(|_| RebootError::Unavailable)?;
    if (before.dev(), before.ino(), before.mode(), before.uid())
        != (after.dev(), after.ino(), after.mode(), after.uid())
        || stream
            .peer_cred()
            .map_err(|_| RebootError::Unavailable)?
            .uid()
            != uid
    {
        return Err(RebootError::IdentityMismatch);
    }
    Ok(Box::new(stream))
}
fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
#[cfg(windows)]
async fn local_control(endpoint: &str) -> Result<Box<dyn ControlStream>, RebootError> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::IntoRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, READ_CONTROL,
        SECURITY_IDENTIFICATION,
    };
    let name = endpoint
        .strip_prefix("pipe:cua-qmp-")
        .ok_or(RebootError::InvalidState)?;
    if !hex(name, 16) {
        return Err(RebootError::InvalidState);
    }
    // Identification prevents a pipe server from impersonating this connector.
    // READ_CONTROL allows the same current-owner/private DACL proof as VM files.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | READ_CONTROL)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(format!(r"\\.\pipe\cua-qmp-{name}"))
        .map_err(|_| RebootError::Unavailable)?;
    crate::myflip_vm_access::verify_qmp_pipe(&file).map_err(RebootError::Access)?;
    let stream = unsafe {
        tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(file.into_raw_handle())
    }
    .map_err(|_| RebootError::Unavailable)?;
    Ok(Box::new(stream))
}

trait ControlStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> ControlStream for T {}
struct Qmp {
    stream: BufReader<Box<dyn ControlStream>>,
}
impl Qmp {
    async fn connect(state: &QemuState) -> Result<Self, RebootError> {
        let stream: Box<dyn ControlStream> = match &state.qmp_socket {
            Some(endpoint) => local_control(endpoint).await?,
            None => {
                // Retained SDK 0.9 guests keep their loopback QMP endpoint.
                let port = state
                    .qmp_port
                    .filter(|port| *port != 0)
                    .ok_or(RebootError::NotRunning)?;
                Box::new(
                    tokio::time::timeout(
                        CONNECT_TIMEOUT,
                        TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)),
                    )
                    .await
                    .map_err(|_| RebootError::Unavailable)?
                    .map_err(|_| RebootError::Unavailable)?,
                )
            }
        };
        let mut qmp = Self {
            stream: BufReader::new(stream),
        };
        let greeting = qmp.message().await?;
        if !greeting.get("QMP").is_some_and(Value::is_object) {
            return Err(RebootError::Unavailable);
        }
        qmp.execute("qmp_capabilities", 1).await?;
        Ok(qmp)
    }
    async fn message(&mut self) -> Result<Value, RebootError> {
        let mut line = String::new();
        tokio::time::timeout(REQUEST_TIMEOUT, self.stream.read_line(&mut line))
            .await
            .map_err(|_| RebootError::Unavailable)?
            .map_err(|_| RebootError::Unavailable)?;
        serde_json::from_str(&line).map_err(|_| RebootError::Unavailable)
    }
    async fn execute(&mut self, method: &'static str, id: u8) -> Result<Value, RebootError> {
        let frame = format!("{}\r\n", json!({"execute":method,"id":id}));
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            self.stream
                .get_mut()
                .write_all(frame.as_bytes())
                .await
                .map_err(|_| RebootError::Unavailable)?;
            loop {
                let message = self.message().await?;
                if message.get("event").is_some() {
                    continue;
                }
                if message.get("id").and_then(Value::as_u64) != Some(u64::from(id)) {
                    return Err(RebootError::RestartFailed);
                }
                if message.get("error").is_some() {
                    return Err(RebootError::RestartFailed);
                }
                return message
                    .get("return")
                    .cloned()
                    .ok_or(RebootError::RestartFailed);
            }
        })
        .await
        .map_err(|_| RebootError::Unavailable)?
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    struct Fixture {
        _temp: tempfile::TempDir,
        home: PathBuf,
        space: String,
        workspace: String,
        name: String,
        disk: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let home = temp.path().join("provider");
            let name = "flip-ffe054fe7ae0cb6dc65c-preserved".to_owned();
            for path in [
                &home,
                &home.join("host"),
                &home.join("sandboxes"),
                &home.join("vmm"),
                &home.join("vmm/qemu"),
                &home.join("vmm/qemu").join(&name),
            ] {
                fs::create_dir(path).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let space = format!("local:{name}");
            let disk = home.join("vmm/qemu").join(&name).join("disk.qcow2");
            fs::write(&disk, b"fake disk bytes retained").unwrap();
            let f = Self {
                _temp: temp,
                home,
                space,
                workspace: "a".repeat(64),
                name,
                disk,
            };
            f.write("host/provided-spaces.json",&json!([{"localSpace":f.space,"name":f.name,"kind":"vm","os":"linux","image":"linux","runtime":"qemu","directPort":42123,"routed":true}]));
            f.write(&format!("sandboxes/{}.json",f.name),&json!({"name":f.name,"runtime_type":"qemu","api_port":43123,"image":{"kind":"vm"},"env_token":"never-return-this-fixture-token"}));
            f.state(1);
            f
        }
        fn write(&self, path: &str, value: &Value) {
            let path = self.home.join(path);
            fs::write(&path, value.to_string()).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fn state(&self, port: u16) {
            self.write(&format!("vmm/qemu/{}/state.json",self.name),&json!({"name":self.name,"kind":"instance","disk":self.disk,"pid":1234,"qmp_port":port}));
        }
        async fn reboot(&self) -> Result<Value, RebootError> {
            reboot(
                &self.home,
                Path::new("/not-executed/cua"),
                &self.space,
                &self.workspace,
            )
            .await
        }
    }

    async fn peer(
        name: String,
        disk: PathBuf,
        fail_reset: bool,
    ) -> (u16, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let methods = Arc::new(Mutex::new(Vec::new()));
        let seen = methods.clone();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            stream
                .get_mut()
                .write_all(b"{\"QMP\":{\"version\":{},\"capabilities\":[]}}\r\n")
                .await
                .unwrap();
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let command: Value = serde_json::from_str(&line).unwrap();
                let method = command["execute"].as_str().unwrap();
                seen.lock().unwrap().push(method.to_owned());
                let value = match method {
                    "query-name" => json!({"name":name}),
                    "query-block" => json!([{"inserted":{"file":disk}}]),
                    "qmp_capabilities" | "system_reset" | "cont" => json!({}),
                    _ => panic!("unexpected QMP operation"),
                };
                if method == "system_reset" {
                    stream
                        .get_mut()
                        .write_all(b"{\"event\":\"RESET\",\"data\":{}}\r\n")
                        .await
                        .unwrap();
                }
                let response = if method == "system_reset" && fail_reset {
                    json!({"id":command["id"],"error":{"desc":"never-return-this-fixture-token"}})
                } else {
                    json!({"id":command["id"],"return":value})
                };
                stream
                    .get_mut()
                    .write_all(format!("{response}\r\n").as_bytes())
                    .await
                    .unwrap();
            }
        });
        (port, methods, task)
    }

    #[tokio::test]
    async fn actual_reset_precedes_cont_and_preserves_existing_disk_and_state() {
        let f = Fixture::new();
        let (port, methods, task) = peer(f.name.clone(), f.disk.clone(), false).await;
        f.state(port);
        let state_path = f.home.join(format!("vmm/qemu/{}/state.json", f.name));
        let before = fs::read(&state_path).unwrap();
        let result = f.reboot().await.unwrap();
        task.await.unwrap();
        assert_eq!(
            *methods.lock().unwrap(),
            [
                "qmp_capabilities",
                "query-name",
                "query-block",
                "system_reset",
                "cont"
            ]
        );
        assert_eq!(
            result,
            json!({"space":f.space,"rebooted":true,"runtime":"qemu","state":"booting"})
        );
        assert_eq!(fs::read(state_path).unwrap(), before);
        assert_eq!(fs::read(f.disk).unwrap(), b"fake disk bytes retained");
        assert!(!result.to_string().contains("fixture-token"));
    }

    #[tokio::test]
    async fn sdk_010_private_unix_socket_takes_precedence_over_stale_tcp_port() {
        use tokio::net::{TcpStream, UnixListener};
        let f = Fixture::new();
        let suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            & 0xffffffffffff;
        let directory = std::env::temp_dir().join(format!("cua-qmp-{}-{suffix:012x}", unsafe {
            libc::geteuid()
        }));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let socket = directory.join("abcdef0123456789.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let (port, methods, task) = peer(f.name.clone(), f.disk.clone(), false).await;
        let proxy = tokio::spawn(async move {
            let (mut unix, _) = listener.accept().await.unwrap();
            let mut tcp = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
                .await
                .unwrap();
            // The QMP peer and client close after the final reply. macOS may
            // return ENOTCONN when copy_bidirectional then half-shuts a closed
            // Unix socket. The first EOF ends this test-only proxy; QMP ordering
            // and exact replies remain asserted below.
            let (mut unix_read, mut unix_write) = unix.split();
            let (mut tcp_read, mut tcp_write) = tcp.split();
            tokio::select! {
                result = tokio::io::copy(&mut unix_read, &mut tcp_write) => { result.unwrap(); }
                result = tokio::io::copy(&mut tcp_read, &mut unix_write) => { result.unwrap(); }
            }
        });
        f.write(&format!("vmm/qemu/{}/state.json",f.name),&json!({"name":f.name,"kind":"instance","disk":f.disk,"pid":1234,"qmp_port":1,"qmp_socket":format!("unix:{}",socket.display())}));
        assert_eq!(f.reboot().await.unwrap()["rebooted"], true);
        proxy.await.unwrap();
        task.await.unwrap();
        assert_eq!(
            *methods.lock().unwrap(),
            [
                "qmp_capabilities",
                "query-name",
                "query-block",
                "system_reset",
                "cont"
            ]
        );
        assert_eq!(fs::read(&f.disk).unwrap(), b"fake disk bytes retained");
        fs::remove_file(socket).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[tokio::test]
    async fn invalid_socket_transports_never_fall_back_to_tcp_or_receive_reset() {
        let f = Fixture::new();
        for endpoint in [
            "tcp:127.0.0.1:1",
            "unix:/tmp/foreign.sock",
            "pipe:cua-qmp-abcdef0123456789",
            "unix:/tmp/cua-qmp-0/../foreign.sock",
        ] {
            f.write(&format!("vmm/qemu/{}/state.json",f.name),&json!({"name":f.name,"kind":"instance","disk":f.disk,"pid":1234,"qmp_port":1,"qmp_socket":endpoint}));
            assert_eq!(f.reboot().await, Err(RebootError::InvalidState));
        }
    }

    #[tokio::test]
    async fn stale_port_for_another_vm_never_receives_a_reset() {
        let f = Fixture::new();
        let (port, methods, task) = peer("foreign-vm".into(), f.disk.clone(), false).await;
        f.state(port);
        assert_eq!(f.reboot().await, Err(RebootError::IdentityMismatch));
        task.await.unwrap();
        assert_eq!(*methods.lock().unwrap(), ["qmp_capabilities", "query-name"]);
    }

    #[tokio::test]
    async fn foreign_disk_never_receives_a_reset_even_when_name_matches() {
        let f = Fixture::new();
        let other = f.disk.with_file_name("other.qcow2");
        fs::write(&other, b"other").unwrap();
        let (port, methods, task) = peer(f.name.clone(), other, false).await;
        f.state(port);
        assert_eq!(f.reboot().await, Err(RebootError::IdentityMismatch));
        task.await.unwrap();
        assert_eq!(
            *methods.lock().unwrap(),
            ["qmp_capabilities", "query-name", "query-block"]
        );
    }

    #[tokio::test]
    async fn a_claimed_pool_alias_requires_affirmative_owned_disk_identity() {
        let f = Fixture::new();
        let aliases = f.home.join("vmm/qemu/.run");
        fs::create_dir(&aliases).unwrap();
        let alias = aliases.join("cua-pool-fixture");
        symlink(f.disk.parent().unwrap(), &alias).unwrap();
        let (port, methods, task) =
            peer("cua-pool-fixture".into(), alias.join("disk.qcow2"), false).await;
        f.state(port);
        assert!(f.reboot().await.unwrap()["rebooted"].as_bool().unwrap());
        task.await.unwrap();
        assert!(methods.lock().unwrap().contains(&"system_reset".to_owned()));
    }

    #[tokio::test]
    async fn reset_failure_is_not_success_and_never_resumes_without_reset() {
        let f = Fixture::new();
        let (port, methods, task) = peer(f.name.clone(), f.disk.clone(), true).await;
        f.state(port);
        let error = f.reboot().await.unwrap_err();
        task.await.unwrap();
        assert_eq!(error, RebootError::RestartFailed);
        assert_eq!(
            *methods.lock().unwrap(),
            [
                "qmp_capabilities",
                "query-name",
                "query-block",
                "system_reset"
            ]
        );
        assert!(!error.to_string().contains("fixture-token"));
    }

    #[tokio::test]
    async fn scope_private_state_and_missing_membership_fail_before_control_access() {
        let f = Fixture::new();
        assert!(reboot(
            &f.home,
            Path::new("/not-executed/cua"),
            &f.space,
            &"b".repeat(64)
        )
        .await
        .is_err());
        let state = f.home.join(format!("vmm/qemu/{}/state.json", f.name));
        fs::set_permissions(&state, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            f.reboot().await,
            Err(RebootError::Access(AccessError::UnsafePrivateState))
        );
        fs::set_permissions(state, fs::Permissions::from_mode(0o600)).unwrap();
        f.write("host/provided-spaces.json", &json!([]));
        assert_eq!(
            f.reboot().await,
            Err(RebootError::Access(AccessError::NotProvided))
        );
    }

    #[test]
    fn lume_uses_only_packaged_restart_and_private_local_runtime_environment() {
        use std::ffi::OsStr;
        let f = Fixture::new();
        let cli = f._temp.path().join("runtime/cua");
        let command = lume_command(&f.home, &cli, &f.space).unwrap();
        let command = command.as_std();
        assert_eq!(command.get_program(), cli.as_os_str());
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            vec![
                OsStr::new("--embedded"),
                OsStr::new("--state-dir"),
                f.home.join("sandboxes").as_os_str(),
                OsStr::new("sb"),
                OsStr::new("restart"),
                OsStr::new(&f.space),
                OsStr::new("--local")
            ]
        );
        let env = command
            .get_envs()
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(env[OsStr::new("CUA_HOME")], Some(f.home.as_os_str()));
        assert_eq!(env[OsStr::new("CUA_DAEMON")], None);
        assert_eq!(env[OsStr::new("CUA_DAEMON_TOKEN")], None);
        assert_eq!(env[OsStr::new("CUA_HOST_ACCELERATOR_PROBE")], Some(OsStr::new("0")));
        assert_eq!(
            env[OsStr::new("CUA_RUNTIME_LUME")],
            Some(OsStr::new("builtin"))
        );
        assert_eq!(
            env[OsStr::new("LUME_HOME")],
            Some(f.home.join("vmm/lume/guests").as_os_str())
        );
        assert_eq!(
            std::env::split_paths(env[OsStr::new("PATH")].unwrap())
                .next()
                .unwrap(),
            cli.parent().unwrap().join("qemu/bin")
        );
        assert!(lume_command(&f.home, Path::new("relative/runtime"), &f.space).is_err());
    }

    #[tokio::test]
    async fn stopped_and_non_instance_qemu_records_cannot_be_reported_as_rebooted() {
        let f = Fixture::new();
        for (kind, pid) in [
            ("instance", json!(null)),
            ("base", json!(1234)),
            ("checkpoint", json!(1234)),
        ] {
            f.write(
                &format!("vmm/qemu/{}/state.json", f.name),
                &json!({"name":f.name,"kind":kind,"disk":f.disk,"pid":pid,"qmp_port":1}),
            );
            assert!(f.reboot().await.is_err());
        }
    }

    #[test]
    fn pool_alias_identity_never_accepts_external_relative_or_driver_json_paths() {
        let f = Fixture::new();
        let expected = std::fs::canonicalize(&f.disk).unwrap();
        for path in [
            "/etc/passwd",
            "disk.qcow2",
            "json:{\"driver\":\"qcow2\"}",
            "../disk.qcow2",
        ] {
            assert!(!has_owned_disk(
                &f.home,
                &expected,
                &json!([{"inserted":{"file":path}}])
            ));
        }
        assert!(!has_owned_disk(
            &f.home,
            &expected,
            &json!({"inserted":{"file":f.disk}})
        ));
    }

    #[test]
    fn lume_reboot_requires_the_exact_private_verified_engine_version() {
        let f = Fixture::new();
        let path = f.home.join("host/provided-spaces.json");
        let mut provided: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        provided[0]["runtime"] = json!("lume");
        f.write("host/provided-spaces.json", &provided);
        let state_path = format!("sandboxes/{}.json", f.name);
        let mut state: Value =
            serde_json::from_slice(&fs::read(f.home.join(&state_path)).unwrap()).unwrap();
        state["runtime_type"] = json!("lume");
        f.write(&state_path, &state);
        for name in ["runtimes", "runtimes/lume", "runtimes/lume/0.6.0"] {
            let path = f.home.join(name);
            fs::create_dir(&path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let marker = f.home.join("runtimes/lume/0.6.0/.verified");
        assert!(verify_lume_060(&f.home, &f.space, &f.workspace).is_err());
        fs::write(&marker, b"0.6.0").unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(verify_lume_060(&f.home, &f.space, &f.workspace), Ok(()));
        fs::write(&marker, b"0.7.0").unwrap();
        assert_eq!(
            verify_lume_060(&f.home, &f.space, &f.workspace),
            Err(AccessError::InvalidState)
        );
        fs::write(&marker, b"0.6.0").unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            verify_lume_060(&f.home, &f.space, &f.workspace),
            Err(AccessError::UnsafePrivateState)
        );
    }

    /// Runs only an explicitly selected disposable QEMU process with no OS,
    /// display, host GPU or network adapter. It never touches an existing VM.
    #[tokio::test]
    #[ignore = "set FLIP_VM_REBOOT_TEST_QEMU to an absolute QEMU executable; starts one disposable no-OS TCG process"]
    async fn native_qemu_hardware_reset_preserves_the_existing_guest_disk() {
        struct OwnedQemu(std::process::Child);
        impl Drop for OwnedQemu {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let binary = PathBuf::from(
            std::env::var_os("FLIP_VM_REBOOT_TEST_QEMU")
                .expect("select the test QEMU executable explicitly"),
        );
        assert!(binary.is_absolute());
        let f = Fixture::new();
        fs::write(&f.disk, vec![0u8; 4096]).unwrap();
        let before = fs::read(&f.disk).unwrap();
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut child = OwnedQemu(
            std::process::Command::new(binary)
                .args([
                    "-machine",
                    "none",
                    "-accel",
                    "tcg",
                    "-S",
                    "-m",
                    "32",
                    "-nodefaults",
                    "-no-user-config",
                    "-display",
                    "none",
                    "-name",
                ])
                .arg(&f.name)
                .arg("-drive")
                .arg(format!(
                    "file={},if=none,format=raw,id=owned-test-disk",
                    f.disk.display()
                ))
                .arg("-qmp")
                .arg(format!("tcp:127.0.0.1:{port},server=on,wait=off"))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("start the disposable no-OS QEMU process"),
        );
        f.write(&format!("vmm/qemu/{}/state.json",f.name),&json!({"name":f.name,"kind":"instance","disk":f.disk,"pid":child.0.id(),"qmp_port":port}));
        tokio::time::timeout(CONNECT_TIMEOUT, async {
            loop {
                assert!(
                    child.0.try_wait().unwrap().is_none(),
                    "the disposable test QEMU exited before control readiness"
                );
                if TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
                    .await
                    .is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the disposable test QEMU control socket became ready");
        let result = f
            .reboot()
            .await
            .expect("actual QEMU acknowledged the owned guest hardware reset and continue");
        assert_eq!(result["rebooted"], true);
        assert!(child.0.try_wait().unwrap().is_none());
        assert_eq!(fs::read(&f.disk).unwrap(), before);
    }
}

#[cfg(all(test, windows))]
mod windows_transport_tests {
    use super::*;
    #[tokio::test]
    async fn native_private_named_pipe_negotiates_and_acknowledges_reset() {
        let name = format!("{:016x}", std::process::id());
        let address = format!(r"\\.\pipe\cua-qmp-{name}");
        // A default Windows pipe DACL can grant Everyone read access. The
        // successful fixture uses the same explicit owner-only boundary as VM
        // state, and local_control still checks that boundary independently.
        let server = crate::myflip_vm_access::test_private_qmp_pipe(&address);
        let peer = tokio::spawn(async move {
            server.connect().await.unwrap();
            let mut io = BufReader::new(server);
            io.get_mut()
                .write_all(b"{\"QMP\":{\"version\":{},\"capabilities\":[]}}\r\n")
                .await
                .unwrap();
            let mut methods = Vec::new();
            for _ in ["qmp_capabilities", "system_reset", "cont"] {
                let mut line = String::new();
                io.read_line(&mut line).await.unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                methods.push(request["execute"].as_str().unwrap().to_owned());
                io.get_mut()
                    .write_all(
                        format!("{}\r\n", json!({"id":request["id"],"return":{}})).as_bytes(),
                    )
                    .await
                    .unwrap();
            }
            methods
        });
        let state = QemuState {
            name: "fixture".into(),
            kind: "instance".into(),
            disk: PathBuf::new(),
            qmp_port: Some(1),
            qmp_socket: Some(format!("pipe:cua-qmp-{name}")),
            pid: Some(1),
        };
        let mut qmp = Qmp::connect(&state).await.unwrap();
        reset(&mut qmp).await.unwrap();
        assert_eq!(
            peer.await.unwrap(),
            ["qmp_capabilities", "system_reset", "cont"]
        );
        assert!(local_control("pipe:cua-qmp-invalid").await.is_err());
        assert!(local_control(r"pipe:cua-qmp-..\foreign").await.is_err());
    }
}
