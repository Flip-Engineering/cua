//! Async QMP (QEMU Machine Protocol) client.
//!
//! Gives agentless access to a VM: framebuffer screenshots, keyboard/mouse
//! injection, power and pause control, and internal snapshots.

use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

type Reader = Box<dyn AsyncRead + Send + Unpin>;
type Writer = Box<dyn AsyncWrite + Send + Unpin>;

use crate::error::{Result, VmmError};

const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// `max-bandwidth` for migrations to a local file: 1 TiB/s, no limit.
const UNTHROTTLED: u64 = 1 << 40;

/// One negotiated QMP session.
pub struct QmpClient {
    reader: BufReader<Reader>,
    writer: Writer,
    /// Asynchronous events received while waiting for command replies.
    pub events: Vec<Value>,
    /// Native peer of this established private IPC session, never a saved PID.
    pub peer_pid: Option<u32>,
}

impl QmpClient {
    /// Connect to `addr` (`unix:<path>` for a unix socket, `pipe:<name>`
    /// for a Windows named pipe, else `127.0.0.1:port`) and negotiate
    /// capabilities.
    pub async fn connect(addr: &str) -> Result<Self> {
        Self::connect_impl(addr, None).await
    }

    pub(super) async fn connect_launched(
        addr: &str,
        pid: u32,
        birth: Option<&super::process_identity::ProcessBirth>,
    ) -> Result<Self> {
        Self::connect_impl(addr, birth.map(|birth| (pid, birth))).await
    }

    async fn connect_impl(
        addr: &str,
        launched: Option<(u32, &super::process_identity::ProcessBirth)>,
    ) -> Result<Self> {
        #[cfg(not(windows))]
        let _ = launched;
        let timed_out = |_| VmmError::Qmp(format!("connect to {addr} timed out"));
        let failed = |e: std::io::Error| VmmError::Qmp(format!("connect to {addr}: {e}"));
        #[cfg(windows)]
        if let Some(name) = addr.strip_prefix("pipe:") {
            let path = format!(r"\\.\pipe\{name}");
            let pipe = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    use std::os::windows::{fs::OpenOptionsExt, io::IntoRawHandle};
                    use windows_sys::Win32::Storage::FileSystem::{
                        FILE_FLAG_OVERLAPPED, READ_CONTROL, WRITE_DAC,
                    };
                    let pipe = if launched.is_some() {
                        // The owner can provision its new QEMU pipe before
                        // negotiation. Do not grant this right on reconnect.
                        std::fs::OpenOptions::new()
                            .access_mode(0x80000000 | 0x40000000 | READ_CONTROL | WRITE_DAC)
                            .custom_flags(FILE_FLAG_OVERLAPPED)
                            .open(&path)
                            .and_then(|file| unsafe {
                                tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(
                                    file.into_raw_handle(),
                                )
                            })
                    } else {
                        tokio::net::windows::named_pipe::ClientOptions::new().open(&path)
                    };
                    match pipe {
                        Ok(p) => return Ok(p),
                        // All instances busy: try again shortly.
                        Err(e) if e.raw_os_error() == Some(231) => {
                            tokio::time::sleep(Duration::from_millis(50)).await
                        }
                        Err(e) => return Err(e),
                    }
                }
            })
            .await
            .map_err(timed_out)?
            .map_err(failed)?;
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
            let mut pid = 0;
            // SAFETY: the connected pipe handle is live; pid is a writable DWORD.
            if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle().cast(), &mut pid) } == 0 {
                return Err(VmmError::Qmp("cannot identify QMP pipe server".into()));
            }
            if let Some((expected_pid, expected_birth)) = launched {
                if expected_pid != pid
                    || super::process_identity::ownership(Some(pid), Some(expected_birth))
                        != super::process_identity::Ownership::Matching
                {
                    return Err(VmmError::Qmp(
                        "new QMP pipe does not belong to this launch".into(),
                    ));
                }
                super::process_identity::pipe_security::secure_launched(
                    pipe.as_raw_handle().cast(),
                )
                .map_err(|_| VmmError::Qmp("cannot make new QMP pipe private".into()))?;
            }
            super::process_identity::pipe_security::security(pipe.as_raw_handle().cast()).map_err(
                |_| VmmError::Qmp("QMP pipe is not private to its current owner".into()),
            )?;
            let (r, w) = tokio::io::split(pipe);
            let mut q = Self::negotiate(Box::new(r), Box::new(w)).await?;
            q.peer_pid = Some(pid);
            return Ok(q);
        }
        #[cfg(unix)]
        let mut peer_pid = None;
        #[cfg(not(unix))]
        let peer_pid = None;
        let (r, w): (Reader, Writer) = match addr.strip_prefix("unix:") {
            #[cfg(unix)]
            Some(path) => {
                let stream = tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::net::UnixStream::connect(path),
                )
                .await
                .map_err(timed_out)?
                .map_err(failed)?;
                use std::os::fd::AsRawFd;
                let cred = stream.peer_cred().map_err(failed)?;
                if cred.uid() != unsafe { libc::geteuid() } {
                    return Err(VmmError::Qmp(
                        "private QMP peer belongs to another user".into(),
                    ));
                }
                #[cfg(target_os = "linux")]
                {
                    peer_pid = stream
                        .peer_cred()
                        .ok()
                        .and_then(|cred| cred.pid())
                        .and_then(|p| u32::try_from(p).ok());
                }
                #[cfg(target_os = "macos")]
                {
                    let mut pid: libc::pid_t = 0;
                    let mut size = std::mem::size_of_val(&pid) as libc::socklen_t;
                    // SAFETY: connected socket and a correctly sized writable pid.
                    if unsafe {
                        libc::getsockopt(
                            stream.as_raw_fd(),
                            0,
                            libc::LOCAL_PEERPID,
                            (&mut pid as *mut libc::pid_t).cast(),
                            &mut size,
                        )
                    } == 0
                    {
                        peer_pid = u32::try_from(pid).ok();
                    }
                }
                #[cfg(not(target_os = "macos"))]
                let _ = stream.as_raw_fd();
                let (r, w) = stream.into_split();
                (Box::new(r), Box::new(w))
            }
            #[cfg(not(unix))]
            Some(_) => {
                return Err(VmmError::Qmp(format!(
                    "{addr}: unix sockets are for Unix hosts"
                )));
            }
            None => {
                let stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
                    .await
                    .map_err(timed_out)?
                    .map_err(failed)?;
                let (r, w) = stream.into_split();
                (Box::new(r), Box::new(w))
            }
        };
        let mut q = Self::negotiate(r, w).await?;
        q.peer_pid = peer_pid;
        Ok(q)
    }

    async fn negotiate(r: Reader, w: Writer) -> Result<Self> {
        let mut c = Self {
            reader: BufReader::new(r),
            writer: w,
            events: Vec::new(),
            peer_pid: None,
        };
        let greeting = c.read_msg().await?;
        if greeting.get("QMP").is_none() {
            return Err(VmmError::Qmp(format!("unexpected greeting: {greeting}")));
        }
        c.execute("qmp_capabilities", None).await?;
        Ok(c)
    }

    /// Connect, retrying until `timeout` (QEMU opens the socket slightly after
    /// the process starts).
    pub async fn connect_retry(addr: &str, timeout: Duration) -> Result<Self> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match Self::connect(addr).await {
                Ok(c) => return Ok(c),
                Err(e) if tokio::time::Instant::now() >= deadline => return Err(e),
                Err(_) => tokio::time::sleep(Duration::from_millis(250)).await,
            }
        }
    }

    async fn read_msg(&mut self) -> Result<Value> {
        let mut line = String::new();
        let n = tokio::time::timeout(IO_TIMEOUT, self.reader.read_line(&mut line))
            .await
            .map_err(|_| VmmError::Qmp("timed out waiting for QEMU".into()))??;
        if n == 0 {
            return Err(VmmError::Qmp("connection closed by QEMU".into()));
        }
        Ok(serde_json::from_str(&line)?)
    }

    /// Execute a command and return its `return` value.
    pub async fn execute(&mut self, command: &str, arguments: Option<Value>) -> Result<Value> {
        let msg = encode(command, arguments);
        self.writer.write_all(msg.as_bytes()).await?;
        self.writer.flush().await?;
        loop {
            let v = self.read_msg().await?;
            if v.get("event").is_some() {
                self.events.push(v);
                continue;
            }
            return decode_reply(v);
        }
    }

    /// Run a human-monitor (HMP) command; returns its text output.
    pub async fn hmp(&mut self, command_line: &str) -> Result<String> {
        let v = self
            .execute(
                "human-monitor-command",
                Some(json!({ "command-line": command_line })),
            )
            .await?;
        Ok(v.as_str().unwrap_or_default().to_string())
    }

    /// `query-status` → e.g. `"running"`, `"paused"`, `"shutdown"`.
    pub async fn status(&mut self) -> Result<String> {
        let v = self.execute("query-status", None).await?;
        Ok(v.get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string())
    }

    /// Save the framebuffer to a PNG file (path is on the host).
    pub async fn screendump(&mut self, path: &Path) -> Result<()> {
        self.execute(
            "screendump",
            Some(json!({ "filename": path.display().to_string(), "format": "png" })),
        )
        .await?;
        Ok(())
    }

    /// Press and release a combination of QEMU qcodes (e.g. `["ctrl","alt","delete"]`).
    pub async fn send_keys(&mut self, qcodes: &[&str]) -> Result<()> {
        let keys: Vec<Value> = qcodes
            .iter()
            .map(|k| json!({"type": "qcode", "data": k}))
            .collect();
        self.execute("send-key", Some(json!({ "keys": keys })))
            .await?;
        Ok(())
    }

    /// Move the absolute pointer (`x`,`y` in 0..=32767 tablet units) and
    /// optionally click `button` (`left`/`right`/`middle`).
    pub async fn pointer(&mut self, x: u32, y: u32, button: Option<&str>) -> Result<()> {
        let mut events = vec![
            json!({"type": "abs", "data": {"axis": "x", "value": x}}),
            json!({"type": "abs", "data": {"axis": "y", "value": y}}),
        ];
        if let Some(b) = button {
            events.push(json!({"type": "btn", "data": {"down": true, "button": b}}));
        }
        self.execute("input-send-event", Some(json!({ "events": events })))
            .await?;
        if let Some(b) = button {
            let up = json!([{"type": "btn", "data": {"down": false, "button": b}}]);
            self.execute("input-send-event", Some(json!({ "events": up })))
                .await?;
        }
        Ok(())
    }

    /// ACPI power button.
    pub async fn system_powerdown(&mut self) -> Result<()> {
        self.execute("system_powerdown", None).await.map(|_| ())
    }
    /// Pause vCPUs.
    pub async fn stop(&mut self) -> Result<()> {
        self.execute("stop", None).await.map(|_| ())
    }
    /// Resume vCPUs.
    pub async fn cont(&mut self) -> Result<()> {
        self.execute("cont", None).await.map(|_| ())
    }
    /// Terminate QEMU immediately.
    pub async fn quit(&mut self) -> Result<()> {
        // The connection may drop before the reply arrives.
        match self.execute("quit", None).await {
            Ok(_) | Err(VmmError::Qmp(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Internal snapshot of RAM + device state + disks (`savevm`). HMP reports
    /// failures as text, so non-empty output is treated as an error.
    pub async fn savevm(&mut self, name: &str) -> Result<()> {
        hmp_ok(self.hmp(&format!("savevm {name}")).await?)
    }
    pub async fn loadvm(&mut self, name: &str) -> Result<()> {
        hmp_ok(self.hmp(&format!("loadvm {name}")).await?)
    }
    pub async fn delvm(&mut self, name: &str) -> Result<()> {
        hmp_ok(self.hmp(&format!("delvm {name}")).await?)
    }

    /// Migration capabilities this QEMU knows (`query-migrate-capabilities`).
    pub async fn migrate_capabilities(&mut self) -> Result<Vec<String>> {
        let v = self.execute("query-migrate-capabilities", None).await?;
        Ok(v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|c| c.get("capability").and_then(Value::as_str))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Sets migration capabilities (`migrate-set-capabilities`).
    pub async fn set_migrate_capabilities(&mut self, caps: &[(&str, bool)]) -> Result<()> {
        let caps: Vec<Value> = caps
            .iter()
            .map(|(c, on)| json!({"capability": c, "state": on}))
            .collect();
        self.execute(
            "migrate-set-capabilities",
            Some(json!({ "capabilities": caps })),
        )
        .await
        .map(|_| ())
    }

    /// Writes the VM's state to `path` (`migrate` to a `file:` URI) and
    /// waits for it. The VM is left paused (`postmigrate`). Unthrottled:
    /// QEMU caps migration at 128 MiB/s by default, sized for networks.
    pub async fn migrate_to_file(&mut self, path: &Path, timeout: Duration) -> Result<()> {
        self.execute(
            "migrate-set-parameters",
            Some(json!({ "max-bandwidth": UNTHROTTLED })),
        )
        .await?;
        self.execute(
            "migrate",
            Some(json!({ "uri": format!("file:{}", path.display()) })),
        )
        .await?;
        self.wait_migration(timeout).await
    }

    /// Loads state written by [`Self::migrate_to_file`] into a QEMU started
    /// with `-incoming defer`, and waits for it. The VM is left paused.
    pub async fn migrate_from_file(&mut self, path: &Path, timeout: Duration) -> Result<()> {
        self.execute(
            "migrate-incoming",
            Some(json!({ "uri": format!("file:{}", path.display()) })),
        )
        .await?;
        self.wait_migration(timeout).await
    }

    async fn wait_migration(&mut self, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let v = self.execute("query-migrate", None).await?;
            match migration_outcome(&v) {
                Some(Ok(())) => return Ok(()),
                Some(Err(e)) => return Err(VmmError::Qmp(e)),
                None => {}
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(VmmError::Qmp(format!(
                    "migration did not finish in {}s: {v}",
                    timeout.as_secs()
                )));
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

/// `query-migrate`'s outcome: `None` while it runs (or before an incoming
/// one starts), `Some(Err)` when it failed.
pub fn migration_outcome(v: &Value) -> Option<std::result::Result<(), String>> {
    match v.get("status").and_then(Value::as_str) {
        Some("completed") => Some(Ok(())),
        Some(s @ ("failed" | "cancelled")) => Some(Err(format!(
            "migration {s}: {}",
            v.get("error-desc")
                .and_then(Value::as_str)
                .unwrap_or("no detail")
        ))),
        _ => None,
    }
}

fn hmp_ok(out: String) -> Result<()> {
    let t = out.trim();
    if t.is_empty() {
        Ok(())
    } else {
        Err(VmmError::Qmp(t.to_string()))
    }
}

/// Encode one QMP command line.
pub fn encode(command: &str, arguments: Option<Value>) -> String {
    let mut msg = json!({ "execute": command });
    if let Some(a) = arguments {
        msg["arguments"] = a;
    }
    format!("{msg}\n")
}

/// Turn a QMP reply into `Ok(return)` / `Err(error.desc)`.
pub fn decode_reply(v: Value) -> Result<Value> {
    if let Some(err) = v.get("error") {
        let class = err.get("class").and_then(Value::as_str).unwrap_or("Error");
        let desc = err
            .get("desc")
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        return Err(VmmError::Qmp(format!("{class}: {desc}")));
    }
    Ok(v.get("return").cloned().unwrap_or(Value::Null))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn encodes_commands_with_and_without_arguments() {
        assert_eq!(encode("stop", None), "{\"execute\":\"stop\"}\n");
        let e = encode("screendump", Some(json!({"filename": "/x.png"})));
        let v: Value = serde_json::from_str(&e).unwrap();
        assert_eq!(v["arguments"]["filename"], "/x.png");
    }

    #[test]
    fn migration_outcomes() {
        assert_eq!(migration_outcome(&json!({})), None);
        assert_eq!(migration_outcome(&json!({"status": "active"})), None);
        assert_eq!(
            migration_outcome(&json!({"status": "completed"})),
            Some(Ok(()))
        );
        let e = migration_outcome(&json!({"status": "failed", "error-desc": "no space"}))
            .unwrap()
            .unwrap_err();
        assert!(e.contains("no space"), "{e}");
    }

    #[test]
    fn decodes_errors() {
        let err =
            decode_reply(json!({"error": {"class": "GenericError", "desc": "nope"}})).unwrap_err();
        assert!(err.to_string().contains("GenericError: nope"));
        assert_eq!(
            decode_reply(json!({"return": {"status": "running"}})).unwrap()["status"],
            "running"
        );
    }

    /// QMP over a unix socket (how a VM's QMP listens on a Unix host).
    #[cfg(unix)]
    #[tokio::test]
    async fn client_connects_over_a_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qmp.sock");
        let l = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r);
            w.write_all(b"{\"QMP\": {\"version\": {}, \"capabilities\": []}}\n")
                .await
                .unwrap();
            let mut line = String::new();
            while r.read_line(&mut line).await.unwrap() > 0 {
                let v: Value = serde_json::from_str(&line).unwrap();
                let reply = match v["execute"].as_str().unwrap() {
                    "qmp_capabilities" => json!({"return": {}}),
                    _ => json!({"return": {"status": "running", "running": true}}),
                };
                w.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
                line.clear();
            }
        });
        let mut c = QmpClient::connect(&format!("unix:{}", path.display()))
            .await
            .unwrap();
        assert_eq!(c.status().await.unwrap(), "running");
        assert!(
            QmpClient::connect(&format!("unix:{}", dir.path().join("none").display()))
                .await
                .is_err()
        );
    }

    /// Fake QMP server: greeting, capabilities, an interleaved event, replies.
    #[tokio::test]
    async fn client_negotiates_and_skips_events() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r);
            w.write_all(b"{\"QMP\": {\"version\": {}, \"capabilities\": []}}\n")
                .await
                .unwrap();
            let mut line = String::new();
            while r.read_line(&mut line).await.unwrap() > 0 {
                let v: Value = serde_json::from_str(&line).unwrap();
                let reply = match v["execute"].as_str().unwrap() {
                    "qmp_capabilities" => json!({"return": {}}),
                    "query-status" => {
                        w.write_all(b"{\"event\": \"RESUME\", \"timestamp\": {}}\n")
                            .await
                            .unwrap();
                        json!({"return": {"status": "running", "running": true}})
                    }
                    "human-monitor-command" => {
                        json!({"return": "Error: no block device can store vmstate\r\n"})
                    }
                    _ => json!({"error": {"class": "CommandNotFound", "desc": "x"}}),
                };
                w.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
                line.clear();
            }
        });
        let mut c = QmpClient::connect(&addr).await.unwrap();
        assert_eq!(c.status().await.unwrap(), "running");
        assert_eq!(c.events.len(), 1);
        assert!(
            c.savevm("x")
                .await
                .unwrap_err()
                .to_string()
                .contains("vmstate")
        );
        assert!(c.execute("bogus", None).await.is_err());
    }
}
