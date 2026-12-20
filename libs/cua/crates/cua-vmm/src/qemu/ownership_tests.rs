//! Adversarial persisted-state tests. Each process we create is reaped through
//! its live child handle; the SDK must never signal it through stale state.
use super::*;

#[cfg(unix)]
#[test]
fn launch_shell_and_its_child_leave_the_host_service_process_group() {
    use std::io::BufRead;
    struct Fixture(std::process::Child);
    impl Drop for Fixture {
        fn drop(&mut self) {
            // EOF reaches the shim's finally block, which gracefully ends
            // and reaps its actual CPU-only Child. No orphan stand-ins.
            drop(self.0.stdin.take());
            let _ = self.0.wait();
        }
    }
    let script = "import os,subprocess,sys\nchild=subprocess.Popen(['sleep','300'])\ntry:\n print(os.getpid(),child.pid,flush=True)\n sys.stdin.buffer.read()\nfinally:\n child.terminate()\n child.wait()\n";
    let mut command = launch_shell();
    let child = command
        .as_std_mut()
        .args(["-c", "exec python3 -c \"$1\"", "shim", script])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut fixture = Fixture(child);
    let mut line = String::new();
    std::io::BufReader::new(fixture.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let ids: Vec<libc::pid_t> = line
        .split_whitespace()
        .map(|pid| pid.parse().unwrap())
        .collect();
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0] as u32, fixture.0.id());
    // SAFETY: read-only process-group queries while both fixture handles
    // remain unreaped; every process is an owned harmless CPU fixture.
    unsafe {
        assert_ne!(ids[0], libc::getpgrp());
        assert_eq!(libc::getpgid(ids[0]), ids[0]);
        assert_eq!(libc::getpgid(ids[1]), ids[0]);
    }
}

fn fixture(root: &Path) -> (QemuRuntime, QemuState) {
    let runtime = QemuRuntime::new(QemuConfig {
        root: root.to_path_buf(),
        graceful_stop: Duration::ZERO,
        ..Default::default()
    });
    std::fs::create_dir_all(root.join("vm")).unwrap();
    let disk = root.join("vm/disk.qcow2");
    std::fs::write(&disk, b"preserve this owned disk").unwrap();
    let state: QemuState = serde_json::from_value(serde_json::json!({
        "name":"vm", "kind":"instance", "arch":"x86_64", "os":"linux",
        "disk": disk, "disk_format":"qcow2", "firmware":{"type":"bios"},
        "cpus":1, "memory_mb":256, "created_at":1
    }))
    .unwrap();
    runtime.save(&state).unwrap();
    (runtime, state)
}

#[test]
fn old_state_without_birth_or_private_monitor_still_loads() {
    let temp = tempfile::tempdir().unwrap();
    let (_, state) = fixture(temp.path());
    assert!(state.process_birth.is_none());
    assert!(state.qmp_socket.is_none());
}

#[cfg(windows)]
#[tokio::test]
async fn newly_launched_qmp_pipe_gets_a_private_dacl_before_negotiation() {
    use std::os::windows::io::AsRawHandle;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let name = format!(
        "flip-sdk-qmp-test-{}-{}",
        std::process::id(),
        random_token(16)
    );
    let pipe = tokio::net::windows::named_pipe::ServerOptions::new()
        .first_pipe_instance(true)
        .create(format!(r"\\.\pipe\{name}"))
        .unwrap();
    let server = tokio::spawn(async move {
        pipe.connect().await.unwrap();
        let (read, mut write) = tokio::io::split(pipe);
        write.write_all(b"{\"QMP\":{}}\n").await.unwrap();
        let mut read = BufReader::new(read);
        let mut line = String::new();
        read.read_line(&mut line).await.unwrap();
        assert!(line.contains("qmp_capabilities"));
        // The client only negotiates after verifying and restricting the
        // actual opened pipe handle belonging to this native server.
        let handle = read.into_inner().unsplit(write);
        assert!(process_identity::pipe_security::security(handle.as_raw_handle().cast()).is_ok());
        let mut handle = handle;
        handle.write_all(b"{\"return\":{}}\n").await.unwrap();
    });
    let birth = process_identity::birth(std::process::id()).unwrap();
    let q = QmpClient::connect_launched(&format!("pipe:{name}"), std::process::id(), Some(&birth))
        .await
        .unwrap();
    assert_eq!(q.peer_pid, Some(std::process::id()));
    server.await.unwrap();
}

#[cfg(any(unix, windows))]
struct Child(std::process::Child);
#[cfg(any(unix, windows))]
impl Child {
    fn new() -> Self {
        #[cfg(unix)]
        let child = std::process::Command::new("sleep")
            .arg("300")
            .spawn()
            .unwrap();
        #[cfg(windows)]
        let child = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 300",
            ])
            .stdin(std::process::Stdio::null())
            .spawn()
            .unwrap();
        Self(child)
    }
    fn alive(&mut self) {
        assert!(
            self.0.try_wait().unwrap().is_none(),
            "unrelated PID was signalled"
        );
    }
}
#[cfg(any(unix, windows))]
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Native release qualification, run explicitly on each shipped OS using
/// its packaged QEMU. This is a disposable 32 MiB TCG control-plane fixture;
/// it never boots an OS, opens a GPU, or touches any existing VM.
#[cfg(any(unix, windows))]
#[tokio::test]
#[ignore = "requires the reviewed packaged QEMU via FLIP_SDK_QEMU_TEST_BINARY"]
async fn native_qemu_private_control_preserves_owned_disk() {
    let binary = std::env::var_os("FLIP_SDK_QEMU_TEST_BINARY").expect("set packaged QEMU path");
    let temp = tempfile::tempdir().unwrap();
    let ipc = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(ipc.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let (runtime, mut state) = fixture(temp.path());
    #[cfg(unix)]
    let addr = format!("unix:{}", ipc.path().join("q.sock").display());
    #[cfg(windows)]
    let addr = format!(
        "pipe:flip-sdk-native-qmp-{}-{}",
        std::process::id(),
        random_token(16)
    );
    let mut child = Child(
        std::process::Command::new(binary)
            .args([
                "-machine",
                "none",
                "-accel",
                "tcg",
                "-m",
                "32M",
                "-nodefaults",
                "-display",
                "none",
                "-S",
            ])
            .arg("-drive")
            .arg(format!(
                "file={},format=raw,if=none,id=disk0",
                state.disk.display()
            ))
            .arg("-qmp")
            .arg(if addr.starts_with("pipe:") {
                addr.clone()
            } else {
                format!("{addr},server=on,wait=off")
            })
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let birth = process_identity::birth(child.0.id()).expect("new native QEMU birth");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        child.alive();
        match QmpClient::connect_launched(&addr, child.0.id(), Some(&birth)).await {
            Ok(q) => {
                drop(q);
                break;
            }
            Err(e) if tokio::time::Instant::now() >= deadline => panic!("private native QMP: {e}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    state.pid = Some(child.0.id());
    state.process_birth = Some(birth);
    state.qmp_socket = Some(addr);
    runtime.save(&state).unwrap();
    runtime
        .stop("vm")
        .await
        .expect("same private, disk-proven QMP can quit its own QEMU");
    assert!(child.0.wait().unwrap().success());
    assert_eq!(
        std::fs::read(&state.disk).unwrap(),
        b"preserve this owned disk"
    );
    assert!(runtime.load("vm").unwrap().pid.is_none());
    runtime.delete("vm").await.unwrap();
    assert!(!state.disk.exists());
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn unknown_legacy_live_pid_preserves_process_and_disk_for_stop_and_delete() {
    let temp = tempfile::tempdir().unwrap();
    let (r, mut state) = fixture(temp.path());
    let mut child = Child::new();
    state.pid = Some(child.0.id());
    r.save(&state).unwrap();
    assert!(r.stop("vm").await.is_err());
    assert!(r.delete("vm").await.is_err());
    child.alive();
    assert_eq!(
        std::fs::read(&state.disk).unwrap(),
        b"preserve this owned disk"
    );
    assert!(r.state_path("vm").exists());
    assert!(QemuRuntime::is_running(&r.load("vm").unwrap()));
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn positively_foreign_pid_is_cleared_without_a_signal() {
    let temp = tempfile::tempdir().unwrap();
    let (r, mut state) = fixture(temp.path());
    let mut child = Child::new();
    state.pid = Some(child.0.id());
    state.process_birth = Some(process_identity::ProcessBirth::Windows {
        creation_filetime: 0,
    });
    r.save(&state).unwrap();
    assert!(!QemuRuntime::is_running(&state));
    r.stop("vm").await.unwrap();
    child.alive();
    assert!(r.load("vm").unwrap().pid.is_none());
    assert!(state.disk.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn foreign_pid_with_live_private_endpoint_refuses_start_before_any_mutation() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let ipc = tempfile::tempdir().unwrap();
    std::fs::set_permissions(ipc.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (r, mut state) = fixture(temp.path());
    let socket = ipc.path().join("live.sock");
    let _listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let mut unrelated = Child::new();
    state.pid = Some(unrelated.0.id());
    state.process_birth = Some(process_identity::ProcessBirth::Windows {
        creation_filetime: 0,
    });
    state.qmp_socket = Some(format!("unix:{}", socket.display()));
    r.save(&state).unwrap();
    let before = std::fs::read(r.state_path("vm")).unwrap();
    assert!(
        r.start(&StartSpec::new("vm", ImageSource::Existing))
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(r.state_path("vm")).unwrap(), before);
    assert_eq!(
        std::fs::read(&state.disk).unwrap(),
        b"preserve this owned disk"
    );
    assert!(!temp.path().join("vm/seed.iso").exists());
    unrelated.alive();
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn persisted_tpm_pid_never_authorizes_a_signal_or_record_removal() {
    let temp = tempfile::tempdir().unwrap();
    let mut unrelated = Child::new();
    let record = temp.path().join("swtpm.pid");
    std::fs::write(&record, unrelated.0.id().to_string()).unwrap();
    assert!(end_record(&record, temp.path()).await.is_err());
    assert!(record.exists());
    unrelated.alive();
}

#[cfg(unix)]
#[tokio::test]
async fn private_qmp_requires_this_exact_writable_disk_before_control() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    // A short path fits macOS's Unix socket pathname limit as well.
    let temp = tempfile::tempdir().unwrap();
    let socket_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(socket_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (r, mut state) = fixture(temp.path());
    let socket = socket_dir.path().join("q.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    state.qmp_socket = Some(format!("unix:{}", socket.display()));
    state.pid = Some(std::process::id());
    state.process_birth = process_identity::birth(std::process::id());
    r.save(&state).unwrap();
    let other = temp.path().join("foreign-disk");
    std::fs::write(&other, b"foreign disk").unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut read = BufReader::new(read);
        write.write_all(b"{\"QMP\":{}}\n").await.unwrap();
        let mut line = String::new();
        read.read_line(&mut line).await.unwrap();
        assert!(line.contains("qmp_capabilities"));
        write.write_all(b"{\"return\":{}}\n").await.unwrap();
        line.clear();
        read.read_line(&mut line).await.unwrap();
        assert!(line.contains("query-block"));
        let reply = serde_json::json!({"return":[{"device":"disk0","inserted":{"ro":false,"image":{"filename":other}}}]});
        write
            .write_all(format!("{reply}\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        assert_eq!(
            read.read_line(&mut line).await.unwrap(),
            0,
            "no power/quit command allowed against a foreign disk"
        );
    });
    assert!(r.stop("vm").await.is_err());
    server.await.unwrap();
    assert!(r.state_path("vm").exists());
    assert_eq!(
        std::fs::read(&state.disk).unwrap(),
        b"preserve this owned disk"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn private_qmp_rejects_owned_file_attached_as_a_foreign_data_device() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    // A short path fits macOS's Unix socket pathname limit as well.
    let temp = tempfile::tempdir().unwrap();
    let socket_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(socket_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (r, mut state) = fixture(temp.path());
    let socket = socket_dir.path().join("q.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    state.qmp_socket = Some(format!("unix:{}", socket.display()));
    state.pid = Some(std::process::id());
    state.process_birth = process_identity::birth(std::process::id());
    r.save(&state).unwrap();
    let other = state.disk.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut read = BufReader::new(read);
        write.write_all(b"{\"QMP\":{}}\n").await.unwrap();
        let mut line = String::new();
        read.read_line(&mut line).await.unwrap();
        assert!(line.contains("qmp_capabilities"));
        write.write_all(b"{\"return\":{}}\n").await.unwrap();
        line.clear();
        read.read_line(&mut line).await.unwrap();
        assert!(line.contains("query-block"));
        let reply = serde_json::json!({"return":[{"device":"foreign-data","inserted":{"ro":false,"image":{"filename":other}}}]});
        write
            .write_all(format!("{reply}\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        assert_eq!(
            read.read_line(&mut line).await.unwrap(),
            0,
            "no power/quit command allowed against a foreign disk"
        );
    });
    assert!(r.stop("vm").await.is_err());
    server.await.unwrap();
    assert!(r.state_path("vm").exists());
    assert_eq!(
        std::fs::read(&state.disk).unwrap(),
        b"preserve this owned disk"
    );
}

#[tokio::test]
async fn pending_launch_without_a_reported_pid_preserves_all_files() {
    let temp = tempfile::tempdir().unwrap();
    let (r, state) = fixture(temp.path());
    let record = state.disk.parent().unwrap().join("launch-owner.json");
    std::fs::write(&record, serde_json::to_vec(&state).unwrap()).unwrap();
    assert!(r.stop("vm").await.is_err());
    assert!(r.delete("vm").await.is_err());
    assert!(
        r.start(&StartSpec::new("vm", ImageSource::Existing))
            .await
            .is_err()
    );
    assert!(record.exists());
    assert_eq!(
        std::fs::read(&state.disk).unwrap(),
        b"preserve this owned disk"
    );
}

#[cfg(any(unix, windows))]
#[test]
fn known_spawn_failure_keeps_disk_and_allows_a_corrected_launch() {
    let temp = tempfile::tempdir().unwrap();
    let (_, state) = fixture(temp.path());
    let dir = state.disk.parent().unwrap();
    let record = launch_record_path(&state);
    {
        let _pending = PendingLaunchRecord::new(dir, &state).unwrap();
        assert!(
            std::process::Command::new(dir.join("missing-executable"))
                .spawn()
                .is_err()
        );
    }
    assert!(
        !record.exists(),
        "known pre-spawn failure must not poison future starts"
    );
    assert!(state.disk.exists());
    let mut child = Child::new();
    {
        let mut pending = PendingLaunchRecord::new(dir, &state).unwrap();
        pending.spawned = true;
    }
    assert!(
        record.exists(),
        "an actual spawned process retains its launch evidence"
    );
    child.alive();
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn failed_replacement_with_uncertain_stop_preserves_migration_state() {
    let temp = tempfile::tempdir().unwrap();
    let (runtime, mut state) = fixture(temp.path());
    let mut unrelated = Child::new();
    state.pid = Some(unrelated.0.id());
    state.process_birth = None;
    runtime.save(&state).unwrap();
    let stream = temp.path().join("relaunch.mig");
    std::fs::write(&stream, b"durable guest memory and device state").unwrap();
    assert!(
        runtime
            .finish_relaunch_attempt(
                &mut state,
                &stream,
                Err(VmmError::other("replacement failed"))
            )
            .await
            .is_err()
    );
    assert_eq!(
        std::fs::read(&stream).unwrap(),
        b"durable guest memory and device state"
    );
    assert_eq!(
        std::fs::read(&state.disk).unwrap(),
        b"preserve this owned disk"
    );
    unrelated.alive();
}
