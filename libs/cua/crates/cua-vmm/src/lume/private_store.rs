//! An isolated Lume store selected by the owner migration for its new Cua home.

use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VmmError};

use super::LumeClient;

const MARKER: &str = "owner-store.json";
#[cfg(target_os = "macos")]
const SERVER: &str = "owner-server.json";

#[derive(Deserialize, Serialize)]
struct Settings {
    port: u16,
}

/// The persisted loopback endpoint and storage of one private Lume instance.
pub struct Store {
    root: PathBuf,
    settings: Settings,
}

impl Store {
    /// Read the private-store marker in this provider's Lume directory.
    pub fn read(root: &Path) -> Result<Option<Self>> {
        match std::fs::read(root.join(MARKER)) {
            Ok(data) => {
                let settings: Settings = serde_json::from_slice(&data)?;
                if settings.port == 0 {
                    return Err(VmmError::invalid("the private Lume port must be nonzero"));
                }
                Ok(Some(Self {
                    root: root.into(),
                    settings,
                }))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Reserve the store identity before copying any VM. Its migration journal
    /// must be locked while this method runs. The listener is later opened by
    /// Lume, which is checked against the expected store before use.
    pub fn prepare(root: &Path) -> Result<Self> {
        if let Some(existing) = Self::read(root)? {
            return Ok(existing);
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let store = Self {
            root: root.into(),
            settings: Settings {
                port: listener.local_addr()?.port(),
            },
        };
        std::fs::create_dir_all(store.vm_dir())?;
        cua_home::write_private(&root.join(MARKER), &serde_json::to_vec(&store.settings)?)?;
        Ok(store)
    }

    /// The store exposed by this provider, separate from the user's Lume.
    pub fn vm_dir(&self) -> PathBuf {
        self.root.join("vms")
    }

    /// The loopback API address for this store.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.settings.port)
    }

    /// Refuse a server on the recorded port when it serves any other store.
    pub(super) async fn check_server(&self, client: &LumeClient) -> Result<()> {
        let expected = self.vm_dir().canonicalize()?;
        let locations = client.locations().await?;
        if let [(_, path)] = locations.as_slice()
            && path.canonicalize().is_ok_and(|path| path == expected)
        {
            return Ok(());
        }
        Err(VmmError::invalid(format!(
            "the server at {} does not provide the private Lume store {}",
            client.base(),
            expected.display()
        )))
    }

    pub(super) async fn lock_server(&self) -> Result<std::fs::File> {
        let path = self.root.join("owner-server.lock");
        tokio::task::spawn_blocking(move || {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(path)?;
            file.lock()?;
            Ok(file)
        })
        .await
        .map_err(|e| VmmError::other(e.to_string()))?
    }

    #[cfg(target_os = "macos")]
    pub(super) fn remember_server(&self, pid: u32) -> Result<()> {
        let process = ServerProcess::current(pid)
            .ok_or_else(|| VmmError::other("the private Lume server exited during startup"))?;
        cua_home::write_private(&self.root.join(SERVER), &serde_json::to_vec(&process)?)?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub(super) async fn stop_server(&self, client: &LumeClient) -> Result<()> {
        use std::time::Duration;

        let _lock = self.lock_server().await?;
        let path = self.root.join(SERVER);
        let process = match std::fs::read(&path) {
            Ok(data) => serde_json::from_slice::<ServerProcess>(&data)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !client.reachable().await => {
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        if client.reachable().await {
            self.check_server(client).await?;
            if !process.is_current() {
                return Err(VmmError::other("the private Lume server's process changed"));
            }
        }
        if process.is_current() {
            // SAFETY: the PID is positive and matches the saved process start time and uid.
            if unsafe { libc::kill(process.pid as libc::pid_t, libc::SIGTERM) } != 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ESRCH) {
                    return Err(e.into());
                }
            }
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while process.is_current() {
                if tokio::time::Instant::now() >= deadline {
                    return Err(VmmError::other("the private Lume server is still running"));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        std::fs::remove_file(path)?;
        Ok(())
    }
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct ServerProcess {
    pid: u32,
    started: (u64, u64),
    uid: u32,
}

#[cfg(target_os = "macos")]
impl ServerProcess {
    fn current(pid: u32) -> Option<Self> {
        use std::mem::{MaybeUninit, size_of};

        let number: libc::pid_t = pid.try_into().ok().filter(|&n| n > 0)?;
        let mut info = MaybeUninit::<libc::proc_bsdinfo>::uninit();
        let size = size_of::<libc::proc_bsdinfo>();
        // SAFETY: PROC_PIDTBSDINFO writes at most the supplied buffer size.
        let read = unsafe {
            libc::proc_pidinfo(
                number,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size as _,
            )
        };
        if read != size as i32 {
            return None;
        }
        // SAFETY: a complete proc_bsdinfo was written.
        let info = unsafe { info.assume_init() };
        if info.pbi_status == libc::SZOMB as u32 || info.pbi_uid != unsafe { libc::geteuid() } {
            return None;
        }
        Some(Self {
            pid,
            started: (info.pbi_start_tvsec, info.pbi_start_tvusec),
            uid: info.pbi_uid,
        })
    }

    fn is_current(&self) -> bool {
        Self::current(self.pid).as_ref() == Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_store_keeps_its_endpoint_across_retries() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("lume");
        assert!(Store::read(&root).unwrap().is_none());
        let first = Store::prepare(&root).unwrap();
        assert!(first.vm_dir().is_dir());
        assert_eq!(Store::prepare(&root).unwrap().url(), first.url());
        let runtime = super::super::LumeRuntime::new(super::super::LumeConfig {
            root,
            url: "http://127.0.0.1:7777".into(),
            ..Default::default()
        });
        assert_eq!(runtime.client().base(), first.url());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn undo_stops_only_the_process_recorded_for_the_private_store() {
        let home = tempfile::tempdir().unwrap();
        let store = Store::prepare(home.path()).unwrap();
        let client = LumeClient::new(store.url());
        let mut owned = tokio::process::Command::new("/bin/sleep");
        let mut owned = owned.arg("60").kill_on_drop(true).spawn().unwrap();
        let mut other = tokio::process::Command::new("/bin/sleep");
        let mut other = other.arg("60").kill_on_drop(true).spawn().unwrap();
        store.remember_server(owned.id().unwrap()).unwrap();
        store.stop_server(&client).await.unwrap();
        assert!(owned.wait().await.unwrap().code().is_none());
        assert!(other.try_wait().unwrap().is_none());
        other.kill().await.unwrap();
        store.stop_server(&client).await.unwrap();
    }
}
