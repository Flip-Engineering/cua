//! An isolated Lume store selected by the owner migration for its new Cua home.

use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VmmError};

use super::LumeClient;

const MARKER: &str = "owner-store.json";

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
}
