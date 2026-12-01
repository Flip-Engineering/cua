//! The Windows provider keeps the HCS session in memory and the Space on disk.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use cua_microvm_init::{BootConfig, Identity, Request};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use super::{Guest, GuestAssets, RunningGuest, raw_to_vhdx};
use crate::exec::GuestExec;
use crate::microvm::agent::{Agent, VsockExec};
use crate::microvm::{BaseFormat, MicroVmConfig, MicroVmRuntime, rootfs};
use crate::runtime::{RootfsResolver, Runtime};
use crate::types::*;
use crate::{Result, VmmError};

#[derive(Deserialize, Serialize)]
struct Saved {
    base: String,
    boot: BootConfig,
    memory_mb: u64,
    cpus: u32,
    disk_gb: u32,
    ports: Vec<u16>,
    #[serde(default)]
    probes: Vec<Probe>,
}

struct Live {
    guest: RunningGuest,
    endpoints: Endpoints,
}

/// Use this runtime only in the restricted Windows service. The caller owns
/// service configuration, transport authentication and the directory's ACL.
pub struct HcsRuntime {
    service_sid: String,
    assets: GuestAssets,
    images: MicroVmRuntime,
    live: Mutex<HashMap<String, Live>>,
}

impl HcsRuntime {
    pub fn new(
        root: PathBuf,
        assets: GuestAssets,
        service_sid: String,
        resolver: Arc<dyn RootfsResolver>,
    ) -> Result<Self> {
        if !root.is_absolute() {
            return Err(VmmError::invalid(
                "the HCS runtime needs an absolute state directory",
            ));
        }
        Ok(Self {
            service_sid,
            assets,
            images: MicroVmRuntime::new(MicroVmConfig {
                root,
                resolver: Some(resolver),
                warm: false,
                ..MicroVmConfig::default()
            }),
            live: Mutex::new(HashMap::new()),
        })
    }

    /// Called by the restricted service after its request listener stops.
    pub async fn stop_all(&self) -> Result<()> {
        let running = std::mem::take(&mut *self.live.lock().await);
        let mut failure = None;
        let mut stops = tokio::task::JoinSet::new();
        for live in running.into_values() {
            stops.spawn(live.guest.stop());
        }
        while let Some(result) = stops.join_next().await {
            let result = result
                .map_err(|e| VmmError::other(e.to_string()))
                .and_then(|inner| inner);
            if let Err(error) = result {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.images.dir(name).join("hcs.json")
    }

    fn read(&self, name: &str) -> Result<Saved> {
        validate_name(name)?;
        let path = self.path(name);
        let data = fs::read(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                VmmError::NotFound(name.into())
            } else {
                e.into()
            }
        })?;
        Ok(serde_json::from_slice(&data)?)
    }

    async fn prepare(&self, spec: &StartSpec) -> Result<Saved> {
        let ImageSource::Oci { reference } = &spec.image else {
            return Err(VmmError::invalid(
                "an HCS Space needs an OCI root filesystem",
            ));
        };
        let (base, config) = self
            .images
            .ensure_rootfs(
                reference,
                spec.registry_auth.as_ref(),
                BaseFormat::Squashfs,
                spec.inject_spacesd.as_deref(),
            )
            .await?;
        let (mut boot, token) = MicroVmRuntime::workload(spec, &config)?;
        boot.identity = Some(Identity {
            hostname: Some(spec.name.clone()),
            token,
            ..Identity::default()
        });
        let saved = Saved {
            base,
            boot,
            memory_mb: spec.memory_mb.max(256),
            cpus: spec.cpus.max(1),
            disk_gb: spec
                .disk_size_gb
                .unwrap_or(crate::microvm::DEFAULT_DISK_GB)
                .max(1),
            ports: spec.ports.clone(),
            probes: spec.probes.clone(),
        };
        self.save(&spec.name, &saved)?;
        Ok(saved)
    }

    fn save(&self, name: &str, saved: &Saved) -> Result<()> {
        cua_home::write_private(&self.path(name), &serde_json::to_vec(saved)?)?;
        Ok(())
    }

    async fn disks(&self, name: &str, saved: &Saved) -> Result<(PathBuf, PathBuf)> {
        let directory = self.images.dir(name);
        let image = self
            .images
            .base_dir(&saved.base)
            .join(BaseFormat::Squashfs.file());
        let writable = directory.join("space.vhdx");
        let base = directory.join("base.vhdx");
        let result = (base.clone(), writable.clone());
        let size = u64::from(saved.disk_gb) << 30;
        tokio::task::spawn_blocking(move || {
            if !base.is_file() {
                raw_to_vhdx(&image, &base)?;
            }
            if !writable.is_file() {
                let stage = tempfile::tempdir_in(&directory)?;
                let raw = stage.path().join("scratch.ext4");
                rootfs::expand_template(rootfs::SCRATCH_TEMPLATE, &raw, size)?;
                raw_to_vhdx(&raw, &writable)?;
            }
            Ok(result)
        })
        .await
        .map_err(|e| VmmError::other(e.to_string()))?
    }

    fn instance(&self, name: &str, endpoints: Endpoints) -> Instance {
        Instance {
            name: name.into(),
            backend: self.kind(),
            status: Status::Running,
            endpoints,
            isolation: Isolation::Vm {
                accel: "hcs".into(),
            },
            arch: Some(Arch::X86_64),
        }
    }

    async fn stop_locked(&self, name: &str) -> Result<()> {
        let live = self.live.lock().await.remove(name);
        if let Some(live) = live {
            live.guest.stop().await?;
        }
        Ok(())
    }

    fn unsupported(op: &'static str) -> VmmError {
        VmmError::Unsupported { backend: "hcs", op }
    }

    async fn probes(
        agent: &Agent,
        spec: &StartSpec,
        probes: &[Probe],
        endpoints: &Endpoints,
    ) -> Result<()> {
        let deadline = tokio::time::Instant::now() + spec.ready_timeout;
        for probe in probes {
            loop {
                let ready = match probe {
                    Probe::Tcp { port } => agent.listening(*port).await.unwrap_or(false),
                    other => crate::probe::check(endpoints, other).await.unwrap_or(false),
                };
                if ready {
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(VmmError::Timeout {
                        name: spec.name.clone(),
                        secs: spec.ready_timeout.as_secs(),
                        detail: format!("probe {probe:?} never passed"),
                    });
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Runtime for HcsRuntime {
    fn kind(&self) -> BackendKind {
        BackendKind::Hcs
    }

    async fn start(&self, spec: &StartSpec) -> Result<Instance> {
        validate_name(&spec.name)?;
        reject_mounts(self.kind(), spec)?;
        reject_sidecars(self.kind(), spec)?;
        reject_gpu(self.kind(), spec, &[])?;
        if spec.effective_arch() != Arch::X86_64 || spec.pool_member {
            return Err(Self::unsupported(
                "warm pools or a guest architecture other than x86_64",
            ));
        }
        let network = crate::network::spec_settings(spec);
        if network.preset != crate::network::NetworkPreset::None || !network.custom.is_empty() {
            return Err(Self::unsupported("network access on this provider"));
        }
        let name = &spec.name;
        let lock = self.images.lock_for(name);
        let _guard = lock.lock().await;
        let mut saved = match self.read(name) {
            Ok(saved) => saved,
            Err(VmmError::NotFound(_)) => self.prepare(spec).await?,
            Err(e) => return Err(e),
        };
        if let Some(token) = crate::microvm::TOKEN_VARS
            .iter()
            .find_map(|k| spec.env.get(*k))
        {
            saved
                .boot
                .identity
                .get_or_insert_with(Identity::default)
                .token = Some(token.clone());
            self.save(name, &saved)?;
        }
        let old = self.live.lock().await.remove(name);
        if let Some(live) = old {
            if live
                .guest
                .agent()
                .request(&Request::Ping, Duration::from_secs(3))
                .await
                .is_ok()
            {
                let result = if let Some(identity) = &saved.boot.identity {
                    live.guest
                        .agent()
                        .request(&Request::Identity(identity.clone()), Duration::from_secs(5))
                        .await
                        .map(drop)
                } else {
                    Ok(())
                };
                let instance = self.instance(name, live.endpoints.clone());
                self.live.lock().await.insert(name.clone(), live);
                result?;
                return Ok(instance);
            }
            live.guest.stop().await?;
        }
        let (base, writable) = self.disks(name, &saved).await?;
        let guest = Guest {
            kernel: &self.assets.kernel,
            initrd: &self.assets.initrd,
            base: &base,
            writable: &writable,
            service_sid: &self.service_sid,
            memory_mb: saved.memory_mb,
            cpus: saved.cpus,
        };
        let id = Sha256::digest(self.images.dir(name).as_os_str().as_encoded_bytes());
        let id = format!("cua-hcs-{id:x}");
        let mut vm = RunningGuest::start(&id, &guest, saved.boot, spec.ready_timeout).await?;
        let mut ports = BTreeMap::new();
        for port in saved.ports {
            ports.insert(port, vm.publish(port).await?);
        }
        let endpoints = Endpoints {
            host: Ipv4Addr::LOCALHOST.to_string(),
            ports,
            ..Endpoints::default()
        };
        Self::probes(vm.agent(), spec, &saved.probes, &endpoints).await?;
        let instance = self.instance(name, endpoints.clone());
        self.live.lock().await.insert(
            name.clone(),
            Live {
                guest: vm,
                endpoints,
            },
        );
        Ok(instance)
    }

    async fn stop(&self, name: &str) -> Result<()> {
        validate_name(name)?;
        let lock = self.images.lock_for(name);
        let _guard = lock.lock().await;
        self.stop_locked(name).await
    }

    async fn resume(&self, name: &str) -> Result<Instance> {
        let mut spec = StartSpec::new(name, ImageSource::Existing);
        spec.network = Some(crate::network::NetworkSettings {
            preset: crate::network::NetworkPreset::None,
            ..Default::default()
        });
        self.start(&spec).await
    }

    async fn list(&self) -> Result<Vec<InstanceSummary>> {
        let entries = match fs::read_dir(self.images.instances()) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut vms = Vec::new();
        for entry in entries {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if self.path(&name).is_file() {
                vms.push(InstanceSummary {
                    status: self.status(&name).await?,
                    name,
                    backend: self.kind(),
                });
            }
        }
        Ok(vms)
    }

    async fn status(&self, name: &str) -> Result<Status> {
        self.read(name)?;
        let agent = self
            .live
            .lock()
            .await
            .get(name)
            .map(|vm| vm.guest.agent().clone());
        let Some(agent) = agent else {
            return Ok(Status::Stopped);
        };
        Ok(
            if agent
                .request(&Request::Ping, Duration::from_secs(3))
                .await
                .is_ok()
            {
                Status::Running
            } else {
                Status::Unknown("the HCS VM did not answer its agent".into())
            },
        )
    }

    async fn delete(&self, name: &str) -> Result<()> {
        validate_name(name)?;
        let lock = self.images.lock_for(name);
        let _guard = lock.lock().await;
        self.read(name)?;
        self.stop_locked(name).await?;
        fs::remove_dir_all(self.images.dir(name))?;
        Ok(())
    }

    async fn endpoints(&self, name: &str) -> Result<Endpoints> {
        self.live
            .lock()
            .await
            .get(name)
            .map(|vm| vm.endpoints.clone())
            .ok_or_else(|| VmmError::NotFound(name.into()))
    }

    async fn guest_exec(&self, name: &str) -> Result<Option<Arc<dyn GuestExec>>> {
        Ok(self.live.lock().await.get(name).map(|vm| {
            Arc::new(VsockExec {
                agent: vm.guest.agent().clone(),
            }) as Arc<dyn GuestExec>
        }))
    }

    async fn ensure_base(&self, _: &ImageSource, _: &str) -> Result<CheckpointInfo> {
        Err(Self::unsupported("prebuilt instances"))
    }

    async fn fork(&self, _: &str, _: &str) -> Result<()> {
        Err(Self::unsupported("fork"))
    }

    async fn checkpoint(&self, _: &str, _: &str) -> Result<CheckpointInfo> {
        Err(Self::unsupported("checkpoints"))
    }
}
