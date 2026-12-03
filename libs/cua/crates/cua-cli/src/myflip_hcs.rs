//! My Flip's owner-facing HCS installer and the SCM worker it installs.

use std::fs;
use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::os::windows::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Args as ClapArgs, Subcommand};
use cua_sdk::{Cua, CuaError};
use cua_vmm::microvm::hcs::{
    ComputeCore, GuestAssets, HcsRuntime,
    platform::{FeatureChange, Provisioned},
    security::{self, Sid},
    service::{self, Service},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{
    IsUserAnAdmin, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

type Result<T> = std::result::Result<T, CuaError>;
const SERVICE_ARGUMENT: &str = "__myflip-hcs-service";

#[derive(Debug, Subcommand)]
pub enum Action {
    /// Install the restricted VM provider. Exits 11 if Windows needs to restart.
    Configure(Options),
    /// Remove this provider's Windows changes and retain its Space disks.
    Undo(Options),
    /// Verify the packaged HCS provider can enforce the required host policy.
    #[command(hide = true)]
    CheckRelease,
}

#[derive(Debug, ClapArgs)]
pub struct Options {
    /// The owner's Cua updater state directory.
    #[arg(long)]
    state: PathBuf,
    /// The staged, verified release directory.
    #[arg(long)]
    release: PathBuf,
    /// Windows account that owns the connector.
    #[arg(long)]
    owner: String,
    #[arg(long, hide = true)]
    elevated_helper: bool,
}

#[derive(Serialize, Deserialize)]
struct Worker {
    sid: String,
    kernel: PathBuf,
    initrd: PathBuf,
    port: u16,
    token: String,
}

struct Install {
    owner: Sid,
    name: String,
    root: PathBuf,
}

impl Install {
    fn at(account: &str) -> Result<Self> {
        let owner = Sid::lookup_owner(account).map_err(native)?;
        let key = format!("{:x}", Sha256::digest(owner.as_str().as_bytes()));
        let name = format!("FlipMyFlipHcs-{}", &key[..24]);
        let root = security::program_data().map_err(native)?.join(&name);
        Ok(Self { owner, name, root })
    }

    fn service(&self) -> Result<Service> {
        let exe = self.root.join("bin/cua.exe");
        let config = self.root.join("bin/provider.json");
        let command = format!(
            "{} {} {} {}",
            quote(exe.as_os_str())?,
            SERVICE_ARGUMENT,
            self.name,
            quote(config.as_os_str())?
        );
        Service::new(self.name.clone(), command).map_err(native)
    }

    fn configure(&self, release: &Path) -> Result<i32> {
        let source = fs::read(release.join("cua.exe")).map_err(local)?;
        let running_binary = std::env::current_exe().map_err(local)?;
        if fs::read(running_binary).map_err(local)? != source {
            return Err(local(
                "configure must run from the same verified staged Cua release",
            ));
        }
        security::directory(&self.root, None, None).map_err(native)?;
        let feature = FeatureChange::open(&self.root).map_err(native)?;
        if feature.configure().map_err(native)? == Provisioned::RestartNeeded {
            return Ok(11);
        }
        let service = self.service()?;
        service.install().map_err(native)?;
        let sid = Sid::lookup(service.account()).map_err(native)?;
        cua_home::write_private(&self.root.join("service-sid"), sid.as_str().as_bytes())
            .map_err(local)?;
        let membership = self.root.join("hyperv-grant");
        if !security::hyperv_member(&sid).map_err(native)? {
            cua_home::write_private(&membership, sid.as_str().as_bytes()).map_err(local)?;
            security::set_hyperv_member(&sid, true).map_err(native)?;
        }

        let bin = self.root.join("bin");
        security::directory(&bin, Some((&sid, false)), None).map_err(native)?;
        security::directory(&self.root.join("guest-assets"), Some((&sid, false)), None)
            .map_err(native)?;
        let assets = GuestAssets::install(release, &self.root).map_err(native)?;
        let runtime = self.root.join("runtime");
        if runtime.try_exists().map_err(local)? {
            security::change_service_access(&runtime, &sid, true, true).map_err(native)?;
        } else {
            security::directory(&runtime, Some((&sid, true)), None).map_err(native)?;
        }
        security::directory(
            &self.root.join("client"),
            Some((&sid, true)),
            Some(&self.owner),
        )
        .map_err(native)?;
        let live = bin.join("provider.json");
        let mut previous = match fs::read(&live) {
            Ok(raw) => Some(serde_json::from_slice::<Worker>(&raw).map_err(local)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(local(e)),
        };
        let exe = bin.join("cua.exe");
        let needs_copy = !fs::read(&exe).is_ok_and(|current| current == source);
        let changed = previous
            .as_ref()
            .is_none_or(|p| p.kernel != assets.kernel || p.initrd != assets.initrd);
        if needs_copy || changed {
            service.stop().map_err(native)?;
            if needs_copy {
                cua_home::write_private(&exe, &source).map_err(local)?;
            }
            let worker = match previous.take() {
                Some(worker) => Worker {
                    kernel: assets.kernel,
                    initrd: assets.initrd,
                    ..worker
                },
                None => Worker {
                    sid: sid.as_str().to_owned(),
                    kernel: assets.kernel,
                    initrd: assets.initrd,
                    port: TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                        .and_then(|socket| socket.local_addr())
                        .map_err(local)?
                        .port(),
                    token: cua_daemon::random_token(),
                },
            };
            cua_home::write_private(&live, &serde_json::to_vec(&worker).map_err(local)?)
                .map_err(local)?;
        }
        service.start().map_err(native)?;
        Ok(0)
    }

    fn undo(&self) -> Result<i32> {
        if !self.root.try_exists().map_err(local)? {
            return Ok(0);
        }
        security::directory(&self.root, None, None).map_err(native)?;
        let feature = FeatureChange::open(&self.root).map_err(native)?;
        let service = self.service()?;
        service.stop().map_err(native)?;
        let membership = self.root.join("hyperv-grant");
        if membership.is_file() {
            // The journal was written before adding precisely this virtual account.
            let sid =
                Sid::parse(&fs::read_to_string(&membership).map_err(local)?).map_err(native)?;
            security::set_hyperv_member(&sid, false).map_err(native)?;
            fs::remove_file(&membership).map_err(local)?;
        }
        let bin = self.root.join("bin");
        let runtime = self.root.join("runtime");
        if runtime.try_exists().map_err(local)? {
            let sid =
                Sid::parse(&fs::read_to_string(self.root.join("service-sid")).map_err(local)?)
                    .map_err(native)?;
            security::change_service_access(&runtime, &sid, true, false).map_err(native)?;
        }
        service.delete().map_err(native)?;
        for directory in [
            &bin,
            &self.root.join("client"),
            &self.root.join("guest-assets"),
        ] {
            match fs::remove_dir_all(directory) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(local(e)),
            }
        }
        let restart = feature.undo().map_err(native)?;
        if restart {
            eprintln!("Windows needs to restart to finish restoring Virtual Machine Platform");
        }
        Ok(0)
    }
}

pub async fn run(action: Action) -> Result<i32> {
    let (configure, options) = match action {
        Action::Configure(options) => (true, options),
        Action::Undo(options) => (false, options),
        Action::CheckRelease => return check_release().map(|()| 0),
    };
    if !options.state.is_absolute() || !options.release.is_absolute() {
        return Err(CuaError::InvalidArgument(
            "the state and release paths must be absolute".into(),
        ));
    }
    if configure {
        // Reject an ineligible build before asking for elevation or opening the feature journal.
        check_release()?;
    }
    let install = Install::at(&options.owner)?;
    let admin = is_admin();
    if options.elevated_helper && !admin {
        return Err(local(
            "the Windows setup helper needs approval through User Account Control",
        ));
    }
    let policy_path = options.state.join("host-policy.json");
    let client_path = options.state.join("client/daemon.json");
    let discovery = install.root.join("client/daemon.json");
    let home = discovery.parent().expect("client discovery parent");
    let policy = serde_json::json!({
        "provide_spaces": true,
        "sharing": false,
        "share_desktop": false,
        "spaces_daemon": {"socket": "", "cua_home": home}
    });
    let existing = if options.elevated_helper {
        false
    } else {
        match fs::read(&policy_path) {
            Ok(raw) => {
                let value: serde_json::Value = serde_json::from_slice(&raw).map_err(local)?;
                if value != policy {
                    return Err(local(
                        "the state directory already has a different host policy",
                    ));
                }
                true
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(local(e)),
        }
    };
    let code = if admin {
        if configure {
            install.configure(&options.release)?
        } else {
            install.undo()?
        }
    } else {
        elevate(configure, &options)?
    };
    if code != 0 || options.elevated_helper {
        return Ok(code);
    }
    if configure {
        let bytes = fs::read(&discovery).map_err(local)?;
        let daemon: cua_daemon::Discovery = serde_json::from_slice(&bytes).map_err(local)?;
        let url = daemon
            .loopback_url
            .filter(|url| url.starts_with("http://127.0.0.1:"))
            .ok_or_else(|| local("the dedicated daemon has no loopback discovery URL"))?;
        let token = daemon
            .token
            .filter(|token| !token.is_empty())
            .ok_or_else(|| local("the dedicated daemon has no owner token"))?;
        Cua::connect(Some(url), Some(token))?.info().await?;
        cua_home::write_private(&client_path, &bytes).map_err(local)?;
        cua_home::write_private(&policy_path, &serde_json::to_vec(&policy).map_err(local)?)
            .map_err(local)?;
    } else if existing {
        for path in [policy_path, client_path] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(local(e)),
            }
        }
    }
    Ok(0)
}

fn check_release() -> Result<()> {
    use cua_vmm::network::{NetworkSupport, Placement, network_support};
    if !matches!(
        network_support(cua_vmm::BackendKind::Hcs, "windows", Placement::Local),
        NetworkSupport::Enforced { .. }
    ) {
        return Err(CuaError::Unsupported(
            "the My Flip HCS provider needs enforced internet-only networking".into(),
        ));
    }
    Ok(())
}

/// Invoked before Cua starts workers or reads the interactive user's settings.
pub fn maybe_serve() -> Option<Result<()>> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(SERVICE_ARGUMENT)) {
        return None;
    }
    Some((|| {
        let name = args
            .next()
            .and_then(|s| s.into_string().ok())
            .ok_or_else(|| local("missing service name"))?;
        let path = args
            .next()
            .map(PathBuf::from)
            .ok_or_else(|| local("missing service configuration"))?;
        let root = security::program_data().map_err(native)?.join(&name);
        if !name.starts_with("FlipMyFlipHcs-")
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || path != root.join("bin/provider.json")
        {
            return Err(local("invalid My Flip service invocation"));
        }
        let home = root.join("runtime");
        // SAFETY: this runs before Cua creates threads or initializes other components.
        unsafe {
            std::env::set_var("CUA_HOME", &home);
            std::env::set_var("CUA_TELEMETRY", "0");
        }
        service::dispatch(&name, move |ready, mut stop| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(async move {
                ComputeCore::load()?.basic_properties()?;
                let worker: Worker = serde_json::from_slice(&fs::read(path)?)?;
                let local = Arc::new(HcsRuntime::new(
                    home.join("vmm/hcs"),
                    GuestAssets {
                        kernel: worker.kernel,
                        initrd: worker.initrd,
                    },
                    worker.sid,
                    cua_image::RootfsLayerResolver::shared(),
                )?);
                let runtime = cua_daemon::Runtime::new(cua_daemon::RuntimeConfig {
                    state_dir: Some(home.join("sandboxes")),
                    spaces_home: Some(home),
                    vmm: Some(Arc::new(cua_daemon::local::VmmLocal::myflip_hcs(
                        local.clone(),
                    ))),
                    providers: Some(Vec::new()),
                    ..Default::default()
                })
                .map_err(|e| cua_vmm::VmmError::other(e.to_string()))?;
                let handle = cua_daemon::server::start(
                    runtime,
                    cua_daemon::server::ServerConfig {
                        socket_path: None,
                        loopback: Some((Ipv4Addr::LOCALHOST, worker.port).into()),
                        token: worker.token,
                        discovery_path: Some(root.join("client/daemon.json")),
                        bridge_ticket_ttl: cua_daemon::server::ServerConfig::default_paths()
                            .bridge_ticket_ttl,
                    },
                )
                .await
                .map_err(|e| cua_vmm::VmmError::other(e.to_string()))?;
                ready.running()?;
                let mut shutdown = handle.shutdown_trigger().subscribe();
                tokio::select! {
                    _ = stop.wait_for(|stop| *stop) => handle.shutdown(),
                    _ = shutdown.changed() => {}
                }
                ready.stopping()?;
                handle.wait().await;
                local.stop_all().await
            })
        })
        .map_err(native)
    })())
}

fn is_admin() -> bool {
    // SAFETY: reads membership of the current token.
    unsafe { IsUserAnAdmin() != 0 }
}

fn elevate(configure: bool, options: &Options) -> Result<i32> {
    let exe = std::env::current_exe().map_err(local)?;
    let executable: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
    let verb: Vec<u16> = "runas".encode_utf16().chain([0]).collect();
    let action = if configure { "configure" } else { "undo" };
    let args = format!(
        "host myflip-hcs {action} --elevated-helper --state {} --release {} --owner {}",
        quote(options.state.as_os_str())?,
        quote(options.release.as_os_str())?,
        quote(std::ffi::OsStr::new(&options.owner))?,
    );
    let parameters: Vec<u16> = args.encode_utf16().chain([0]).collect();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: executable.as_ptr(),
        lpParameters: parameters.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: all NUL-terminated inputs remain live through ShellExecuteExW.
    if unsafe { ShellExecuteExW(&mut info) } == 0 || info.hProcess.is_null() {
        return Err(local(io::Error::last_os_error()));
    }
    let mut code = 1;
    // SAFETY: the shell returned a process handle. Wait and close the handle once.
    let status = unsafe {
        WaitForSingleObject(info.hProcess, INFINITE);
        let ok = GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        ok
    };
    if status == 0 {
        return Err(local(io::Error::last_os_error()));
    }
    Ok(code as i32)
}

fn quote(arg: &std::ffi::OsStr) -> Result<String> {
    let text = arg
        .to_str()
        .ok_or_else(|| local("Windows service arguments must be Unicode"))?;
    if text.contains(['"', '\0']) {
        return Err(local(
            "Windows service arguments must not contain quotes or NUL",
        ));
    }
    let trailing = text.bytes().rev().take_while(|b| *b == b'\\').count();
    Ok(format!("\"{text}{}\"", "\\".repeat(trailing)))
}

fn native(error: cua_vmm::VmmError) -> CuaError {
    local(error)
}

fn local(error: impl std::fmt::Display) -> CuaError {
    CuaError::Internal(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ineligible_configure_refuses_before_owner_lookup_or_state_creation() {
        let Err(CuaError::Unsupported(reason)) = check_release() else {
            return;
        };
        let fixture = tempfile::tempdir().unwrap();
        let state = fixture.path().join("state");
        let release = fixture.path().join("release");
        let result = run(Action::Configure(Options {
            state: state.clone(),
            release,
            // A malformed owner and a missing staged binary make this safe even
            // if the provider eligibility check moves back into the installer.
            owner: "invalid\0owner".into(),
            elevated_helper: false,
        }))
        .await;

        assert!(matches!(result, Err(CuaError::Unsupported(actual)) if actual == reason));
        assert!(!state.exists());
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 0);
    }
}
