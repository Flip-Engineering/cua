//! Transfer the owner's Lume Spaces between Cua homes on macOS.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use clap::{Args as ClapArgs, ValueEnum};
use cua_sandbox_core::{PowerState, SandboxState, StateStore};
use cua_sdk::CuaError;
use cua_spaces::owner_migration::{Journal, Migration, OwnerVm, Phase, inventory, select_primary};
use cua_spaces::registry::Registry;
use cua_vmm::Runtime;
use cua_vmm::lume::{LumeConfig, LumeRuntime, OwnedVms, private_store::Store};
use sha2::{Digest, Sha256};
use tokio::process::Command;

type Result<T> = std::result::Result<T, CuaError>;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Mode {
    Check,
    Inventory,
    Apply,
    Undo,
}

#[derive(ClapArgs, Debug)]
pub struct Args {
    /// Read the plan, list the source VMs, move them, or restore source power.
    #[arg(long)]
    mode: Mode,
    /// Original provider's Cua home.
    #[arg(long)]
    from: PathBuf,
    /// Private provider's Cua home.
    #[arg(long)]
    to: PathBuf,
    /// Flip's owner namespace.
    #[arg(long)]
    owner_prefix: String,
    /// The Space that keeps its disk. An empty value selects the sole Space.
    #[arg(long)]
    primary: String,
    /// Path of the durable recovery journal.
    #[arg(long)]
    journal: PathBuf,
}

pub async fn run(args: &Args, out: &mut dyn Write) -> Result<i32> {
    if !args.from.is_absolute() || !args.to.is_absolute() || !args.journal.is_absolute() {
        return Err(invalid(
            "the two Cua homes and the journal must have absolute paths",
        ));
    }
    let from = args.from.canonicalize().map_err(crate::util::internal)?;
    let to = destination(&args.to)?;
    if from.starts_with(&to) || to.starts_with(&from) {
        return Err(invalid("the migration requires separate Cua homes"));
    }
    let migration = Migration {
        from,
        to,
        owner_prefix: args.owner_prefix.clone(),
        requested_primary: args.primary.clone(),
    };
    let source = Provider::at(&migration.from);
    let target = Provider::at(&migration.to);
    if matches!(args.mode, Mode::Inventory) {
        let vms = inventory(&migration.from, &migration.owner_prefix)?;
        for vm in vms {
            let power = if vm.runtime == "lume" {
                source.power(&vm).await?
            } else {
                vm.recorded_power
            };
            writeln!(out, "{} {} {}", vm.id, vm.name, power.as_str())
                .map_err(crate::util::internal)?;
        }
        return Ok(0);
    }
    let identity = migration_identity(&args.journal)?;
    if matches!(args.mode, Mode::Check) {
        let vms = inventory(&migration.from, &migration.owner_prefix)?;
        let retry = Journal::inspect(&args.journal, &migration)? == Some(Phase::Undone);
        check(&migration, &source, &target, &vms, retry, &identity).await?;
        return Ok(0);
    }
    let mut journal = Journal::open(&args.journal, migration.clone())?;
    if matches!(args.mode, Mode::Undo) {
        undo(&source, &target, &mut journal, &migration.requested_primary).await?;
        return Ok(0);
    }
    let retry = journal.phase() == Some(Phase::Undone);
    if journal.phase().is_none() || retry {
        let mut vms = inventory(&migration.from, &migration.owner_prefix)?;
        check(&migration, &source, &target, &vms, retry, &identity).await?;
        for vm in &mut vms {
            vm.recorded_power = source.power(vm).await?;
        }
        if retry {
            if target.home.join(PROVIDER_ORIGIN).is_file() {
                retire(target.home, "provider", &identity)?;
            }
            retire(
                &args.journal.with_extension("owner-files"),
                "owner-files",
                &identity,
            )?;
            journal.reset_undone()?;
        }
        journal.prepare(vms)?;
    }
    apply(
        &source,
        &target,
        &mut journal,
        &migration,
        &args.journal,
        &identity,
    )
    .await?;
    Ok(0)
}

const PROVIDER_ORIGIN: &str = ".cua-owner-migration";

fn migration_identity(journal: &Path) -> Result<String> {
    let parent = journal
        .parent()
        .ok_or_else(|| invalid("missing journal parent"))?;
    let name = journal
        .file_name()
        .ok_or_else(|| invalid("missing journal name"))?;
    let path = parent
        .canonicalize()
        .map_err(crate::util::internal)?
        .join(name);
    let path = path
        .to_str()
        .ok_or_else(|| invalid("the journal path must be UTF-8"))?;
    Ok(format!("{:x}", Sha256::digest(path.as_bytes())))
}

fn retire(path: &Path, kind: &str, identity: &str) -> Result<()> {
    if !path.try_exists().map_err(crate::util::internal)? {
        return Ok(());
    }
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
        || !fs::read_to_string(path.join(PROVIDER_ORIGIN)).is_ok_and(|origin| origin == identity)
    {
        return Err(invalid(format!(
            "{} does not belong to this migration",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid("cannot archive migration state"))?;
    let archive = tempfile::Builder::new()
        .prefix(".cua-owner-migration-")
        .tempdir_in(parent)
        .map_err(crate::util::internal)?
        .keep();
    if let Err(error) = fs::rename(path, archive.join(kind)) {
        let _ = fs::remove_dir(&archive);
        return Err(crate::util::internal(error));
    }
    File::open(&archive)
        .and_then(|file| file.sync_all())
        .and_then(|_| File::open(parent))
        .and_then(|file| file.sync_all())
        .map_err(crate::util::internal)?;
    eprintln!(
        "previous migration {kind} retained in {}",
        archive.display()
    );
    Ok(())
}

fn invalid(reason: impl Into<String>) -> CuaError {
    CuaError::InvalidArgument(reason.into())
}

fn vmm(e: cua_vmm::VmmError) -> CuaError {
    CuaError::Internal(e.to_string())
}

fn destination(path: &Path) -> Result<PathBuf> {
    match path.canonicalize() {
        Ok(path) if path.is_dir() => Ok(path),
        Ok(_) => Err(invalid("the destination Cua home must be a directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .ok_or_else(|| invalid("missing destination parent"))?;
            let name = path
                .file_name()
                .ok_or_else(|| invalid("missing destination name"))?;
            Ok(parent
                .canonicalize()
                .map_err(crate::util::internal)?
                .join(name))
        }
        Err(e) => Err(crate::util::internal(e)),
    }
}

struct Provider<'a> {
    home: &'a Path,
    lume_root: PathBuf,
    lume: LumeRuntime,
}

impl<'a> Provider<'a> {
    fn at(home: &'a Path) -> Self {
        let lume_root = home.join("vmm/lume");
        let lume = LumeRuntime::new(LumeConfig {
            root: lume_root.clone(),
            ..Default::default()
        });
        Self {
            home,
            lume_root,
            lume,
        }
    }

    async fn power(&self, vm: &OwnerVm) -> Result<PowerState> {
        let info = self
            .lume
            .client()
            .get(&vm.name)
            .await
            .map_err(vmm)?
            .ok_or_else(|| invalid(format!("Lume has no VM named {}", vm.name)))?;
        if info.saved_state && info.status == "stopped" {
            return Ok(PowerState::Suspended);
        }
        PowerState::parse(&info.status)
            .ok_or_else(|| invalid(format!("{} is in state {}", vm.id, info.status)))
    }

    async fn bundle(&self, name: &str) -> Result<PathBuf> {
        let client = self.lume.client();
        let vm = client
            .get(name)
            .await
            .map_err(vmm)?
            .ok_or_else(|| invalid(format!("Lume has no VM named {name}")))?;
        if !vm.os.eq_ignore_ascii_case("macos") {
            return Err(CuaError::Unsupported(format!(
                "{name} uses {}, rather than a macOS VM bundle",
                vm.os
            )));
        }
        let location = vm.location_name.as_deref().unwrap_or("home");
        let locations = client.locations().await.map_err(vmm)?;
        let (_, root) = locations
            .iter()
            .find(|(key, _)| key == location)
            .ok_or_else(|| {
                invalid(format!(
                    "Lume did not report the storage location of {name}"
                ))
            })?;
        let bundle = root.join(name);
        if !root.is_absolute() || !fs::symlink_metadata(&bundle).is_ok_and(|m| m.is_dir()) {
            return Err(invalid(format!("the Lume bundle of {name} is unavailable")));
        }
        Ok(bundle)
    }

    fn child(&self) -> Result<Command> {
        let exe = std::env::current_exe().map_err(crate::util::internal)?;
        let mut cmd = Command::new(exe);
        cmd.env("CUA_HOME", self.home)
            .env("CUA_DAEMON_STARTED_BY", "host")
            .env("CUA_TELEMETRY", "0")
            .env_remove("CUA_DAEMON")
            .env_remove("CUA_DAEMON_TOKEN")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        Ok(cmd)
    }

    fn active_socket(&self) -> Result<Option<PathBuf>> {
        let path = self.home.join("daemon.json");
        let data = match fs::read(path) {
            Ok(data) => data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(crate::util::internal(e)),
        };
        let info: cua_daemon::Discovery =
            serde_json::from_slice(&data).map_err(crate::util::internal)?;
        if !info.listening() {
            return Ok(None);
        }
        let socket = info
            .socket_path
            .map(PathBuf::from)
            .filter(|p| p.starts_with(self.home))
            .ok_or_else(|| invalid("the Cua provider's socket is outside its home"))?;
        Ok(Some(socket))
    }

    fn socket(&self) -> Result<PathBuf> {
        self.active_socket()?.ok_or_else(|| {
            invalid(format!(
                "the Cua provider in {} is not running",
                self.home.display()
            ))
        })
    }

    fn exec(&self, id: &str) -> Result<Command> {
        let mut cmd = self.child()?;
        cmd.arg("--daemon").arg(self.socket()?).args([
            "sb",
            "exec",
            "-i",
            "--timeout",
            "3600",
            id,
            "--",
            "/bin/sh",
            "-c",
        ]);
        Ok(cmd)
    }
}

async fn check(
    migration: &Migration,
    source: &Provider<'_>,
    target: &Provider<'_>,
    vms: &[OwnerVm],
    retry: bool,
    identity: &str,
) -> Result<()> {
    let primary = select_primary(vms, &migration.requested_primary)?;
    let owned_retired = retry
        && target.home.is_dir()
        && fs::read_to_string(target.home.join(PROVIDER_ORIGIN))
            .is_ok_and(|origin| origin == identity)
        && !target.lume.client().reachable().await;
    let occupied = if target.home.is_dir() {
        fs::read_dir(target.home)
            .map_err(crate::util::internal)?
            .next()
            .is_some()
    } else {
        false
    };
    if target.active_socket()?.is_some()
        || if retry && target.home.exists() {
            occupied && !owned_retired
        } else {
            occupied
        }
    {
        return Err(invalid(
            "the destination is already in use by a Cua provider",
        ));
    }
    if vms.is_empty() {
        return Ok(());
    }
    if !cfg!(target_arch = "aarch64") {
        return Err(CuaError::Unsupported(
            "moving an existing Lume Space requires Apple silicon".into(),
        ));
    }
    let roots = OwnedVms::new(source.lume_root.join("owned"));
    let registry = Registry::new(source.home);
    for vm in vms {
        if vm.runtime != "lume" || !roots.owns(&vm.name) {
            return Err(CuaError::Unsupported(format!(
                "{} uses {}; only Cua-owned Lume macOS guests can be moved",
                vm.id, vm.runtime
            )));
        }
        let row = registry
            .get(&vm.id)?
            .ok_or_else(|| invalid(format!("{} disappeared", vm.id)))?;
        if !row.volumes.is_empty() {
            return Err(CuaError::Unsupported(format!(
                "{} has separate named volumes; migration needs their storage to be copied too",
                vm.id
            )));
        }
        vm_bundle_files(&source.bundle(&vm.name).await?)?;
        if primary != Some(vm) && source.power(vm).await? == PowerState::Suspended {
            return Err(CuaError::Unsupported(format!(
                "{} has a suspended guest session; stop or resume it before moving its files",
                vm.id
            )));
        }
    }
    if vms.len() > 1 {
        source.socket()?;
    }
    Ok(())
}

async fn apply(
    source: &Provider<'_>,
    target: &Provider<'_>,
    journal: &mut Journal,
    migration: &Migration,
    journal_path: &Path,
    identity: &str,
) -> Result<()> {
    let vms = journal.source().expect("prepared migration").to_vec();
    let primary = select_primary(&vms, &migration.requested_primary)?;
    if matches!(
        journal.phase(),
        Some(Phase::UndoStarted | Phase::DestinationStopped | Phase::Undone)
    ) {
        return Err(invalid(
            "this journal records an undo; the saved destination disks were kept",
        ));
    }
    let archive_dir = journal_path.with_extension("owner-files");
    if journal.phase() == Some(Phase::Prepared) {
        if vms.iter().any(|vm| Some(vm) != primary) {
            prepare_archives(&archive_dir, identity)?;
        }
        for vm in vms.iter().filter(|vm| Some(*vm) != primary) {
            let path = archive_dir.join(format!("{}.tar", vm.name));
            if !path.is_file() {
                if source.power(vm).await? != PowerState::Running {
                    source.lume.resume(&vm.name).await.map_err(vmm)?;
                }
                export_home(source, vm, &path).await?;
            }
        }
        for vm in &vms {
            if source.power(vm).await? == PowerState::Running {
                source.lume.stop(&vm.name).await.map_err(vmm)?;
                if source.power(vm).await? != PowerState::Stopped {
                    return Err(invalid(format!("{} did not stop", vm.id)));
                }
            }
        }
        journal.advance(Phase::SourceStopped)?;
    }
    if journal.phase() == Some(Phase::SourceStopped) {
        cua_home::write_private(&target.home.join(PROVIDER_ORIGIN), identity.as_bytes())
            .map_err(crate::util::internal)?;
        let store = Store::prepare(&target.lume_root).map_err(vmm)?;
        if let Some(vm) = primary {
            copy_disk(
                &source.bundle(&vm.name).await?,
                &store.vm_dir().join(&vm.name),
                identity,
            )
            .await?;
            copy_registration(source, target, vm)?;
        }
        journal.advance(Phase::DestinationReady)?;
    }
    if journal.phase() == Some(Phase::DestinationReady) {
        let mut cmd = target.child()?;
        cmd.args(["daemon", "start", "--socket"])
            .arg(target.home.join("cua.sock"));
        run_child(&mut cmd, "start the private Cua provider").await?;
        if let Some(vm) = primary {
            let mut cmd = target.child()?;
            cmd.arg("--daemon")
                .arg(target.socket()?)
                .args(["spaces", "start", &vm.id]);
            run_child(&mut cmd, "start the migrated primary Space").await?;
            for other in vms.iter().filter(|row| *row != vm) {
                import_home(
                    target,
                    vm,
                    other,
                    &archive_dir.join(format!("{}.tar", other.name)),
                    identity,
                )
                .await?;
            }
        }
        journal.advance(Phase::Applied)?;
    }
    Ok(())
}

fn prepare_archives(path: &Path, identity: &str) -> Result<()> {
    if path.try_exists().map_err(crate::util::internal)? {
        if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
            && fs::read_to_string(path.join(PROVIDER_ORIGIN)).is_ok_and(|marker| marker == identity)
        {
            return Ok(());
        }
        return Err(invalid("the owner file archive directory already exists"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid("missing archive parent"))?;
    let stage = tempfile::tempdir_in(parent).map_err(crate::util::internal)?;
    cua_home::write_private(&stage.path().join(PROVIDER_ORIGIN), identity.as_bytes())
        .map_err(crate::util::internal)?;
    File::open(stage.path())
        .and_then(|file| file.sync_all())
        .map_err(crate::util::internal)?;
    fs::rename(stage.path(), path).map_err(crate::util::internal)?;
    File::open(parent)
        .and_then(|file| file.sync_all())
        .map_err(crate::util::internal)?;
    Ok(())
}

async fn undo(
    source: &Provider<'_>,
    target: &Provider<'_>,
    journal: &mut Journal,
    primary: &str,
) -> Result<()> {
    if matches!(journal.phase(), None | Some(Phase::Undone)) {
        return Ok(());
    }
    let vms = journal.source().expect("prepared migration").to_vec();
    if !matches!(
        journal.phase(),
        Some(Phase::UndoStarted | Phase::DestinationStopped)
    ) {
        journal.advance(Phase::UndoStarted)?;
    }
    if journal.phase() == Some(Phase::UndoStarted) {
        if Store::read(&target.lume_root).map_err(vmm)?.is_some() {
            if let Some(vm) = select_primary(&vms, primary)?
                && target.lume.client().reachable().await
            {
                target.lume.ensure_serving().await.map_err(vmm)?;
                if target
                    .lume
                    .client()
                    .get(&vm.name)
                    .await
                    .map_err(vmm)?
                    .is_some()
                {
                    target.lume.stop(&vm.name).await.map_err(vmm)?;
                    if target.power(vm).await? == PowerState::Running {
                        return Err(invalid(format!("{} is still running", vm.id)));
                    }
                }
            }
            if let Some(socket) = target.active_socket()? {
                let mut cmd = target.child()?;
                cmd.arg("--daemon").arg(socket).args(["daemon", "stop"]);
                run_child(&mut cmd, "stop the private Cua provider").await?;
            }
            target.lume.stop_private_server().await.map_err(vmm)?;
        }
        journal.advance(Phase::DestinationStopped)?;
    }
    for vm in &vms {
        let current = source.power(vm).await?;
        match (vm.recorded_power, current) {
            (PowerState::Running, current) if current != PowerState::Running => {
                source.lume.resume(&vm.name).await.map_err(vmm)?;
            }
            (PowerState::Stopped, PowerState::Running) => {
                source.lume.stop(&vm.name).await.map_err(vmm)?
            }
            _ => {}
        }
    }
    journal.advance(Phase::Undone)?;
    Ok(())
}

const BUNDLE_FILES: [&str; 3] = ["config.json", "nvram.bin", "disk.img"];

fn vm_bundle_files(path: &Path) -> Result<()> {
    for file in BUNDLE_FILES {
        if !fs::symlink_metadata(path.join(file)).is_ok_and(|meta| meta.is_file()) {
            return Err(invalid(format!(
                "{} is not a regular VM file",
                path.join(file).display()
            )));
        }
    }
    for transient in [".provisioning", "resize.lock.json"] {
        if path.join(transient).exists() {
            return Err(invalid(format!(
                "{} is still changing its disk",
                path.display()
            )));
        }
    }
    Ok(())
}

async fn copy_disk(from: &Path, to: &Path, identity: &str) -> Result<()> {
    const MARKER: &str = ".cua-owner-migration";
    if to.exists() {
        if fs::read_to_string(to.join(MARKER)).is_ok_and(|record| record == identity) {
            return vm_bundle_files(to);
        }
        return Err(invalid(format!(
            "{} already contains a different VM",
            to.display()
        )));
    }
    vm_bundle_files(from)?;
    let parent = to
        .parent()
        .ok_or_else(|| invalid("missing destination storage"))?;
    let stage = tempfile::tempdir_in(parent).map_err(crate::util::internal)?;
    for file in BUNDLE_FILES {
        let path = stage.path().join(file);
        cua_vmm::microvm::rootfs::copy_sparse(&from.join(file), &path)
            .await
            .map_err(vmm)?;
        File::open(&path)
            .and_then(|file| file.sync_all())
            .map_err(crate::util::internal)?;
    }
    cua_home::write_private(&stage.path().join(MARKER), identity.as_bytes())
        .map_err(crate::util::internal)?;
    File::open(stage.path())
        .and_then(|file| file.sync_all())
        .map_err(crate::util::internal)?;
    fs::rename(stage.path(), to).map_err(crate::util::internal)?;
    File::open(parent)
        .and_then(|file| file.sync_all())
        .map_err(crate::util::internal)?;
    Ok(())
}

fn copy_registration(source: &Provider<'_>, target: &Provider<'_>, vm: &OwnerVm) -> Result<()> {
    let from = Registry::new(source.home);
    let mut row = from
        .get(&vm.id)?
        .ok_or_else(|| invalid(format!("{} disappeared", vm.id)))?;
    row.parent.clear();
    row.root.clear();
    let credential = from.credential(&vm.id)?.unwrap_or_default();
    let source_state = StateStore::new(source.home.join("sandboxes"));
    let Some(SandboxState::Local(mut state)) = source_state.load(&vm.name) else {
        return Err(invalid(format!(
            "the sandbox state for {} disappeared",
            vm.id
        )));
    };
    state.disk_path = None;
    state.status = "stopped".into();
    let copy = |relative: &str| -> Result<()> {
        let path = source.lume_root.join(&vm.name).join(relative);
        match fs::read(path) {
            Ok(bytes) => {
                cua_home::write_private(&target.lume_root.join(&vm.name).join(relative), &bytes)
                    .map_err(crate::util::internal)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(crate::util::internal(e)),
        }
    };
    for relative in ["network.json", "ports.json", "setup/env-token"] {
        copy(relative)?;
    }
    StateStore::new(target.home.join("sandboxes"))
        .save(&SandboxState::Local(state))
        .map_err(crate::util::internal)?;
    let to = Registry::new(target.home);
    to.upsert(row, credential)?;
    if let Some(mut meta) = from.meta(&vm.id) {
        meta.parent = None;
        meta.root = None;
        meta.overlay_tree = None;
        meta.depth = 0;
        to.update_meta(&vm.id, move |current| *current = meta)?;
    }
    OwnedVms::new(target.lume_root.join("owned")).mark(
        &vm.name,
        cua_vmm::lume::OwnedKind::Instance,
        None,
    );
    Ok(())
}

async fn export_home(source: &Provider<'_>, vm: &OwnerVm, path: &Path) -> Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| invalid("missing archive directory"))?;
    fs::create_dir_all(directory).map_err(crate::util::internal)?;
    let temp = tempfile::NamedTempFile::new_in(directory).map_err(crate::util::internal)?;
    let output = temp.reopen().map_err(crate::util::internal)?;
    let mut cmd = source.exec(&vm.id)?;
    cmd.arg(r#"exec /usr/bin/tar -c -f - -C "$HOME" ."#)
        .stdout(output);
    run_child(&mut cmd, &format!("read the files of {}", vm.id)).await?;
    temp.as_file().sync_all().map_err(crate::util::internal)?;
    temp.persist_noclobber(path)
        .map_err(crate::util::internal)?;
    File::open(directory)
        .and_then(|file| file.sync_all())
        .map_err(crate::util::internal)?;
    Ok(())
}

async fn import_home(
    target: &Provider<'_>,
    vm: &OwnerVm,
    other: &OwnerVm,
    path: &Path,
    identity: &str,
) -> Result<()> {
    const SCRIPT: &str = r#"
set -eu
dest="$HOME/Moved from $1"
if [ -d "$dest" ] && [ ! -L "$dest" ] && [ -f "$dest/.cua-owner-migration" ] &&
   [ "$(/bin/cat "$dest/.cua-owner-migration")" = "$2" ]; then
  /bin/cat >/dev/null
  exit 0
fi
[ ! -e "$dest" ] && [ ! -L "$dest" ] || exit 1
stage=$(/usr/bin/mktemp -d "$HOME/.cua-move.XXXXXXXX")
trap '/bin/rm -rf -- "$stage"' EXIT
/bin/mkdir "$stage/files"
/usr/bin/tar -x -p -f - -C "$stage/files"
printf '%s\n' "$2" > "$stage/.cua-owner-migration"
/bin/mv -n -- "$stage" "$dest"
[ -f "$dest/.cua-owner-migration" ] && [ "$(/bin/cat "$dest/.cua-owner-migration")" = "$2" ]
"#;
    let mut cmd = target.exec(&vm.id)?;
    cmd.args([SCRIPT, "cua-owner-migration", &other.name, identity])
        .stdin(File::open(path).map_err(crate::util::internal)?);
    run_child(&mut cmd, &format!("merge the files of {}", other.id)).await
}

async fn run_child(cmd: &mut Command, step: &str) -> Result<()> {
    let status = cmd.status().await.map_err(crate::util::internal)?;
    if status.success() {
        Ok(())
    } else {
        Err(CuaError::Internal(format!("could not {step} ({status})")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_retains_owned_files_and_refuses_unrelated_directories() {
        let parent = tempfile::tempdir().unwrap();
        let unrelated = parent.path().join("unrelated");
        fs::create_dir(&unrelated).unwrap();
        assert!(matches!(
            retire(&unrelated, "provider", "journal"),
            Err(CuaError::InvalidArgument(reason)) if reason.ends_with("does not belong to this migration")
        ));
        assert!(unrelated.is_dir());
        let files = parent.path().join("files");
        prepare_archives(&files, "journal").unwrap();
        fs::write(files.join("retained"), b"owner data").unwrap();
        prepare_archives(&files, "journal").unwrap();
        retire(&files, "owner-files", "journal").unwrap();
        assert!(!files.exists());
        let backup = fs::read_dir(parent.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.path().join("owner-files/retained"))
            .find(|path| path.is_file())
            .unwrap();
        assert_eq!(fs::read(backup).unwrap(), b"owner data");
    }

    #[tokio::test]
    async fn the_vm_bundle_copy_keeps_identity_and_disk_data_across_retry() {
        let root = tempfile::tempdir().unwrap();
        let from = root.path().join("old-space");
        let to = root.path().join("new-space");
        fs::create_dir(&from).unwrap();
        fs::write(
            from.join("config.json"),
            br#"{"machineIdentifier":"original"}"#,
        )
        .unwrap();
        fs::write(from.join("nvram.bin"), b"original-nvram").unwrap();
        fs::write(from.join("disk.img"), b"owner data").unwrap();
        fs::write(from.join("state.vzvmsave"), b"suspended-memory").unwrap();
        copy_disk(&from, &to, "journal").await.unwrap();
        assert_eq!(
            fs::read(to.join("config.json")).unwrap(),
            fs::read(from.join("config.json")).unwrap()
        );
        assert_eq!(fs::read(to.join("disk.img")).unwrap(), b"owner data");
        assert!(!to.join("state.vzvmsave").exists());
        fs::write(to.join("disk.img"), b"new writes").unwrap();
        copy_disk(&from, &to, "journal").await.unwrap();
        assert_eq!(fs::read(to.join("disk.img")).unwrap(), b"new writes");
        assert_eq!(fs::read(from.join("disk.img")).unwrap(), b"owner data");
        assert!(matches!(
            copy_disk(&from, &to, "another-journal").await,
            Err(CuaError::InvalidArgument(reason)) if reason.ends_with("contains a different VM")
        ));
    }

    #[tokio::test]
    #[ignore = "mounts a private APFS image for native macOS qualification"]
    async fn the_copied_vm_disk_contains_the_original_filesystem_data() {
        use cua_proto::daemon::v1::Space;
        use cua_sandbox_core::LocalState;
        use cua_spaces::registry::Credential;
        use std::process::Command as NativeCommand;

        let root = tempfile::tempdir().unwrap();
        let from = root.path().join("source-vm");
        let source_home = root.path().join("source-home");
        let private_home = root.path().join("private-home");
        let source = Provider::at(&source_home);
        let target = Provider::at(&private_home);
        let store = Store::prepare(&target.lume_root).unwrap();
        let prefix = "flip-0123456789abcdef0123-";
        let name = format!("{prefix}primary");
        let id = format!("local:{name}");
        let to = store.vm_dir().join(&name);
        let payload = root.path().join("payload");
        let mount = root.path().join("mount");
        for dir in [&from, &payload, &mount] {
            fs::create_dir(dir).unwrap();
        }
        let evidence = b"the existing Space's owner data";
        fs::write(payload.join("owner.txt"), evidence).unwrap();
        fs::write(from.join("config.json"), b"{}").unwrap();
        fs::write(from.join("nvram.bin"), b"native fixture nvram").unwrap();
        let image = from.join("guest.dmg");
        let status = NativeCommand::new("/usr/bin/hdiutil")
            .args([
                "create", "-quiet", "-size", "96m", "-fs", "APFS", "-format", "UDRW",
            ])
            .arg("-srcfolder")
            .arg(&payload)
            .arg(&image)
            .status()
            .unwrap();
        assert!(status.success());
        fs::rename(image, from.join("disk.img")).unwrap();

        StateStore::new(source_home.join("sandboxes"))
            .save(&SandboxState::Local(LocalState {
                name: name.clone(),
                runtime_type: "lume".into(),
                status: "stopped".into(),
                ..LocalState::default()
            }))
            .unwrap();
        Registry::new(&source_home)
            .upsert(
                Space {
                    id: id.clone(),
                    name: "Owner's existing Space".into(),
                    ..Space::default()
                },
                Credential {
                    token: Some("fixture-guest-token".into()),
                    ..Credential::default()
                },
            )
            .unwrap();
        let vm = inventory(&source_home, prefix).unwrap().pop().unwrap();
        copy_disk(&from, &to, "native-apfs-test").await.unwrap();
        copy_registration(&source, &target, &vm).unwrap();
        assert_eq!(inventory(&private_home, prefix).unwrap(), vec![vm]);
        let registry = Registry::new(&private_home);
        assert_eq!(
            registry.get(&id).unwrap().unwrap().name,
            "Owner's existing Space"
        );
        assert_eq!(
            registry.credential(&id).unwrap().unwrap().token.as_deref(),
            Some("fixture-guest-token")
        );
        let status = NativeCommand::new("/usr/bin/hdiutil")
            .args(["attach", "-quiet", "-readonly", "-nobrowse", "-mountpoint"])
            .arg(&mount)
            .arg(to.join("disk.img"))
            .status()
            .unwrap();
        assert!(status.success());
        let recovered = fs::read(mount.join("owner.txt"));
        let status = NativeCommand::new("/usr/bin/hdiutil")
            .args(["detach", "-quiet"])
            .arg(&mount)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(recovered.unwrap(), evidence);
        assert!(from.join("disk.img").is_file());
    }
}
