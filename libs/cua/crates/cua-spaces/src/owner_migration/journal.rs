//! Recovery state written by the owner migration before touching its VMs.

#![cfg(unix)]

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{Error, OwnerVm, Result, select_primary, validate_prefix};

/// The inputs which tie a migration journal to one source and destination.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Migration {
    /// Canonical source Cua home.
    pub from: PathBuf,
    /// Canonical destination Cua home.
    pub to: PathBuf,
    /// Flip's owner namespace.
    pub owner_prefix: String,
    /// The primary named by Flip, or empty if omitted.
    pub requested_primary: String,
}

/// The last committed checkpoint. Each later action must be safe to repeat
/// until it reaches the next checkpoint.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Original VM power states were captured before any power changes.
    Prepared,
    /// Secondary files have been staged and the source VMs are stopped.
    SourceStopped,
    /// The destination disk, registry and files are in place.
    DestinationReady,
    /// The destination provider started successfully.
    Applied,
    /// Undo is in progress. Stop the destination before starting any source VM.
    UndoStarted,
    /// The destination stopped and the source VMs can be restored.
    DestinationStopped,
    /// The original running VMs are back. The destination data is retained.
    Undone,
}

impl Phase {
    fn can_advance_to(self, next: Self) -> bool {
        use Phase::*;
        matches!(
            (self, next),
            (Prepared, SourceStopped)
                | (SourceStopped, DestinationReady)
                | (DestinationReady, Applied)
                | (
                    Prepared | SourceStopped | DestinationReady | Applied,
                    UndoStarted
                )
                | (UndoStarted, DestinationStopped)
                | (DestinationStopped, Undone)
        )
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct Saved {
    version: u32,
    migration: Migration,
    source: Vec<OwnerVm>,
    phase: Phase,
}

/// One migration journal with an exclusive lock held for its lifetime.
/// Acquire this before rechecking the source's live power and keep it
/// through apply or undo. A process exit releases the lock.
pub struct Journal {
    path: PathBuf,
    migration: Migration,
    saved: Option<Saved>,
    lock: File,
}

impl Drop for Journal {
    fn drop(&mut self) {
        // A child between fork and exec can retain this open file description.
        // Release the flock when its Journal ends, even while that duplicate is open.
        let _ = self.lock.unlock();
    }
}

impl Journal {
    /// Lock and read the existing journal. A missing journal is represented
    /// by an empty phase. A malformed or mismatched journal is an error.
    pub fn open(path: &Path, migration: Migration) -> Result<Self> {
        validate_prefix(&migration.owner_prefix)?;
        if !migration.from.is_absolute()
            || !migration.to.is_absolute()
            || migration.from.starts_with(&migration.to)
            || migration.to.starts_with(&migration.from)
        {
            return Err(Error::invalid(
                "the migration requires two separate absolute Cua homes",
            ));
        }
        let parent = path
            .parent()
            .filter(|p| path.is_absolute() && p.is_dir())
            .ok_or_else(|| {
                Error::invalid("the journal needs an existing absolute parent directory")
            })?;
        let name = path
            .file_name()
            .ok_or_else(|| Error::invalid("the journal needs a file name"))?;
        let parent = parent.canonicalize()?;
        let path = parent.join(name);
        if path.starts_with(&migration.from) || path.starts_with(&migration.to) {
            return Err(Error::invalid(
                "the migration journal must be outside both Cua homes",
            ));
        }
        let mut lock_name = name.to_os_string();
        lock_name.push(".lock");
        cua_home::guard_write(&path)?;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(parent.join(lock_name))?;
        lock.try_lock().map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => {
                Error::invalid("another owner migration holds this journal")
            }
            std::fs::TryLockError::Error(e) => e.into(),
        })?;
        let mut journal = Self {
            path,
            migration,
            saved: None,
            lock,
        };
        journal.saved = read_saved(&journal.path, &journal.migration)?;
        Ok(journal)
    }

    /// The latest durable checkpoint, or no migration yet.
    pub fn phase(&self) -> Option<Phase> {
        self.saved.as_ref().map(|saved| saved.phase)
    }

    /// Inspect a checkpoint without acquiring a lock or creating any file.
    pub fn inspect(path: &Path, migration: &Migration) -> Result<Option<Phase>> {
        Ok(read_saved(path, migration)?.map(|saved| saved.phase))
    }

    /// Clear an undone journal after its destination has been archived.
    pub fn reset_undone(&mut self) -> Result<()> {
        if self.phase() != Some(Phase::Undone) {
            return Err(Error::invalid(
                "only an undone owner migration can be reset",
            ));
        }
        std::fs::remove_file(&self.path)?;
        File::open(self.path.parent().expect("journal parent"))?.sync_all()?;
        self.saved = None;
        Ok(())
    }

    /// Source inventory captured before the migration changed any VM power.
    pub fn source(&self) -> Option<&[OwnerVm]> {
        self.saved.as_ref().map(|saved| saved.source.as_slice())
    }

    /// Commit the source inventory. The caller must refresh its VM power
    /// states from the live engine before passing them here.
    pub fn prepare(&mut self, source: Vec<OwnerVm>) -> Result<()> {
        if self.saved.is_some() {
            return Err(Error::invalid("owner migration already has a journal"));
        }
        check_source(&self.migration, &source)?;
        let saved = Saved {
            version: 1,
            migration: self.migration.clone(),
            source,
            phase: Phase::Prepared,
        };
        self.write(&saved)?;
        self.saved = Some(saved);
        Ok(())
    }

    /// Commit a completed phase, or record undo before acting. Repeating
    /// the current phase succeeds. A rollback cannot skip restoring power.
    pub fn advance(&mut self, phase: Phase) -> Result<()> {
        let saved = self
            .saved
            .as_ref()
            .ok_or_else(|| Error::invalid("owner migration has no prepared journal"))?;
        if phase == saved.phase {
            return Ok(());
        }
        if !saved.phase.can_advance_to(phase) {
            return Err(Error::invalid(format!(
                "cannot advance owner migration from {:?} to {phase:?}",
                saved.phase
            )));
        }
        let next = Saved {
            version: saved.version,
            migration: saved.migration.clone(),
            source: saved.source.clone(),
            phase,
        };
        self.write(&next)?;
        self.saved = Some(next);
        Ok(())
    }

    fn write(&self, saved: &Saved) -> Result<()> {
        cua_home::write_private(&self.path, &serde_json::to_vec_pretty(saved)?)?;
        // Make the rename itself durable as well as the new file's bytes.
        File::open(self.path.parent().expect("journal parent"))?.sync_all()?;
        Ok(())
    }
}

fn read_saved(path: &Path, migration: &Migration) -> Result<Option<Saved>> {
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let saved: Saved = serde_json::from_slice(&data)?;
    if saved.version != 1 || saved.migration != *migration {
        return Err(Error::invalid(
            "journal belongs to a different migration or uses an unsupported format",
        ));
    }
    check_source(migration, &saved.source)?;
    Ok(Some(saved))
}

fn check_source(migration: &Migration, source: &[OwnerVm]) -> Result<()> {
    let mut names = std::collections::HashSet::new();
    for vm in source {
        if !vm.name.starts_with(&migration.owner_prefix)
            || !super::safe_name(&vm.name)
            || !names.insert(&vm.name)
            || vm.id != format!("local:{}", vm.name)
        {
            return Err(Error::invalid(
                "invalid source VM in the owner migration journal",
            ));
        }
    }
    select_primary(source, &migration.requested_primary)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cua_sandbox_core::PowerState;

    #[test]
    fn interrupted_undo_reopens_the_original_running_set() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("move");
        let migration = Migration {
            from: home.path().join("source"),
            to: home.path().join("destination"),
            owner_prefix: "flip-0123456789abcdef0123-".into(),
            requested_primary: String::new(),
        };
        let name = format!("{}main", migration.owner_prefix);
        let source = vec![OwnerVm {
            id: format!("local:{name}"),
            name,
            runtime: "lume".into(),
            recorded_power: PowerState::Running,
        }];
        assert_eq!(Journal::inspect(&path, &migration).unwrap(), None);
        assert!(!path.with_extension("lock").exists());
        let inherited = {
            let mut journal = Journal::open(&path, migration.clone()).unwrap();
            assert_eq!(journal.phase(), None);
            journal.prepare(source.clone()).unwrap();
            assert!(matches!(
                Journal::open(&path, migration.clone()),
                Err(Error::InvalidArgument(reason))
                    if reason == "another owner migration holds this journal"
            ));
            journal.advance(Phase::UndoStarted).unwrap();
            // A child between fork and exec retains the same open file description.
            journal.lock.try_clone().unwrap()
        };
        let mut journal = Journal::open(&path, migration.clone()).unwrap();
        drop(inherited);
        assert!(matches!(
            Journal::open(&path, migration.clone()),
            Err(Error::InvalidArgument(reason))
                if reason == "another owner migration holds this journal"
        ));
        assert_eq!(journal.phase(), Some(Phase::UndoStarted));
        assert_eq!(journal.source(), Some(source.as_slice()));
        assert!(matches!(
            journal.advance(Phase::Undone),
            Err(Error::InvalidArgument(reason))
                if reason == "cannot advance owner migration from UndoStarted to Undone"
        ));
        journal.advance(Phase::DestinationStopped).unwrap();
        journal.advance(Phase::Undone).unwrap();
        drop(journal);

        let mismatch = Migration {
            to: home.path().join("other-destination"),
            ..migration.clone()
        };
        assert!(matches!(
            Journal::open(&path, mismatch),
            Err(Error::InvalidArgument(reason))
                if reason == "journal belongs to a different migration or uses an unsupported format"
        ));
        assert_eq!(
            Journal::inspect(&path, &migration).unwrap(),
            Some(Phase::Undone)
        );
        let mut journal = Journal::open(&path, migration.clone()).unwrap();
        journal.reset_undone().unwrap();
        assert_eq!(Journal::inspect(&path, &migration).unwrap(), None);
        journal.prepare(source).unwrap();
        assert_eq!(journal.phase(), Some(Phase::Prepared));
    }
}
