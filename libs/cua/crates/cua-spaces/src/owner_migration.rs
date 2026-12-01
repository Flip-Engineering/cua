//! The source inventory for Flip's owner Space migration.

use std::path::Path;

use cua_sandbox_core::{PowerState, StateStore};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::{SpaceId, registry::Registry};

/// A locally registered VM in the owner's namespace.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct OwnerVm {
    /// The canonical local Space identifier.
    pub id: String,
    /// The sandbox name, which is stable across Space display renames.
    pub name: String,
    /// The engine recorded for the VM.
    pub runtime: String,
    /// The last power state recorded by the source provider.
    pub recorded_power: PowerState,
}

#[cfg(unix)]
mod journal;
#[cfg(unix)]
pub use journal::{Journal, Migration, Phase};

/// Read one Cua home's registry and sandbox records without starting a daemon.
///
/// A matching record with missing or unrecognized state is a preflight error.
/// Silently omitting it could leave one of the owner's disks behind. Apply must
/// confirm the live engine's state before relying on the recorded power state.
pub fn inventory(home: &Path, prefix: &str) -> Result<Vec<OwnerVm>> {
    validate_prefix(prefix)?;
    if !home.is_absolute() || !home.is_dir() {
        return Err(Error::InvalidArgument(format!(
            "the source Cua home must be an existing absolute directory: {}",
            home.display()
        )));
    }
    let registry = Registry::new(home);
    let state = StateStore::new(home.join("sandboxes"));
    let mut vms = Vec::new();
    for space in registry.list()? {
        let Ok(SpaceId::Local { name }) = SpaceId::parse(&space.id) else {
            continue;
        };
        if !name.starts_with(prefix) {
            continue;
        }
        if !safe_name(&name) {
            return Err(Error::InvalidArgument(format!(
                "the source Space name cannot be migrated: {name:?}"
            )));
        }
        let record = state.load(&name).ok_or_else(|| {
            Error::InvalidArgument(format!("cannot read sandbox state for {}", space.id))
        })?;
        if record.name() != name {
            return Err(Error::InvalidArgument(format!(
                "sandbox state for {} names a different sandbox",
                space.id
            )));
        }
        let recorded_power = PowerState::parse(record.status()).ok_or_else(|| {
            Error::InvalidArgument(format!(
                "{} is in power state {:?}; wait until it is running, suspended or stopped",
                space.id,
                record.status()
            ))
        })?;
        vms.push(OwnerVm {
            id: space.id,
            name,
            runtime: record.runtime_type().to_owned(),
            recorded_power,
        });
    }
    vms.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(vms)
}

/// Select the pinned primary, or the only VM. An empty pin is valid on a
/// machine with no previous Spaces. Inventory can run before a pin is set.
pub fn select_primary<'a>(vms: &'a [OwnerVm], requested: &str) -> Result<Option<&'a OwnerVm>> {
    if !requested.is_empty() {
        return vms
            .iter()
            .find(|vm| vm.name == requested)
            .map(Some)
            .ok_or_else(|| Error::NotFound(format!("the requested primary Space {requested:?}")));
    }
    match vms {
        [] => Ok(None),
        [only] => Ok(Some(only)),
        _ => Err(Error::InvalidArgument(
            "select which of the owner's Spaces becomes the primary Space".into(),
        )),
    }
}

fn validate_prefix(prefix: &str) -> Result<()> {
    let hex = prefix
        .strip_prefix("flip-")
        .and_then(|tail| tail.strip_suffix('-'));
    if hex.is_some_and(|hex| {
        hex.len() == 20 && hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    }) {
        return Ok(());
    }
    Err(Error::InvalidArgument(
        "expected the owner's prefix in the form flip-<20 lowercase hex digits>-".into(),
    ))
}

fn safe_name(name: &str) -> bool {
    name.len() <= 128
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Credential;
    use cua_proto::daemon::v1::Space;
    use cua_sandbox_core::{LocalState, SandboxState};

    const OWNER: &str = "flip-0123456789abcdef0123-";
    const OTHER_OWNER: &str = "flip-0123456789abcdef0124-";

    fn add(home: &Path, prefix: &str, suffix: &str, status: Option<&str>) -> String {
        let name = format!("{prefix}{suffix}");
        Registry::new(home)
            .upsert(
                Space {
                    id: format!("local:{name}"),
                    name: format!("Renamed {suffix}"),
                    ..Default::default()
                },
                Credential::default(),
            )
            .unwrap();
        if let Some(status) = status {
            StateStore::new(home.join("sandboxes"))
                .save(&SandboxState::Local(LocalState {
                    name: name.clone(),
                    runtime_type: "lume".into(),
                    status: status.into(),
                    ..Default::default()
                }))
                .unwrap();
        }
        name
    }

    #[test]
    fn inventory_uses_stable_names_and_only_the_requested_home_and_owner() {
        let home = tempfile::tempdir().unwrap();
        let unrelated_home = tempfile::tempdir().unwrap();
        let backup = add(home.path(), OWNER, "backup", Some("stopped"));
        let main = add(home.path(), OWNER, "main", Some("running"));
        add(home.path(), OTHER_OWNER, "main", None);
        add(unrelated_home.path(), OWNER, "main", None);

        let vms = inventory(home.path(), OWNER).unwrap();
        assert_eq!(vms.len(), 2);
        assert_eq!(vms[0].id, format!("local:{backup}"));
        assert_eq!(vms[0].recorded_power, PowerState::Stopped);
        assert_eq!(vms[1].name, main);
        assert_eq!(vms[1].runtime, "lume");
        assert_eq!(vms[1].recorded_power, PowerState::Running);
        assert_eq!(select_primary(&vms, &main).unwrap(), Some(&vms[1]));
        assert!(matches!(
            select_primary(&vms, ""),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            select_primary(&vms, &format!("{OTHER_OWNER}main")),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn unreadable_owner_state_refuses_a_partial_inventory() {
        let home = tempfile::tempdir().unwrap();
        let name = add(home.path(), OWNER, "missing-state", None);
        assert!(matches!(
            inventory(home.path(), OWNER),
            Err(Error::InvalidArgument(reason))
                if reason == format!("cannot read sandbox state for local:{name}")
        ));
    }

    #[test]
    fn empty_inventory_is_read_only_and_prefix_must_identify_one_owner() {
        let home = tempfile::tempdir().unwrap();
        let vms = inventory(home.path(), OWNER).unwrap();
        assert_eq!(select_primary(&vms, "").unwrap(), None);
        assert_eq!(home.path().read_dir().unwrap().count(), 0);
        assert!(matches!(
            inventory(home.path(), "flip-"),
            Err(Error::InvalidArgument(reason)) if reason.contains("20 lowercase hex digits")
        ));
    }
}
