//! Track Windows Virtual Machine Platform changes made for the My Flip provider.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

use super::ComputeCore;
use crate::{Result, VmmError};

const FEATURE: &str = "VirtualMachinePlatform";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provisioned {
    Ready,
    RestartNeeded,
}

#[derive(Deserialize, Serialize)]
struct Change {
    boot: String,
    /// Captured before the DISM operation to recover a process interruption.
    restart_needed: Option<bool>,
}

#[derive(Deserialize)]
struct Status {
    feature: String,
    boot: String,
}

#[derive(Deserialize)]
struct DismResult {
    restart_needed: bool,
}

/// A Windows feature transaction in the restricted provider's state directory.
/// The provider service must be stopped before calling `undo`.
pub struct FeatureChange {
    path: PathBuf,
    _lock: File,
}

impl FeatureChange {
    /// Lock this installation before inspecting or changing its feature state.
    pub fn open(state: &Path) -> Result<Self> {
        if !state.is_absolute() || !state.is_dir() {
            return Err(VmmError::invalid(
                "the HCS state directory must already exist",
            ));
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(state.join("virtual-machine-platform.lock"))?;
        lock.lock()?;
        Ok(Self {
            path: state.join("virtual-machine-platform.json"),
            _lock: lock,
        })
    }

    /// Enable only VirtualMachinePlatform, with no automatic restart.
    /// Windows can report Enabled before the required reboot has happened.
    pub fn configure(&self) -> Result<Provisioned> {
        let status = status()?;
        let mut change = self.read()?;
        if status.feature == "Disabled" {
            let mut intent = Change {
                boot: status.boot.clone(),
                restart_needed: None,
            };
            self.save(&intent)?;
            intent.restart_needed = Some(dism("Enable")?.restart_needed);
            self.save(&intent)?;
            change = Some(intent);
        } else if status.feature != "Enabled" && status.feature != "EnablePending" {
            return Err(VmmError::invalid(format!(
                "{FEATURE} is {}; Windows must finish servicing it first",
                status.feature
            )));
        }
        if status.feature == "EnablePending"
            || change.is_some_and(|change| {
                change.boot == status.boot && change.restart_needed != Some(false)
            })
        {
            return Ok(Provisioned::RestartNeeded);
        }
        // Do not claim that Windows is ready merely because DISM lists the feature.
        ComputeCore::load()?.basic_properties()?;
        Ok(Provisioned::Ready)
    }

    /// Restore the original feature state. Keep a record if the restore fails.
    /// Returns whether Windows reports that the restore needs a restart.
    pub fn undo(&self) -> Result<bool> {
        if self.read()?.is_none() {
            return Ok(false);
        }
        let current = status()?;
        let restart_needed = match current.feature.as_str() {
            "Disabled" => false,
            "Enabled" | "EnablePending" => dism("Disable")?.restart_needed,
            "DisablePending" => true,
            other => {
                return Err(VmmError::invalid(format!(
                    "cannot undo {FEATURE} while it is {other}"
                )));
            }
        };
        let current = status()?;
        if current.feature == "Disabled" {
            fs::remove_file(&self.path)?;
        } else if current.feature != "DisablePending" {
            return Err(VmmError::other(format!(
                "Windows still reports {FEATURE} as {} after undo",
                current.feature
            )));
        }
        Ok(restart_needed)
    }

    fn save(&self, change: &Change) -> Result<()> {
        cua_home::write_private(&self.path, &serde_json::to_vec(change)?)?;
        Ok(())
    }

    fn read(&self) -> Result<Option<Change>> {
        match fs::read(&self.path) {
            Ok(data) => Ok(Some(serde_json::from_slice(&data)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

fn status() -> Result<Status> {
    powershell(&format!(
        "$feature = Get-WindowsOptionalFeature -Online -FeatureName {FEATURE}; \
         $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime; \
         @{{feature=$feature.State.ToString();boot=$boot.ToUniversalTime().ToString('o')}} | ConvertTo-Json -Compress"
    ))
}

fn dism(action: &str) -> Result<DismResult> {
    // No -All and no -Remove. Other Windows features and installed files
    // may belong to an independent Windows installation or service.
    powershell(&format!(
        "$result = {action}-WindowsOptionalFeature -Online -FeatureName {FEATURE} -NoRestart; \
         @{{restart_needed=[bool]$result.RestartNeeded}} | ConvertTo-Json -Compress"
    ))
}

fn powershell<T: serde::de::DeserializeOwned>(script: &str) -> Result<T> {
    let mut system = [0u16; 32_768];
    // SAFETY: Windows writes at most the supplied buffer length.
    let len = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
    if len == 0 || len >= system.len() {
        return Err(VmmError::other(
            "cannot locate the Windows system directory",
        ));
    }
    use std::os::windows::ffi::OsStringExt as _;
    let exe = PathBuf::from(std::ffi::OsString::from_wide(&system[..len]))
        .join("WindowsPowerShell/v1.0/powershell.exe");
    let script = format!(
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; $WarningPreference='SilentlyContinue'; {script}"
    );
    let output = Command::new(exe)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(VmmError::other(format!(
            "Windows could not service {FEATURE}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "changes VirtualMachinePlatform on a dedicated elevated Windows VM"]
    fn supports_a_restart_and_restores_the_disabled_feature() {
        let home = tempfile::tempdir().unwrap();
        let platform = FeatureChange::open(home.path()).unwrap();
        let before = status().unwrap();
        assert_eq!(before.feature, "Disabled");
        let applied = platform.configure();
        let repeated = platform.configure();
        // Revert the guest's feature before asserting the expected outcome.
        let undo = platform.undo();
        assert_eq!(applied.unwrap(), Provisioned::RestartNeeded);
        assert_eq!(repeated.unwrap(), Provisioned::RestartNeeded);
        undo.unwrap();
        let after = status().unwrap();
        assert_eq!(after.feature, before.feature);
        assert_eq!(after.boot, before.boot);
    }
}
