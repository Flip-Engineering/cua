//! Install the two HCS boot files from the release that Flip verified.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

use crate::{Result, VmmError};

const RELEASE_ARCHIVE: &str = "flip-hcs-guest.tar.gz";
const KERNEL: &str = "kernel";
const INITRD: &str = "initrd.cpio";

/// Boot files owned by the service, independent of the owner's release slot.
pub struct GuestAssets {
    pub kernel: PathBuf,
    pub initrd: PathBuf,
}

impl GuestAssets {
    /// Read from Flip's verified, staged release. The caller must supply a
    /// protected service directory where the owner cannot replace these files.
    pub fn install(release: &Path, service_state: &Path) -> Result<Self> {
        if !release.is_absolute() || !service_state.is_absolute() || !service_state.is_dir() {
            return Err(VmmError::invalid(
                "HCS guest assets require a staged release and protected service directory",
            ));
        }
        // Keep the source open against any writers during hashing and extraction.
        let mut source = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(release.join(RELEASE_ARCHIVE))?;
        let mut sha = Sha256::new();
        io::copy(&mut source, &mut sha)?;
        source.seek(SeekFrom::Start(0))?;
        let root = service_state.join("guest-assets");
        fs::create_dir_all(&root)?;
        let dest = root.join(format!("{:x}", sha.finalize()));
        let stage = tempfile::tempdir_in(&root)?;
        Self::extract(source, stage.path())?;
        if let Err(error) = fs::rename(stage.path(), &dest) {
            // Windows does not replace this existing directory. A previous
            // or concurrent extraction should have published the same files.
            if !dest.is_dir() {
                return Err(error.into());
            }
            for name in [KERNEL, INITRD] {
                if digest(&dest.join(name))? != digest(&stage.path().join(name))? {
                    return Err(VmmError::invalid(
                        "the installed HCS guest assets differ from this release",
                    ));
                }
            }
        }
        Ok(Self {
            kernel: dest.join(KERNEL),
            initrd: dest.join(INITRD),
        })
    }

    fn extract(source: impl Read, directory: &Path) -> Result<()> {
        let mut archive = tar::Archive::new(GzDecoder::new(source));
        for entry in archive.entries()? {
            let mut entry = entry?;
            let name = match entry.path_bytes().as_ref() {
                b"kernel" => KERNEL,
                b"initrd.cpio" => INITRD,
                _ => continue,
            };
            if !entry.header().entry_type().is_file() || entry.size() == 0 {
                return Err(VmmError::invalid(format!(
                    "{RELEASE_ARCHIVE} contains an invalid {name}"
                )));
            }
            // create_new also refuses duplicate members.
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(directory.join(name))?;
            io::copy(&mut entry, &mut file)?;
            file.flush()?;
            file.sync_all()?;
        }
        for name in [KERNEL, INITRD] {
            if !directory.join(name).is_file() {
                return Err(VmmError::invalid(format!(
                    "{RELEASE_ARCHIVE} does not contain {name}"
                )));
            }
        }
        Ok(())
    }
}

fn digest(path: &Path) -> Result<sha2::digest::Output<Sha256>> {
    let mut sha = Sha256::new();
    io::copy(&mut File::open(path)?, &mut sha)?;
    Ok(sha.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;

    fn release(path: &Path, entries: &[(&str, &[u8])]) {
        let gzip = GzEncoder::new(
            File::create(path.join(RELEASE_ARCHIVE)).unwrap(),
            flate2::Compression::fast(),
        );
        let mut tar = tar::Builder::new(gzip);
        for (name, contents) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(contents.len() as u64);
            tar.append_data(&mut header, name, *contents).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
    }

    #[test]
    fn the_provider_keeps_exact_boot_files_outside_the_staged_release() {
        let source = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        release(
            source.path(),
            &[
                (KERNEL, b"kernel"),
                (INITRD, b"initrd"),
                ("LICENSE", b"text"),
            ],
        );
        let first = GuestAssets::install(source.path(), state.path()).unwrap();
        let second = GuestAssets::install(source.path(), state.path()).unwrap();
        assert_eq!(first.kernel, second.kernel);
        assert_eq!(first.initrd, second.initrd);
        fs::write(&first.initrd, b"wrong").unwrap();
        assert!(matches!(
            GuestAssets::install(source.path(), state.path()),
            Err(VmmError::Invalid(reason)) if reason.contains("differ from this release")
        ));
        assert_eq!(fs::read(first.kernel).unwrap(), b"kernel");
    }
}
