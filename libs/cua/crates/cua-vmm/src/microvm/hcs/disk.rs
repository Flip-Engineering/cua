//! Convert the existing microVM raw disk images without mounting them on Windows.

use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;
use std::ptr;

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS};
use windows_sys::Win32::Storage::FileSystem::MoveFileW;
use windows_sys::Win32::Storage::Vhd::{
    CREATE_VIRTUAL_DISK_FLAG_NONE, CREATE_VIRTUAL_DISK_PARAMETERS,
    CREATE_VIRTUAL_DISK_PARAMETERS_0, CREATE_VIRTUAL_DISK_PARAMETERS_0_1,
    CREATE_VIRTUAL_DISK_VERSION_2, CreateVirtualDisk, VIRTUAL_DISK_ACCESS_NONE,
    VIRTUAL_STORAGE_TYPE, VIRTUAL_STORAGE_TYPE_DEVICE_VHD, VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
    VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
};

use super::wide;
use crate::{Result, VmmError};

/// Convert a raw disk to a dynamic VHDX using Windows' own disk provider.
/// Build beside the destination and publish with a same-volume rename
/// that refuses any existing disk.
pub fn raw_to_vhdx(source: &Path, destination: &Path) -> Result<()> {
    if !destination.is_absolute() {
        return Err(VmmError::invalid("the Hyper-V disk path must be absolute"));
    }
    let parent = destination
        .parent()
        .ok_or_else(|| VmmError::invalid("missing disk directory"))?;
    let stage = tempfile::tempdir_in(parent)?;
    let raw = stage.path().join("source.vhd");
    let vhdx = stage.path().join("disk.vhdx");
    let source = File::open(source)?;
    let size = source.metadata()?.len();
    if size == 0 || size > (2 << 40) - 512 {
        return Err(VmmError::invalid("raw Hyper-V disk must fit a fixed VHD"));
    }
    let virtual_size = size.max(3 << 20).next_multiple_of(512);
    // The fixed VHD format is the raw disk with its standard footer. The
    // Windows provider can import it into a dynamic VHDX without mounting it.
    let mut file = File::create_new(&raw)?;
    io::copy(&mut io::BufReader::new(source), &mut file)?;
    file.set_len(virtual_size)?;
    file.seek(SeekFrom::Start(virtual_size))?;
    let mut id: [u8; 16] = Sha256::digest(stage.path().as_os_str().as_encoded_bytes())[..16]
        .try_into()
        .expect("SHA-256 has 32 bytes");
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    file.write_all(&footer(virtual_size, id))?;
    file.sync_all()?;
    drop(file);

    let from = wide(raw.as_os_str())?;
    let path = wide(vhdx.as_os_str())?;
    let target_type = storage_type(VIRTUAL_STORAGE_TYPE_DEVICE_VHDX);
    let params = CREATE_VIRTUAL_DISK_PARAMETERS {
        Version: CREATE_VIRTUAL_DISK_VERSION_2,
        Anonymous: CREATE_VIRTUAL_DISK_PARAMETERS_0 {
            Version2: CREATE_VIRTUAL_DISK_PARAMETERS_0_1 {
                SourcePath: from.as_ptr(),
                SourceVirtualStorageType: storage_type(VIRTUAL_STORAGE_TYPE_DEVICE_VHD),
                ..Default::default()
            },
        },
    };
    let mut disk = ptr::null_mut();
    // SAFETY: all strings and versioned parameters live through this synchronous call.
    let rc = unsafe {
        CreateVirtualDisk(
            &target_type,
            path.as_ptr(),
            VIRTUAL_DISK_ACCESS_NONE,
            ptr::null_mut(),
            CREATE_VIRTUAL_DISK_FLAG_NONE,
            0,
            &params,
            ptr::null(),
            &mut disk,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32).into());
    }
    // SAFETY: a successful CreateVirtualDisk returns an owned handle.
    unsafe { CloseHandle(disk) };
    File::options().write(true).open(&vhdx)?.sync_all()?;
    let to = wide(destination.as_os_str())?;
    // SAFETY: both paths are NUL-terminated, on the same volume.
    if unsafe { MoveFileW(path.as_ptr(), to.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn storage_type(device: u32) -> VIRTUAL_STORAGE_TYPE {
    VIRTUAL_STORAGE_TYPE {
        DeviceId: device,
        VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    }
}

fn footer(size: u64, id: [u8; 16]) -> [u8; 512] {
    let mut footer = [0; 512];
    footer[..8].copy_from_slice(b"conectix");
    footer[8..12].copy_from_slice(&2u32.to_be_bytes());
    footer[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    footer[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
    let timestamp = crate::host::now_secs().saturating_sub(946_684_800) as u32;
    footer[24..28].copy_from_slice(&timestamp.to_be_bytes());
    footer[28..32].copy_from_slice(b"cua ");
    footer[32..36].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    footer[36..40].copy_from_slice(b"Wi2k");
    footer[40..48].copy_from_slice(&size.to_be_bytes());
    footer[48..56].copy_from_slice(&size.to_be_bytes());
    footer[56..60].copy_from_slice(&geometry(size / 512).to_be_bytes());
    footer[60..64].copy_from_slice(&2u32.to_be_bytes()); // fixed disk
    footer[68..84].copy_from_slice(&id);
    let checksum = !footer.iter().map(|byte| u32::from(*byte)).sum::<u32>();
    footer[64..68].copy_from_slice(&checksum.to_be_bytes());
    footer
}

fn geometry(sectors: u64) -> u32 {
    let sectors = sectors.min(65_535 * 16 * 255);
    let (per_track, heads) = match sectors {
        n if n >= 65_535 * 16 * 63 => (255, 16),
        n => {
            let cylinder_heads = n / 17;
            let heads = cylinder_heads.div_ceil(1_024).max(4);
            if heads <= 16 && cylinder_heads < heads * 1_024 {
                (17, heads)
            } else if n / 31 < 16 * 1_024 {
                (31, 16)
            } else {
                (63, 16)
            }
        }
    };
    let cylinders = sectors / (heads * per_track);
    ((cylinders << 16) | (heads << 8) | per_track) as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    #[test]
    fn converts_a_disk_with_the_windows_provider_and_keeps_an_existing_vhdx() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("raw image");
        let output = dir.path().join("space.vhdx");
        let mut data = File::create(&input).unwrap();
        data.set_len(5 << 20).unwrap();
        data.seek(SeekFrom::Start(8192)).unwrap();
        data.write_all(b"preserved data").unwrap();
        drop(data);
        raw_to_vhdx(&input, &output).unwrap();
        let mut magic = [0; 8];
        File::open(&output).unwrap().read_exact(&mut magic).unwrap();
        assert_eq!(&magic, b"vhdxfile");
        let previous_size = std::fs::metadata(&output).unwrap().len();
        assert!(matches!(
            raw_to_vhdx(&input, &output),
            Err(VmmError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!(std::fs::metadata(&output).unwrap().len(), previous_size);
    }
}
