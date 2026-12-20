//! Persisted PIDs are hints, never signal capabilities. Native birth times
//! distinguish a previous QEMU from a process which later reused its PID.

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "platform", rename_all = "snake_case")]
pub enum ProcessBirth {
    Linux { boot_id: String, start_ticks: u64 },
    Macos { start_sec: u64, start_usec: u64 },
    Windows { creation_filetime: u64 },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Observation {
    Live(ProcessBirth),
    Dead,
    Unknown,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Ownership {
    Matching,
    Gone,
    Unknown,
}

pub fn ownership(pid: Option<u32>, saved: Option<&ProcessBirth>) -> Ownership {
    let Some(pid) = pid else {
        return Ownership::Gone;
    };
    match observe(pid) {
        Observation::Dead => Ownership::Gone,
        Observation::Live(now) => match saved {
            Some(birth) if birth == &now => Ownership::Matching,
            Some(_) => Ownership::Gone,
            None => Ownership::Unknown,
        },
        Observation::Unknown => Ownership::Unknown,
    }
}

pub fn birth(pid: u32) -> Option<ProcessBirth> {
    match observe(pid) {
        Observation::Live(birth) => Some(birth),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
pub fn observe(pid: u32) -> Observation {
    if pid == 0 {
        return Observation::Dead;
    }
    let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Observation::Dead,
        Err(_) => return Observation::Unknown,
    };
    let Some((state, start_ticks)) = linux_stat(&stat) else {
        return Observation::Unknown;
    };
    if matches!(state, "Z" | "X" | "x") {
        return Observation::Dead;
    }
    match std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        Ok(id) if !id.trim().is_empty() => Observation::Live(ProcessBirth::Linux {
            boot_id: id.trim().to_string(),
            start_ticks,
        }),
        _ => Observation::Unknown,
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_stat(stat: &str) -> Option<(&str, u64)> {
    // comm can contain spaces and closing parentheses. Fields after its
    // final ')' begin with state (field 3); starttime is field 22.
    let fields: Vec<_> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    Some((*fields.first()?, fields.get(19)?.parse().ok()?))
}

#[cfg(target_os = "macos")]
pub fn observe(pid: u32) -> Observation {
    if pid == 0 || pid > i32::MAX as u32 {
        return Observation::Dead;
    }
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>();
    // SAFETY: a correctly sized writable proc_bsdinfo, query-only API.
    let read = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size as i32,
        )
    };
    if read as usize != size {
        return if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            Observation::Dead
        } else {
            Observation::Unknown
        };
    }
    // SAFETY: proc_pidinfo returned the entire initialized structure.
    let info = unsafe { info.assume_init() };
    if info.pbi_status == libc::SZOMB {
        return Observation::Dead;
    }
    Observation::Live(ProcessBirth::Macos {
        start_sec: info.pbi_start_tvsec,
        start_usec: info.pbi_start_tvusec,
    })
}

#[cfg(windows)]
pub fn observe(pid: u32) -> Observation {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INVALID_PARAMETER, FILETIME, GetLastError, STILL_ACTIVE,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return Observation::Dead;
    }
    // SAFETY: query-only handle, closed exactly once below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
            Observation::Dead
        } else {
            Observation::Unknown
        };
    }
    let mut code = 0;
    let mut times: [FILETIME; 4] = unsafe { std::mem::zeroed() };
    let result = unsafe {
        if GetExitCodeProcess(handle, &mut code) == 0 {
            Observation::Unknown
        } else if code != STILL_ACTIVE as u32 {
            Observation::Dead
        } else if GetProcessTimes(
            handle,
            &mut times[0],
            &mut times[1],
            &mut times[2],
            &mut times[3],
        ) == 0
        {
            Observation::Unknown
        } else {
            Observation::Live(ProcessBirth::Windows {
                creation_filetime: ((times[0].dwHighDateTime as u64) << 32)
                    | times[0].dwLowDateTime as u64,
            })
        }
    };
    unsafe {
        CloseHandle(handle);
    }
    result
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn observe(_pid: u32) -> Observation {
    Observation::Unknown
}

/// Compare the opened files' native identity, rather than trusting a path
/// substring or an executable name supplied by a stale process record.
pub fn same_file(a: &Path, b: &Path) -> bool {
    let (Ok(a), Ok(b)) = (std::fs::File::open(a), std::fs::File::open(b)) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (Ok(a), Ok(b)) = (a.metadata(), b.metadata()) else {
            return false;
        };
        a.is_file() && b.is_file() && a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let mut ai = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
        let mut bi = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
        // SAFETY: valid open file handles and writable, sized outputs.
        unsafe {
            if GetFileInformationByHandle(a.as_raw_handle().cast(), ai.as_mut_ptr()) == 0
                || GetFileInformationByHandle(b.as_raw_handle().cast(), bi.as_mut_ptr()) == 0
            {
                return false;
            }
            let (a, b) = (ai.assume_init(), bi.assume_init());
            (a.dwVolumeSerialNumber, a.nFileIndexHigh, a.nFileIndexLow)
                == (b.dwVolumeSerialNumber, b.nFileIndexHigh, b.nFileIndexLow)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (a, b);
        false
    }
}

/// A private Unix socket is a local capability. Keep its inode and its
/// parent's inode stable across connect/negotiation, and reject symlinks.
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
pub struct EndpointIdentity(u64, u64, u64, u64);

#[cfg(unix)]
pub fn endpoint_identity(addr: &str) -> Option<EndpointIdentity> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let socket = Path::new(addr.strip_prefix("unix:")?);
    let parent = socket.parent()?;
    let (Ok(s), Ok(p)) = (
        std::fs::symlink_metadata(socket),
        std::fs::symlink_metadata(parent),
    ) else {
        return None;
    };
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    if !s.file_type().is_socket()
        || !p.is_dir()
        || s.uid() != uid
        || p.uid() != uid
        || p.mode() & 0o077 != 0
    {
        return None;
    }
    Some(EndpointIdentity(s.dev(), s.ino(), p.dev(), p.ino()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_birth_matches_and_a_foreign_birth_does_not() {
        let pid = std::process::id();
        let now = birth(pid).expect("native birth identity");
        assert_eq!(ownership(Some(pid), Some(&now)), Ownership::Matching);
        let foreign = ProcessBirth::Windows {
            creation_filetime: 0,
        };
        assert_eq!(ownership(Some(pid), Some(&foreign)), Ownership::Gone);
        assert_eq!(ownership(Some(pid), None), Ownership::Unknown);
        assert_eq!(ownership(None, None), Ownership::Gone);
        assert_eq!(ownership(Some(0), Some(&now)), Ownership::Gone);
    }

    #[test]
    fn stat_parser_handles_process_names_with_parentheses() {
        let stat =
            "123 (a ) tricky (name)) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 98765 23";
        assert_eq!(linux_stat(stat), Some(("S", 98765)));
        assert_eq!(linux_stat("malformed"), None);
    }

    #[test]
    fn disk_identity_refuses_different_files() {
        let temp = tempfile::tempdir().unwrap();
        let a = temp.path().join("disk");
        let b = temp.path().join("other");
        std::fs::write(&a, b"a").unwrap();
        std::fs::write(&b, b"a").unwrap();
        assert!(same_file(&a, &a));
        assert!(!same_file(&a, &b));
        assert!(!same_file(&a, &temp.path().join("gone")));
    }
}

#[cfg(windows)]
pub mod pipe_security {
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
        GetTokenInformation, IsValidAcl, IsValidSid, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    struct LocalAllocation(*mut std::ffi::c_void);
    impl Drop for LocalAllocation {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }
    struct User {
        _storage: Vec<u8>,
        sid: PSID,
    }
    impl User {
        fn current() -> Result<Self, ()> {
            unsafe {
                let mut token: HANDLE = null_mut();
                if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                    return Err(());
                }
                let token = OwnedHandle::from_raw_handle(token);
                let mut size = 0;
                GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut size);
                if size == 0 {
                    return Err(());
                }
                let mut storage = vec![0u8; size as usize];
                if GetTokenInformation(
                    token.as_raw_handle(),
                    TokenUser,
                    storage.as_mut_ptr().cast(),
                    size,
                    &mut size,
                ) == 0
                {
                    return Err(());
                }
                let user = std::ptr::read_unaligned(storage.as_ptr().cast::<TOKEN_USER>());
                if IsValidSid(user.User.Sid) == 0 {
                    return Err(());
                }
                Ok(Self {
                    _storage: storage,
                    sid: user.User.Sid,
                })
            }
        }
    }
    fn known_sid(kind: i32) -> Result<Vec<u8>, ()> {
        unsafe {
            let mut size = 0;
            CreateWellKnownSid(kind, null_mut(), null_mut(), &mut size);
            if size == 0 {
                return Err(());
            }
            let mut storage = vec![0u8; size as usize];
            if CreateWellKnownSid(kind, null_mut(), storage.as_mut_ptr().cast(), &mut size) == 0 {
                return Err(());
            }
            Ok(storage)
        }
    }
    pub fn security(handle: HANDLE) -> Result<(), ()> {
        let user = User::current()?;
        let system = known_sid(WinLocalSystemSid)?;
        let admins = known_sid(WinBuiltinAdministratorsSid)?;
        unsafe {
            let mut owner: PSID = null_mut();
            let mut dacl: *mut ACL = null_mut();
            let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
            let status = GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            );
            let _descriptor = LocalAllocation(descriptor);
            if status != 0
                || owner.is_null()
                || IsValidSid(owner) == 0
                || EqualSid(owner, user.sid) == 0
                || dacl.is_null()
                || IsValidAcl(dacl) == 0
            {
                return Err(());
            }
            for index in 0..u32::from((*dacl).AceCount) {
                let mut ace: *mut std::ffi::c_void = null_mut();
                if GetAce(dacl, index, &mut ace) == 0 || ace.is_null() {
                    return Err(());
                }
                let header = &*(ace.cast::<windows_sys::Win32::Security::ACE_HEADER>());
                match header.AceType {
                    1 => continue, // ACCESS_DENIED_ACE_TYPE grants no access.
                    0 => {}        // ACCESS_ALLOWED_ACE_TYPE, the installer's simple DACL.
                    _ => return Err(()),
                }
                // A simple allowed ACE has an 8-byte header/mask then a SID,
                // whose own header is 8 bytes plus one DWORD per sub-authority.
                if header.AceSize < 16 {
                    return Err(());
                }
                let sid = std::ptr::addr_of!((*(ace.cast::<ACCESS_ALLOWED_ACE>())).SidStart)
                    .cast_mut()
                    .cast::<std::ffi::c_void>();
                let needed = 8 + 4 * usize::from(*sid.cast::<u8>().add(1));
                if needed > usize::from(header.AceSize) - 8 || IsValidSid(sid) == 0 {
                    return Err(());
                }
                if EqualSid(sid, user.sid) == 0
                    && EqualSid(sid, system.as_ptr().cast_mut().cast()) == 0
                    && EqualSid(sid, admins.as_ptr().cast_mut().cast()) == 0
                {
                    return Err(());
                }
            }
        }
        Ok(())
    }

    /// Provision a newly launched QEMU's pipe. The caller must first prove
    /// the opened handle's native server PID and birth match that launch.
    /// Existing/legacy endpoints never pass through this provisioning path.
    pub fn secure_launched(handle: HANDLE) -> Result<(), ()> {
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SetSecurityInfo,
        };
        use windows_sys::Win32::Security::{
            GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
        };
        let user = User::current()?;
        unsafe {
            let mut owner: PSID = null_mut();
            let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
            let status = GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            );
            let _owner_descriptor = LocalAllocation(descriptor);
            if status != 0
                || owner.is_null()
                || IsValidSid(owner) == 0
                || EqualSid(owner, user.sid) == 0
            {
                return Err(());
            }
            let mut sid_text = null_mut();
            if ConvertSidToStringSidW(user.sid, &mut sid_text) == 0 {
                return Err(());
            }
            let _sid_text = LocalAllocation(sid_text.cast());
            let mut len = 0;
            while *sid_text.add(len) != 0 {
                len += 1;
            }
            let sid =
                String::from_utf16(std::slice::from_raw_parts(sid_text, len)).map_err(|_| ())?;
            let sddl: Vec<u16> = format!("D:P(A;;GA;;;{sid})(A;;GA;;;SY)(A;;GA;;;BA)")
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                null_mut(),
            ) == 0
            {
                return Err(());
            }
            let _descriptor = LocalAllocation(descriptor);
            let mut present = 0;
            let mut defaulted = 0;
            let mut dacl = null_mut();
            if GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) == 0
                || present == 0
                || dacl.is_null()
            {
                return Err(());
            }
            if SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            ) != 0
            {
                return Err(());
            }
        }
        security(handle)
    }
}
