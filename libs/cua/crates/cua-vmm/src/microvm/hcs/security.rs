//! Windows account and protected-directory operations for the My Flip service.

use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_MEMBER_IN_ALIAS,
    ERROR_MEMBER_NOT_IN_ALIAS, ERROR_MORE_DATA, ERROR_SUCCESS, LocalFree,
};
use windows_sys::Win32::NetworkManagement::NetManagement::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};

use super::wide;
use crate::{Result, VmmError};

/// Names are resolved once. All grants are made to the resulting account SID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sid(String);

impl Sid {
    pub fn parse(text: &str) -> Result<Self> {
        let sid = Self(text.into());
        sid.native()?;
        Ok(sid)
    }

    pub fn lookup(account: &str) -> Result<Self> {
        Self::lookup_account(account).map(|(sid, _)| sid)
    }

    /// An owner discovery grant must identify one Windows user account.
    pub fn lookup_owner(account: &str) -> Result<Self> {
        let (sid, use_kind) = Self::lookup_account(account)?;
        if use_kind != SidTypeUser {
            return Err(VmmError::invalid(
                "the My Flip owner must be an individual Windows user account",
            ));
        }
        Ok(sid)
    }

    fn lookup_account(account: &str) -> Result<(Self, SID_NAME_USE)> {
        let account = wide(OsStr::new(account))?;
        let mut sid_len = 0;
        let mut domain_len = 0;
        let mut use_kind = 0;
        // SAFETY: first call asks for required lengths.
        unsafe {
            LookupAccountNameW(
                ptr::null(),
                account.as_ptr(),
                ptr::null_mut(),
                &mut sid_len,
                ptr::null_mut(),
                &mut domain_len,
                &mut use_kind,
            )
        };
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(error.into());
        }
        let mut sid = vec![0usize; (sid_len as usize).div_ceil(size_of::<usize>())];
        let mut domain = vec![0u16; domain_len as usize];
        let sid_ptr = sid.as_mut_ptr().cast();
        // SAFETY: correctly aligned SID storage and domain buffer from the required lengths.
        let ok = unsafe {
            LookupAccountNameW(
                ptr::null(),
                account.as_ptr(),
                sid_ptr,
                &mut sid_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut use_kind,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut text = ptr::null_mut();
        // SAFETY: sid_ptr points to the resolved account SID.
        if unsafe { ConvertSidToStringSidW(sid_ptr, &mut text) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let text = Local(text.cast());
        Ok((
            Self(String::from_utf16_lossy(wide_slice(text.0.cast()))),
            use_kind,
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn native(&self) -> Result<Local> {
        let text = wide(OsStr::new(&self.0))?;
        let mut sid = ptr::null_mut();
        // SAFETY: valid NUL-terminated SID string and return pointer.
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut sid) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Local(sid))
    }
}

/// The machine's real ProgramData, independent of caller environment.
pub fn program_data() -> Result<PathBuf> {
    let mut text = ptr::null_mut();
    // SAFETY: well-known folder identifier and writable output pointer.
    let status =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, ptr::null_mut(), &mut text) };
    if status < 0 || text.is_null() {
        return Err(VmmError::other(format!(
            "cannot open Windows ProgramData (0x{status:08x})"
        )));
    }
    let path = PathBuf::from(OsString::from_wide(wide_slice(text)));
    // SAFETY: the known-folder API returns a COM allocation to the caller.
    unsafe { CoTaskMemFree(text.cast()) };
    Ok(path)
}

/// Create or reopen a provider directory owned by Administrators. Grant the
/// service only the requested file rights and the owner only read access.
/// A preexisting reparse point or directory with different access is refused.
pub fn directory(path: &Path, service: Option<(&Sid, bool)>, reader: Option<&Sid>) -> Result<()> {
    let descriptor = directory_acl(service, reader)?;
    apply_directory(path, &descriptor)
}

/// Change only a directory already protected by the previous directory ACL.
pub fn change_service_access(path: &Path, service: &Sid, writing: bool, grant: bool) -> Result<()> {
    let restricted = directory_acl(Some((service, writing)), None)?;
    let admins = directory_acl(None, None)?;
    let name = wide(path.as_os_str())?;
    let (old, new) = if grant {
        (&admins, &restricted)
    } else {
        (&restricted, &admins)
    };
    if verify_directory(path, &name, new).is_ok() {
        return Ok(());
    }
    verify_directory(path, &name, old)?;
    let dacl = descriptor_parts(new)?.acl.as_ptr().cast::<ACL>();
    // SAFETY: both the directory name and DACL are owned buffers.
    let status = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    check(status)?;
    verify_directory(path, &name, new)
}

fn directory_acl(service: Option<(&Sid, bool)>, reader: Option<&Sid>) -> Result<Local> {
    let mut sddl = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)".to_string();
    if let Some((sid, write)) = service {
        let rights = if write { "0x001301bf" } else { "0x001200a9" };
        sddl.push_str(&format!("(A;OICI;{rights};;;{})", sid.as_str()));
    }
    if let Some(reader) = reader {
        // File generic read plus execute/traverse for opening the discovery file.
        sddl.push_str(&format!("(A;OICI;0x001200a9;;;{})", reader.as_str()));
    }
    let sddl = wide(OsStr::new(&sddl))?;
    let mut descriptor = ptr::null_mut();
    // SAFETY: SDDL string is NUL-terminated and the output is writable.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(Local(descriptor))
}

fn apply_directory(path: &Path, descriptor: &Local) -> Result<()> {
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let name = wide(path.as_os_str())?;
    // SAFETY: path and security attributes remain live through atomic directory creation.
    if unsafe { CreateDirectoryW(name.as_ptr(), &attrs) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(error.into());
        }
    }
    verify_directory(path, &name, descriptor)
}

fn verify_directory(path: &Path, name: &[u16], descriptor: &Local) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(VmmError::invalid(
            "the provider directory is a Windows reparse point",
        ));
    }
    let mut actual = ptr::null_mut();
    // SAFETY: returns an allocated descriptor for the named directory.
    let error = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut actual,
        )
    };
    check(error)?;
    let actual = Local(actual);
    let expected = descriptor_parts(descriptor)?;
    let present = descriptor_parts(&actual)?;
    // SAFETY: both pointers are to SIDs in the live descriptors.
    let same_owner = unsafe { EqualSid(expected.owner, present.owner) } != 0;
    if !same_owner || !present.protected || expected.acl != present.acl {
        return Err(VmmError::invalid(format!(
            "the service directory {} has unexpected Windows permissions",
            path.display()
        )));
    }
    Ok(())
}

struct Descriptor<'a> {
    owner: PSID,
    acl: &'a [u8],
    protected: bool,
}

fn descriptor_parts(descriptor: &Local) -> Result<Descriptor<'_>> {
    let mut owner = ptr::null_mut();
    let mut acl = ptr::null_mut();
    let (mut owner_defaulted, mut acl_defaulted, mut present, mut control, mut revision) =
        (0, 0, 0, 0, 0);
    // SAFETY: calls read an owned Windows descriptor and fill writable outputs.
    let ok = unsafe {
        GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut owner_defaulted) != 0
            && GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut acl, &mut acl_defaulted)
                != 0
            && GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) != 0
    };
    if !ok || owner.is_null() || present == 0 || acl.is_null() {
        return Err(VmmError::other("cannot verify the provider directory ACL"));
    }
    // SAFETY: Windows returned a complete ACL owned by the live descriptor.
    let acl = unsafe { std::slice::from_raw_parts(acl.cast::<u8>(), (*acl).AclSize as usize) };
    Ok(Descriptor {
        owner,
        acl,
        protected: control & SE_DACL_PROTECTED != 0,
    })
}

/// Query membership before journalling the grant. The built-in group is
/// looked up by SID so this works on non-English Windows installations.
pub fn hyperv_member(account: &Sid) -> Result<bool> {
    let group = hyperv_group()?;
    let account = account.native()?;
    let mut resume = 0;
    loop {
        let mut buffer = ptr::null_mut();
        let (mut count, mut total) = (0, 0);
        // SAFETY: live local group name and writable enumeration outputs.
        let status = unsafe {
            NetLocalGroupGetMembers(
                ptr::null(),
                group.as_ptr(),
                0,
                &mut buffer,
                u32::MAX,
                &mut count,
                &mut total,
                &mut resume,
            )
        };
        if status != ERROR_MORE_DATA {
            check(status)?;
        }
        let found = count > 0 && !buffer.is_null() && {
            // SAFETY: successful enumeration returns count entries at level zero.
            let entries = unsafe {
                std::slice::from_raw_parts(
                    buffer.cast::<LOCALGROUP_MEMBERS_INFO_0>(),
                    count as usize,
                )
            };
            entries.iter().any(|member| {
                // SAFETY: the two SIDs live through comparison.
                unsafe { EqualSid(member.lgrmi0_sid, account.0) != 0 }
            })
        };
        if !buffer.is_null() {
            // SAFETY: the buffer belongs to NetAPI.
            unsafe { NetApiBufferFree(buffer.cast()) };
        }
        if found || status != ERROR_MORE_DATA {
            return Ok(found);
        }
    }
}

/// Apply or remove only the specified virtual account's Hyper-V permission.
pub fn set_hyperv_member(account: &Sid, add: bool) -> Result<()> {
    let group = hyperv_group()?;
    let account = account.native()?;
    let member = LOCALGROUP_MEMBERS_INFO_0 {
        lgrmi0_sid: account.0,
    };
    let set = if add {
        NetLocalGroupAddMembers
    } else {
        NetLocalGroupDelMembers
    };
    // SAFETY: the group name, one level-zero entry, and its SID are live.
    let status = unsafe {
        set(
            ptr::null(),
            group.as_ptr(),
            0,
            (&member as *const LOCALGROUP_MEMBERS_INFO_0).cast(),
            1,
        )
    };
    if (add && status == ERROR_MEMBER_IN_ALIAS) || (!add && status == ERROR_MEMBER_NOT_IN_ALIAS) {
        return Ok(());
    }
    check(status)
}

fn hyperv_group() -> Result<Vec<u16>> {
    let sid = Sid("S-1-5-32-578".into()).native()?;
    let mut name = [0u16; 256];
    let mut domain = [0u16; 256];
    let (mut name_len, mut domain_len, mut use_kind) = (name.len() as u32, domain.len() as u32, 0);
    // SAFETY: known built-in SID and writable account name and domain buffers.
    if unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid.0,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut use_kind,
        )
    } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(name[..=name_len as usize].to_vec())
}

fn check(status: u32) -> Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32).into())
    }
}

struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: SID and security descriptor APIs allocate these with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

fn wide_slice<'a>(text: *const u16) -> &'a [u16] {
    // SAFETY: caller owns a live, non-null buffer containing a terminated string.
    unsafe {
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        std::slice::from_raw_parts(text, len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "creates an administrator-owned test directory on an elevated Windows guest"]
    fn an_elevated_install_reopens_only_its_protected_directory() {
        let root = tempfile::tempdir_in(program_data().unwrap()).unwrap();
        let directory = root.path().join("private");
        let ordinary = root.path().join("ordinary");
        std::fs::create_dir(&ordinary).unwrap();
        super::directory(&directory, None, None).unwrap();
        super::directory(&directory, None, None).unwrap();
        assert!(matches!(
            super::directory(&ordinary, None, None),
            Err(VmmError::Invalid(reason)) if reason.contains("unexpected Windows permissions")
        ));
    }
}
