//! Read-only credentials for an existing VM in this connector's private provider.
//!
//! The caller must first authenticate the current connection's environment token
//! and obtain `private_cua_home` from the installed provider policy, never MCP args.
//! This module accepts only a local VM id and its trusted owner workspace. It
//! never starts a process, rotates a credential, or writes provider state.
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

#[cfg(windows)]
pub(crate) fn verify_qmp_pipe(file: &std::fs::File) -> Result<(), AccessError> {
    platform::security(file)
}

#[cfg(all(test, windows))]
pub(crate) fn test_private_qmp_pipe(address: &str) -> tokio::net::windows::named_pipe::NamedPipeServer {
    platform::test_private_qmp_pipe(address)
}

pub(crate) fn validate_private_directory(path: &Path) -> Result<(), AccessError> {
    platform::Home::open(path)?.check_current()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessError {
    InvalidScope,
    NotProvided,
    InvalidState,
    UnsafePrivateState,
    MissingCredential,
    Unavailable,
    ConcurrentChange,
}
impl fmt::Display for AccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidScope => "the VM id must match this trusted owner workspace",
            Self::NotProvided => "this VM is not currently routed by this private provider",
            Self::InvalidState => "the private VM registry and local state do not agree",
            Self::UnsafePrivateState => "private VM state must use current-owner private files and directories without links",
            Self::MissingCredential => "this existing VM has no valid credential in this private provider",
            Self::Unavailable => "the private VM registry or local state is unavailable",
            Self::ConcurrentChange => "the private VM state changed during access discovery; retry through the current connection",
        })
    }
}
impl std::error::Error for AccessError {}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Provided {
    local_space: String,
    name: String,
    kind: String,
    os: String,
    image: String,
    runtime: String,
    direct_port: u16,
    routed: bool,
}
#[derive(Deserialize)]
struct State {
    name: String,
    runtime_type: String,
    api_port: u16,
    #[serde(default)]
    image: Value,
    #[serde(default)]
    env_token: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    #[serde(default)]
    token: Option<String>,
    #[serde(default, rename = "url")]
    _url: Option<String>,
    #[serde(default, rename = "service_urls")]
    _service_urls: BTreeMap<String, String>,
}
struct Credentials(BTreeMap<String, Credential>);
impl<'de> Deserialize<'de> for Credentials {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Entries;
        impl<'de> serde::de::Visitor<'de> for Entries {
            type Value = Credentials;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("the private credential map")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut input: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = BTreeMap::new();
                while let Some((key, value)) = input.next_entry::<String, Credential>()? {
                    if values.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate credential identity"));
                    }
                }
                Ok(Credentials(values))
            }
        }
        deserializer.deserialize_map(Entries)
    }
}

fn scoped_name<'a>(space: &'a str, workspace: &str) -> Result<&'a str, AccessError> {
    if workspace.len() != 64
        || !workspace
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(AccessError::InvalidScope);
    }
    let name = space
        .strip_prefix("local:")
        .ok_or(AccessError::InvalidScope)?;
    let digest = format!("{:x}", Sha256::digest(workspace.as_bytes()));
    let prefix = format!("flip-{}-", &digest[..20]);
    if !name.starts_with(&prefix)
        || name.len() == prefix.len()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AccessError::InvalidScope);
    }
    Ok(name)
}

fn valid_token(token: &str) -> bool {
    !token.is_empty() && !token.chars().any(char::is_control)
}

/// Recover current access to an existing, routed VM. Authentication is performed
/// by the enclosing current-connection provider before calling this function.
/// Credential bytes are returned only to its structured internal response.
pub fn read_access(
    private_cua_home: &Path,
    space: &str,
    workspace: &str,
) -> Result<Value, AccessError> {
    let name = scoped_name(space, workspace)?;
    let home = platform::Home::open(private_cua_home)?;
    let provided_file = home
        .read(&["host", "provided-spaces.json"], false)?
        .ok_or(AccessError::Unavailable)?;
    let entries: Vec<Provided> =
        serde_json::from_slice(&provided_file.bytes).map_err(|_| AccessError::InvalidState)?;
    let mut matches = entries.into_iter().filter(|row| row.local_space == space);
    let provided = matches.next().ok_or(AccessError::NotProvided)?;
    if matches.next().is_some() {
        return Err(AccessError::InvalidState);
    }
    if provided.name != name
        || provided.local_space != format!("local:{}", provided.name)
        || provided.kind != "vm"
        || !provided.routed
        || provided.direct_port == 0
    {
        return Err(AccessError::NotProvided);
    }
    let state_file = home
        .read(&["sandboxes", &format!("{name}.json")], false)?
        .ok_or(AccessError::Unavailable)?;
    let state: State =
        serde_json::from_slice(&state_file.bytes).map_err(|_| AccessError::InvalidState)?;
    if state.name != name
        || state.runtime_type.is_empty()
        || state.runtime_type != provided.runtime
        || state.api_port == 0
        || state
            .image
            .get("kind")
            .is_some_and(|kind| !kind.is_null() && kind.as_str() != Some("vm"))
    {
        return Err(AccessError::InvalidState);
    }
    // directPort belongs to the provider's current routed loopback forward;
    // it is intentionally not required to equal LocalState.api_port.
    let credential_file = home.read(&["spaces-credentials.json"], true)?;
    let registry_token = if let Some(file) = &credential_file {
        let mut registry: Credentials =
            serde_json::from_slice(&file.bytes).map_err(|_| AccessError::InvalidState)?;
        registry.0.remove(space).and_then(|record| record.token)
    } else {
        None
    };
    let token = registry_token
        .or(state.env_token)
        .filter(|token| valid_token(token))
        .ok_or(AccessError::MissingCredential)?;
    provided_file.check_current()?;
    state_file.check_current()?;
    if let Some(file) = &credential_file {
        file.check_current()?;
    } else if home.read(&["spaces-credentials.json"], true)?.is_some() {
        return Err(AccessError::ConcurrentChange);
    }
    home.check_current()?;
    Ok(serde_json::json!({"space":{
        "localSpace":provided.local_space,"name":provided.name,"kind":provided.kind,
        "os":provided.os,"image":provided.image,"runtime":provided.runtime,
        "directPort":provided.direct_port,"directToken":token
    }}))
}

/// Read only the fixed private QEMU record for an existing owned/routed guest.
/// The restart adapter shares the access module's anchored file/ACL proof;
/// callers cannot select an arbitrary host file through this interface.
pub(crate) fn read_qemu_state(
    private_cua_home: &Path,
    space: &str,
    workspace: &str,
) -> Result<Vec<u8>, AccessError> {
    let name = scoped_name(space, workspace)?;
    let access = read_access(private_cua_home, space, workspace)?;
    if access.pointer("/space/runtime").and_then(Value::as_str) != Some("qemu") {
        return Err(AccessError::InvalidState);
    }
    let home = platform::Home::open(private_cua_home)?;
    let file = home
        .read(&["vmm", "qemu", name, "state.json"], false)?
        .ok_or(AccessError::Unavailable)?;
    file.check_current()?;
    home.check_current()?;
    // A state read cannot retain authority after the provider unroutes it.
    read_access(private_cua_home, space, workspace)?;
    Ok(file.bytes)
}

/// The packaged Lume 0.6.0 cannot suspend guest memory. Its installer writes
/// this marker only after checking the official runtime's signature. A future
/// runtime upgrade must qualify reboot semantics rather than inherit them.
pub(crate) fn verify_lume_060(
    private_cua_home: &Path,
    space: &str,
    workspace: &str,
) -> Result<(), AccessError> {
    let access = read_access(private_cua_home, space, workspace)?;
    if access.pointer("/space/runtime").and_then(Value::as_str) != Some("lume") {
        return Err(AccessError::InvalidState);
    }
    let home = platform::Home::open(private_cua_home)?;
    let marker = home
        .read(&["runtimes", "lume", "0.6.0", ".verified"], false)?
        .ok_or(AccessError::Unavailable)?;
    if marker.bytes != b"0.6.0" {
        return Err(AccessError::InvalidState);
    }
    marker.check_current()?;
    home.check_current()?;
    read_access(private_cua_home, space, workspace)?;
    Ok(())
}

#[cfg(unix)]
mod platform {
    use super::AccessError;
    use std::ffi::CString;
    use std::fs::{File, Metadata, OpenOptions};
    use std::io::Read as _;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::path::{Path, PathBuf};

    #[derive(PartialEq, Eq)]
    struct Stamp {
        dev: u64,
        ino: u64,
        len: u64,
        mode: u32,
        uid: u32,
        links: u64,
        mtime: (i64, i64),
        ctime: (i64, i64),
    }
    fn stamp(m: &Metadata) -> Stamp {
        Stamp {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            mode: m.mode(),
            uid: m.uid(),
            links: m.nlink(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
    fn private(m: &Metadata, directory: bool) -> Result<(), AccessError> {
        if m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o077 != 0
            || if directory {
                !m.is_dir()
            } else {
                !m.is_file() || m.nlink() != 1
            }
        {
            Err(AccessError::UnsafePrivateState)
        } else {
            Ok(())
        }
    }
    fn component(
        parent: &File,
        name: &str,
        directory: bool,
        optional: bool,
    ) -> Result<Option<File>, AccessError> {
        let name = CString::new(name).map_err(|_| AccessError::InvalidScope)?;
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if directory { libc::O_DIRECTORY } else { 0 };
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if optional && error.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ELOOP) | Some(libc::ENOTDIR)
                ) || error.kind() == std::io::ErrorKind::PermissionDenied
                {
                    AccessError::UnsafePrivateState
                } else {
                    AccessError::Unavailable
                },
            );
        }
        let file = unsafe { File::from_raw_fd(fd) };
        private(
            &file.metadata().map_err(|_| AccessError::Unavailable)?,
            directory,
        )?;
        Ok(Some(file))
    }
    struct Binding {
        parent: File,
        name: String,
        file: File,
    }
    impl Binding {
        fn check(&self) -> Result<(), AccessError> {
            let current = component(&self.parent, &self.name, true, false)?
                .ok_or(AccessError::ConcurrentChange)?;
            let old = self.file.metadata().map_err(|_| AccessError::Unavailable)?;
            let now = current.metadata().map_err(|_| AccessError::Unavailable)?;
            if old.dev() != now.dev() || old.ino() != now.ino() {
                Err(AccessError::ConcurrentChange)
            } else {
                Ok(())
            }
        }
    }
    pub(super) struct Home {
        path: PathBuf,
        file: File,
    }
    impl Home {
        pub fn open(path: &Path) -> Result<Self, AccessError> {
            if !path.is_absolute()
                || path
                    .components()
                    .any(|part| matches!(part, std::path::Component::ParentDir))
            {
                return Err(AccessError::UnsafePrivateState);
            }
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .map_err(|_| AccessError::UnsafePrivateState)?;
            private(
                &file.metadata().map_err(|_| AccessError::Unavailable)?,
                true,
            )?;
            Ok(Self {
                path: path.to_owned(),
                file,
            })
        }
        pub fn check_current(&self) -> Result<(), AccessError> {
            let current = Self::open(&self.path)?;
            let old = self.file.metadata().map_err(|_| AccessError::Unavailable)?;
            let now = current
                .file
                .metadata()
                .map_err(|_| AccessError::Unavailable)?;
            if old.dev() != now.dev() || old.ino() != now.ino() {
                Err(AccessError::ConcurrentChange)
            } else {
                Ok(())
            }
        }
        pub fn read(
            &self,
            parts: &[&str],
            optional: bool,
        ) -> Result<Option<Document>, AccessError> {
            let (name, dirs) = parts.split_last().ok_or(AccessError::InvalidScope)?;
            let mut parent = self
                .file
                .try_clone()
                .map_err(|_| AccessError::Unavailable)?;
            let mut bindings = Vec::new();
            for dir in dirs {
                let file = component(&parent, dir, true, false)?.ok_or(AccessError::Unavailable)?;
                bindings.push(Binding {
                    parent,
                    name: (*dir).to_owned(),
                    file: file.try_clone().map_err(|_| AccessError::Unavailable)?,
                });
                parent = file;
            }
            let Some(mut file) = component(&parent, name, false, optional)? else {
                return Ok(None);
            };
            let initial = stamp(&file.metadata().map_err(|_| AccessError::Unavailable)?);
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)
                .map_err(|_| AccessError::Unavailable)?;
            let document = Document {
                bytes,
                parent,
                name: (*name).to_owned(),
                file,
                initial,
                bindings,
            };
            document.check_current()?;
            Ok(Some(document))
        }
    }
    pub(super) struct Document {
        pub bytes: Vec<u8>,
        parent: File,
        name: String,
        file: File,
        initial: Stamp,
        bindings: Vec<Binding>,
    }
    impl Document {
        pub fn check_current(&self) -> Result<(), AccessError> {
            for binding in &self.bindings {
                binding.check()?;
            }
            let current = component(&self.parent, &self.name, false, false)?
                .ok_or(AccessError::ConcurrentChange)?;
            let held = self.file.metadata().map_err(|_| AccessError::Unavailable)?;
            private(&held, false)?;
            if stamp(&held) != self.initial
                || stamp(&current.metadata().map_err(|_| AccessError::Unavailable)?) != self.initial
            {
                Err(AccessError::ConcurrentChange)
            } else {
                Ok(())
            }
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::AccessError;
    use std::fs::{File, OpenOptions};
    use std::io::Read as _;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use std::path::{Component, Path, PathBuf, Prefix};
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetAce, GetTokenInformation, IsValidAcl, IsValidSid,
        TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE, ACL,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_READ, FILE_SHARE_READ, READ_CONTROL,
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
        fn current() -> Result<Self, AccessError> {
            unsafe {
                let mut token: HANDLE = null_mut();
                if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                    return Err(AccessError::Unavailable);
                }
                let token = OwnedHandle::from_raw_handle(token);
                let mut size = 0;
                GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut size);
                if size == 0 {
                    return Err(AccessError::Unavailable);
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
                    return Err(AccessError::Unavailable);
                }
                let user = std::ptr::read_unaligned(storage.as_ptr().cast::<TOKEN_USER>());
                if IsValidSid(user.User.Sid) == 0 {
                    return Err(AccessError::UnsafePrivateState);
                }
                Ok(Self {
                    _storage: storage,
                    sid: user.User.Sid,
                })
            }
        }
    }
    fn known_sid(kind: i32) -> Result<Vec<u8>, AccessError> {
        unsafe {
            let mut size = 0;
            CreateWellKnownSid(kind, null_mut(), null_mut(), &mut size);
            if size == 0 {
                return Err(AccessError::Unavailable);
            }
            let mut storage = vec![0u8; size as usize];
            if CreateWellKnownSid(kind, null_mut(), storage.as_mut_ptr().cast(), &mut size) == 0 {
                return Err(AccessError::Unavailable);
            }
            Ok(storage)
        }
    }
    pub(super) fn security(file: &File) -> Result<(), AccessError> {
        let user = User::current()?;
        let system = known_sid(WinLocalSystemSid)?;
        let admins = known_sid(WinBuiltinAdministratorsSid)?;
        unsafe {
            let mut owner: PSID = null_mut();
            let mut dacl: *mut ACL = null_mut();
            let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
            let status = GetSecurityInfo(
                file.as_raw_handle(),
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
                return Err(AccessError::UnsafePrivateState);
            }
            for index in 0..u32::from((*dacl).AceCount) {
                let mut ace: *mut std::ffi::c_void = null_mut();
                if GetAce(dacl, index, &mut ace) == 0 || ace.is_null() {
                    return Err(AccessError::UnsafePrivateState);
                }
                let header = &*(ace.cast::<windows_sys::Win32::Security::ACE_HEADER>());
                match header.AceType {
                    1 => continue, // ACCESS_DENIED_ACE_TYPE grants no access.
                    0 => {}        // ACCESS_ALLOWED_ACE_TYPE, the installer's simple DACL.
                    _ => return Err(AccessError::UnsafePrivateState),
                }
                // A simple allowed ACE has an 8-byte header/mask then a SID,
                // whose own header is 8 bytes plus one DWORD per sub-authority.
                if header.AceSize < 16 {
                    return Err(AccessError::UnsafePrivateState);
                }
                let sid = std::ptr::addr_of!((*(ace.cast::<ACCESS_ALLOWED_ACE>())).SidStart)
                    .cast_mut()
                    .cast::<std::ffi::c_void>();
                let needed = 8 + 4 * usize::from(*sid.cast::<u8>().add(1));
                if needed > usize::from(header.AceSize) - 8 || IsValidSid(sid) == 0 {
                    return Err(AccessError::UnsafePrivateState);
                }
                if EqualSid(sid, user.sid) == 0
                    && EqualSid(sid, system.as_ptr().cast_mut().cast()) == 0
                    && EqualSid(sid, admins.as_ptr().cast_mut().cast()) == 0
                {
                    return Err(AccessError::UnsafePrivateState);
                }
            }
        }
        Ok(())
    }
    #[derive(PartialEq, Eq)]
    struct Stamp {
        volume: u32,
        index: (u32, u32),
        size: (u32, u32),
        written: (u32, u32),
        attributes: u32,
        links: u32,
    }
    fn info(file: &File, directory: bool) -> Result<Stamp, AccessError> {
        let mut value: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut value) } == 0 {
            return Err(AccessError::Unavailable);
        }
        if value.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (value.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
            || (!directory && value.nNumberOfLinks != 1)
        {
            return Err(AccessError::UnsafePrivateState);
        }
        Ok(Stamp {
            volume: value.dwVolumeSerialNumber,
            index: (value.nFileIndexHigh, value.nFileIndexLow),
            size: (value.nFileSizeHigh, value.nFileSizeLow),
            written: (
                value.ftLastWriteTime.dwHighDateTime,
                value.ftLastWriteTime.dwLowDateTime,
            ),
            attributes: value.dwFileAttributes,
            links: value.nNumberOfLinks,
        })
    }
    fn open(
        path: &Path,
        directory: bool,
        private: bool,
        optional: bool,
    ) -> Result<Option<File>, AccessError> {
        let result = OpenOptions::new()
            .read(true)
            .access_mode(FILE_GENERIC_READ | READ_CONTROL)
            // Holding each checked component without write/delete sharing stops
            // its replacement by a reparse point while child paths are opened.
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path);
        let file = match result {
            Ok(file) => file,
            Err(error) if optional && error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None)
            }
            Err(_) => return Err(AccessError::Unavailable),
        };
        info(&file, directory)?;
        if private {
            security(&file)?;
        }
        Ok(Some(file))
    }
    struct Binding {
        path: PathBuf,
        file: File,
        private: bool,
        volume: u32,
        index: (u32, u32),
    }
    impl Binding {
        fn new(path: PathBuf, private: bool) -> Result<Self, AccessError> {
            let file = open(&path, true, private, false)?.ok_or(AccessError::Unavailable)?;
            let stamp = info(&file, true)?;
            Ok(Self {
                path,
                file,
                private,
                volume: stamp.volume,
                index: stamp.index,
            })
        }
        fn check(&self) -> Result<(), AccessError> {
            let current = open(&self.path, true, self.private, false)?
                .ok_or(AccessError::ConcurrentChange)?;
            let stamp = info(&current, true)?;
            if stamp.volume != self.volume || stamp.index != self.index {
                Err(AccessError::ConcurrentChange)
            } else {
                Ok(())
            }
        }
        fn duplicate(&self) -> Result<Self, AccessError> {
            Ok(Self {
                path: self.path.clone(),
                file: self
                    .file
                    .try_clone()
                    .map_err(|_| AccessError::Unavailable)?,
                private: self.private,
                volume: self.volume,
                index: self.index,
            })
        }
    }
    pub(super) struct Home {
        path: PathBuf,
        chain: Vec<Binding>,
    }
    impl Home {
        pub fn open(path: &Path) -> Result<Self, AccessError> {
            if !path.is_absolute() {
                return Err(AccessError::UnsafePrivateState);
            }
            let parts: Vec<_> = path.components().collect();
            if !matches!(parts.first(),Some(Component::Prefix(prefix)) if matches!(prefix.kind(),Prefix::Disk(_)|Prefix::VerbatimDisk(_)))
            {
                return Err(AccessError::UnsafePrivateState);
            }
            let mut current = PathBuf::new();
            let mut chain = Vec::new();
            for (index, part) in parts.iter().enumerate() {
                match part {
                    Component::Prefix(prefix) => current.push(prefix.as_os_str()),
                    Component::RootDir => current.push(part.as_os_str()),
                    Component::Normal(name) => current.push(name),
                    _ => return Err(AccessError::UnsafePrivateState),
                }
                if !matches!(part, Component::Prefix(_)) {
                    chain.push(Binding::new(current.clone(), index + 1 == parts.len())?);
                }
            }
            Ok(Self {
                path: path.to_owned(),
                chain,
            })
        }
        pub fn check_current(&self) -> Result<(), AccessError> {
            for binding in &self.chain {
                binding.check()?;
            }
            Ok(())
        }
        pub fn read(
            &self,
            parts: &[&str],
            optional: bool,
        ) -> Result<Option<Document>, AccessError> {
            let (name, dirs) = parts.split_last().ok_or(AccessError::InvalidScope)?;
            let mut chain: Vec<_> = self
                .chain
                .iter()
                .map(Binding::duplicate)
                .collect::<Result<_, _>>()?;
            let mut path = self.path.clone();
            for dir in dirs {
                path.push(dir);
                chain.push(Binding::new(path.clone(), true)?);
            }
            path.push(name);
            let Some(mut file) = open(&path, false, true, optional)? else {
                return Ok(None);
            };
            let initial = info(&file, false)?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)
                .map_err(|_| AccessError::Unavailable)?;
            let document = Document {
                bytes,
                path,
                file,
                initial,
                chain,
            };
            document.check_current()?;
            Ok(Some(document))
        }
    }
    pub(super) struct Document {
        pub bytes: Vec<u8>,
        path: PathBuf,
        file: File,
        initial: Stamp,
        chain: Vec<Binding>,
    }
    impl Document {
        pub fn check_current(&self) -> Result<(), AccessError> {
            for binding in &self.chain {
                binding.check()?;
            }
            security(&self.file)?;
            let current =
                open(&self.path, false, true, false)?.ok_or(AccessError::ConcurrentChange)?;
            if info(&self.file, false)? != self.initial || info(&current, false)? != self.initial {
                Err(AccessError::ConcurrentChange)
            } else {
                Ok(())
            }
        }
    }

    #[cfg(test)]
    fn test_descriptor(broad: bool) -> LocalAllocation {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        };
        let user = User::current().unwrap();
        unsafe {
            let mut text: windows_sys::core::PWSTR = null_mut();
            assert_ne!(ConvertSidToStringSidW(user.sid, &mut text), 0);
            let _text = LocalAllocation(text.cast());
            let mut length = 0;
            while *text.add(length) != 0 {
                length += 1;
            }
            let sid = String::from_utf16(std::slice::from_raw_parts(text, length)).unwrap();
            let sddl = format!(
                "D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){}",
                if broad { "(A;OICI;FR;;;WD)" } else { "" }
            );
            let wide: Vec<u16> = std::ffi::OsStr::new(&sddl)
                .encode_wide()
                .chain(Some(0))
                .collect();
            let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut()
                ),
                0
            );
            LocalAllocation(descriptor)
        }
    }

    #[cfg(test)]
    pub(super) fn test_private_qmp_pipe(address: &str) -> tokio::net::windows::named_pipe::NamedPipeServer {
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        let descriptor = test_descriptor(false);
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        unsafe {
            tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(true)
                .create_with_security_attributes_raw(address, (&mut attributes as *mut SECURITY_ATTRIBUTES).cast())
                .unwrap()
        }
    }

    #[cfg(test)]
    pub(super) fn test_private(path: &Path, broad: bool) {
        use windows_sys::Win32::Security::Authorization::SetSecurityInfo;
        use windows_sys::Win32::Security::{
            GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_SHARE_DELETE, FILE_SHARE_WRITE, WRITE_DAC,
        };
        let descriptor = test_descriptor(broad);
        unsafe {
            let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut());
            assert_ne!(
                GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted),
                0
            );
            assert_ne!(present, 0);
            let file = OpenOptions::new()
                .access_mode(READ_CONTROL | WRITE_DAC)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)
                .unwrap();
            assert_eq!(
                SetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    dacl,
                    std::ptr::null()
                ),
                0
            );
        }
    }
    #[cfg(test)]
    pub(super) fn test_junction(path: &Path, target: &Path) {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_GENERIC_WRITE, FILE_SHARE_DELETE, FILE_SHARE_WRITE,
        };
        unsafe extern "system" {
            fn DeviceIoControl(
                device: HANDLE,
                code: u32,
                input: *const std::ffi::c_void,
                input_len: u32,
                output: *mut std::ffi::c_void,
                output_len: u32,
                returned: *mut u32,
                overlapped: *mut std::ffi::c_void,
            ) -> i32;
        }
        std::fs::create_dir(path).unwrap();
        let print: Vec<u16> = target.as_os_str().encode_wide().collect();
        let substitute: Vec<u16> = std::ffi::OsStr::new(&format!("\\??\\{}", target.display()))
            .encode_wide()
            .collect();
        let data_len = 8 + (substitute.len() + 1 + print.len() + 1) * 2;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xA0000003u32.to_le_bytes()); // IO_REPARSE_TAG_MOUNT_POINT
        bytes.extend_from_slice(&(data_len as u16).to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        for value in [
            0u16,
            (substitute.len() * 2) as u16,
            ((substitute.len() + 1) * 2) as u16,
            (print.len() * 2) as u16,
        ] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        for value in substitute
            .into_iter()
            .chain(Some(0))
            .chain(print)
            .chain(Some(0))
        {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        let file = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap();
        let mut returned = 0;
        assert_ne!(
            unsafe {
                DeviceIoControl(
                    file.as_raw_handle(),
                    0x000900a4,
                    bytes.as_ptr().cast(),
                    bytes.len() as u32,
                    null_mut(),
                    0,
                    &mut returned,
                    null_mut(),
                )
            },
            0,
            "junction fixture failed: {}",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;

    fn make_private(path: &Path, directory: bool) {
        #[cfg(unix)]
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if directory { 0o700 } else { 0o600 }),
        )
        .unwrap();
        #[cfg(windows)]
        {
            let _ = directory;
            platform::test_private(path, false);
        }
    }
    struct Fixture {
        _temp: tempfile::TempDir,
        home: PathBuf,
        workspace: String,
        name: String,
        space: String,
    }
    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let home = temp.path().join("provider");
            fs::create_dir(&home).unwrap();
            make_private(&home, true);
            for name in ["host", "sandboxes"] {
                fs::create_dir(home.join(name)).unwrap();
                make_private(&home.join(name), true);
            }
            let fixture = Self {
                _temp: temp,
                home,
                workspace: "a".repeat(64),
                name: "flip-ffe054fe7ae0cb6dc65c-preserved".into(),
                space: "local:flip-ffe054fe7ae0cb6dc65c-preserved".into(),
            };
            fixture.write("host/provided-spaces.json", &json!([fixture.row()]));
            fixture.write(
                &format!("sandboxes/{}.json", fixture.name),
                &fixture.state(),
            );
            fixture
        }
        fn row(&self) -> Value {
            json!({"localSpace":self.space,"name":self.name,"kind":"vm","os":"linux","runtime":"qemu","image":"linux","directPort":42123,"routed":true,"createdByAccount":"local"})
        }
        fn state(&self) -> Value {
            json!({"name":self.name,"runtime_type":"qemu","image":{"kind":"vm","os_type":"linux"},"host":"127.0.0.1","api_port":43123,"status":"running","env_token":"state-fixture-secret"})
        }
        fn write(&self, name: &str, data: &Value) {
            let path = self.home.join(name);
            fs::write(&path, data.to_string()).unwrap();
            make_private(&path, false);
        }
        fn read(&self) -> Result<Value, AccessError> {
            read_access(&self.home, &self.space, &self.workspace)
        }
        fn credentials(&self, token: Value) {
            self.write(
                "spaces-credentials.json",
                &json!({self.space.clone():{"token":token}}),
            );
        }
        fn snapshot(&self) -> Vec<(PathBuf, Vec<u8>)> {
            let mut files = Vec::new();
            for dir in [
                self.home.clone(),
                self.home.join("host"),
                self.home.join("sandboxes"),
            ] {
                for item in fs::read_dir(dir).unwrap() {
                    let path = item.unwrap().path();
                    if path.is_file() {
                        files.push((path.clone(), fs::read(path).unwrap()));
                    }
                }
            }
            files.sort();
            files
        }
    }
    #[test]
    fn existing_registry_token_is_preferred_without_mutating_any_state() {
        let f = Fixture::new();
        f.credentials(json!("registry-fixture-secret"));
        let before = f.snapshot();
        let result = f.read().unwrap();
        assert_eq!(result["space"]["directToken"], "registry-fixture-secret");
        assert_eq!(result["space"]["directPort"], 42123);
        assert_eq!(result["space"]["localSpace"], f.space);
        assert_eq!(f.snapshot(), before);
    }
    #[test]
    fn absent_or_null_registry_token_uses_only_top_level_existing_env_token() {
        let f = Fixture::new();
        assert_eq!(
            f.read().unwrap()["space"]["directToken"],
            "state-fixture-secret"
        );
        f.credentials(Value::Null);
        assert_eq!(
            f.read().unwrap()["space"]["directToken"],
            "state-fixture-secret"
        );
        let mut state = f.state();
        state.as_object_mut().unwrap().remove("env_token");
        state["extra"] = json!({"env_token":"nested-fixture-secret"});
        f.write(&format!("sandboxes/{}.json", f.name), &state);
        assert!(f.read().is_err());
    }
    #[test]
    fn wrong_owner_scope_remote_ids_and_path_arguments_are_rejected() {
        let f = Fixture::new();
        for space in [
            "/etc/shadow",
            "local:../state",
            "relay:machine",
            "local:flip-foreign-guest",
        ] {
            assert!(read_access(&f.home, space, &f.workspace).is_err());
        }
        for workspace in ["", "../workspace", &"b".repeat(64), &"A".repeat(64)] {
            assert!(read_access(&f.home, &f.space, workspace).is_err());
        }
    }
    #[test]
    fn provider_membership_routing_kind_and_port_are_required() {
        let f = Fixture::new();
        for (key, value) in [
            ("routed", json!(false)),
            ("kind", json!("container")),
            ("directPort", json!(0)),
            ("localSpace", json!("local:another")),
        ] {
            let mut row = f.row();
            row[key] = value;
            f.write("host/provided-spaces.json", &json!([row]));
            assert!(f.read().is_err());
        }
        f.write("host/provided-spaces.json", &json!([f.row(), f.row()]));
        assert!(f.read().is_err());
    }
    #[test]
    fn local_state_must_match_the_existing_provided_vm() {
        let f = Fixture::new();
        for (key, value) in [
            ("name", json!("other")),
            ("runtime_type", json!("lume")),
            ("api_port", json!(0)),
            ("image", json!({"kind":"container"})),
        ] {
            let mut state = f.state();
            state[key] = value;
            f.write(&format!("sandboxes/{}.json", f.name), &state);
            assert!(f.read().is_err());
        }
    }
    #[test]
    fn malformed_present_credentials_fail_without_exposing_their_contents() {
        let f = Fixture::new();
        for token in [json!(""), json!("fixture-secret\nheader"), json!(123)] {
            f.credentials(token);
            let error = f.read().unwrap_err();
            assert!(!format!("{error:?} {error}").contains("fixture-secret"));
        }
        f.credentials(json!("valid-opaque-fixture"));
        assert!(f.read().is_ok());
    }
    #[cfg(unix)]
    #[test]
    fn symlinked_private_roots_directories_and_files_are_rejected() {
        for item in [
            "host/provided-spaces.json",
            "spaces-credentials.json",
            "host",
            "sandboxes",
        ] {
            let f = Fixture::new();
            f.credentials(json!("registry-fixture-secret"));
            let original = f.home.join(item);
            let moved = f._temp.path().join("moved");
            fs::rename(&original, &moved).unwrap();
            symlink(&moved, &original).unwrap();
            assert!(f.read().is_err(), "accepted linked {item}");
        }
        let f = Fixture::new();
        let linked = f._temp.path().join("linked");
        symlink(&f.home, &linked).unwrap();
        assert!(read_access(&linked, &f.space, &f.workspace).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn broad_permissions_and_hardlinks_are_not_private_state() {
        for item in [
            "host/provided-spaces.json",
            "spaces-credentials.json",
            "host",
            "sandboxes",
            "",
        ] {
            let f = Fixture::new();
            f.credentials(json!("registry-fixture-secret"));
            let path = f.home.join(item);
            let mode = if path.is_dir() { 0o755 } else { 0o644 };
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(f.read().is_err(), "accepted broad {item}");
        }
        let f = Fixture::new();
        fs::hard_link(
            f.home.join("host/provided-spaces.json"),
            f._temp.path().join("alias"),
        )
        .unwrap();
        assert!(f.read().is_err());
    }
    #[cfg(windows)]
    #[test]
    fn windows_broad_read_acls_and_reparse_points_are_rejected() {
        for item in [
            "host/provided-spaces.json",
            "spaces-credentials.json",
            "host",
            "sandboxes",
            "",
        ] {
            let f = Fixture::new();
            f.credentials(json!("registry-fixture-secret"));
            platform::test_private(&f.home.join(item), true);
            assert!(f.read().is_err(), "accepted broad {item}");
        }
        for item in ["host", ""] {
            let f = Fixture::new();
            let original = f.home.join(item);
            let target = f._temp.path().join("moved");
            fs::rename(&original, &target).unwrap();
            platform::test_junction(&original, &target);
            assert!(f.read().is_err(), "accepted junction {item}");
        }
    }

    #[test]
    fn malformed_or_duplicate_credential_maps_do_not_fall_back_to_state() {
        let f = Fixture::new();
        for text in [
            "[]".to_owned(),
            format!(
                r#"{{"{}":{{"token":"first"}},"{}":{{"token":"second"}}}}"#,
                f.space, f.space
            ),
            format!(r#"{{"{}":{{"token":"first","token":"second"}}}}"#, f.space),
            format!(r#"{{"spaces":{{"{}":{{"token":"nested"}}}}}}"#, f.space),
        ] {
            let path = f.home.join("spaces-credentials.json");
            fs::write(&path, text).unwrap();
            make_private(&path, false);
            assert!(f.read().is_err());
        }
    }
    #[test]
    fn missing_current_state_or_membership_does_not_restore_from_credentials_alone() {
        let f = Fixture::new();
        f.credentials(json!("registry-fixture-secret"));
        f.write("host/provided-spaces.json", &json!([]));
        assert!(f.read().is_err());
        f.write("host/provided-spaces.json", &json!([f.row()]));
        fs::remove_file(f.home.join(format!("sandboxes/{}.json", f.name))).unwrap();
        assert!(f.read().is_err());
    }
    #[cfg(unix)]
    #[test]
    fn fifo_private_state_is_rejected_without_opening_a_blocking_reader() {
        use std::os::unix::ffi::OsStrExt as _;
        let f = Fixture::new();
        let path = f.home.join("host/provided-spaces.json");
        fs::remove_file(&path).unwrap();
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        assert!(f.read().is_err());
    }
    #[cfg(unix)]
    #[test]
    fn a_document_snapshot_refuses_in_place_or_atomic_replacement() {
        let f = Fixture::new();
        let home = platform::Home::open(&f.home).unwrap();
        let doc = home
            .read(&["host", "provided-spaces.json"], false)
            .unwrap()
            .unwrap();
        f.write("host/provided-spaces.json", &json!([]));
        assert!(doc.check_current().is_err());
        let f = Fixture::new();
        let home = platform::Home::open(&f.home).unwrap();
        let doc = home
            .read(&["host", "provided-spaces.json"], false)
            .unwrap()
            .unwrap();
        f.write("host/replacement.json", &json!([f.row()]));
        fs::rename(
            f.home.join("host/replacement.json"),
            f.home.join("host/provided-spaces.json"),
        )
        .unwrap();
        assert!(doc.check_current().is_err());
    }
}
