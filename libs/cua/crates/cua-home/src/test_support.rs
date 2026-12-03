//! Fixtures for tests that launch other Cua processes.

/// Publish an executable fixture without opening its inode for writing in
/// the multithreaded test process. Unrelated subprocesses can inherit even
/// a close-on-exec descriptor between fork and exec, making Linux reject
/// an immediate exec with ETXTBSY. The short-lived writer has no siblings
/// sharing its file table, and has exited before the path is published.
#[cfg(unix)]
pub fn write_executable(path: &std::path::Path, contents: impl AsRef<[u8]>) {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};

    let parent = path.parent().unwrap();
    std::fs::create_dir_all(parent).unwrap();
    let stage = tempfile::tempdir_in(parent).unwrap();
    let file = stage.path().join("executable");
    let mut writer = Command::new("tee")
        .arg(&file)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(contents.as_ref())
        .unwrap();
    assert!(writer.wait().unwrap().success());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(file, path).unwrap();
}
