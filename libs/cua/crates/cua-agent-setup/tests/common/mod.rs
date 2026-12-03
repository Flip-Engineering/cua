//! Test helpers shared by the integration tests.
#![allow(dead_code)]

/// A stand-in cua-driver whose `mcp` answers one MCP `initialize`, made
/// once per test binary in a temporary folder. Set up writes the cua-driver
/// MCP server only for a driver that passes that check.
#[cfg(unix)]
pub fn answering_driver() -> &'static str {
    static PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        use std::path::PathBuf;
        let dir: PathBuf = tempfile::tempdir().unwrap().keep();
        let p = dir.join("cua-driver");
        write_executable(
            &p,
            "#!/bin/sh\nread line\nprintf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"serverInfo\":{\"name\":\"cua-driver\",\"version\":\"9.9.9\"}}}'\n",
        );
        p.display().to_string()
    })
}

#[cfg(unix)]
pub use cua_home::test_support::write_executable;

/// Writes an executable shell script `name` into `dir` (a fake agent binary) and returns its path.
#[cfg(unix)]
pub fn write_script(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    write_executable(&p, format!("#!/bin/sh\n{body}\n"));
    p
}
