//! Flip connector extensions to pinned spacesd 0.12.0. No model-supplied host
//! command or endpoint enters either the GPU probe or the Windows transport.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use cua_driver_core::server::ToolProvider;
use serde_json::{json, Value};
use tonic::metadata::{Ascii, MetadataValue};
use tonic::{Request, Status};

pub const GPU_TOOL: &str = "myflip_host_gpu_support";
pub const ACCESS_TOOL: &str = "myflip_vm_access";
pub const UNINSTALL_TOOL: &str = "myflip_connector_uninstall";
const REBOOT_TOOL: &str = "myflip_vm_reboot";

#[derive(Clone)]
pub(crate) struct DaemonAuth(Option<MetadataValue<Ascii>>);

impl tonic::service::Interceptor for DaemonAuth {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        if let Some(bearer) = &self.0 {
            request
                .metadata_mut()
                .insert("authorization", bearer.clone());
        }
        Ok(request)
    }
}

pub(crate) type DaemonChannel =
    tonic::service::interceptor::InterceptedService<tonic::transport::Channel, DaemonAuth>;

pub(crate) fn with_auth(
    channel: tonic::transport::Channel,
    bearer: Option<MetadataValue<Ascii>>,
) -> DaemonChannel {
    tonic::service::interceptor::InterceptedService::new(channel, DaemonAuth(bearer))
}

#[cfg(any(windows, test))]
fn loopback_credentials(home: &Path) -> Result<(String, MetadataValue<Ascii>), Status> {
    let bytes = std::fs::read(home.join("daemon.json"))
        .map_err(|_| Status::unavailable("My Flip's private local daemon is not ready"))?;
    let discovery: Value = serde_json::from_slice(&bytes)
        .map_err(|_| Status::unavailable("My Flip's private daemon discovery is invalid"))?;
    let url = discovery
        .get("loopback_url")
        .and_then(Value::as_str)
        .ok_or_else(|| Status::unavailable("My Flip's private daemon has no loopback endpoint"))?;
    let uri: http::Uri = url
        .parse()
        .map_err(|_| Status::unavailable("My Flip's private daemon endpoint is invalid"))?;
    if uri.scheme_str() != Some("http")
        || uri.host() != Some("127.0.0.1")
        || uri.port_u16().is_none_or(|port| port == 0)
        || uri
            .path_and_query()
            .is_some_and(|path| path.as_str() != "/")
    {
        return Err(Status::permission_denied(
            "My Flip's daemon must use authenticated local loopback",
        ));
    }
    let token = discovery
        .get("token")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Status::unauthenticated("My Flip's private daemon token is unavailable"))?;
    let bearer = format!("Bearer {token}")
        .parse()
        .map_err(|_| Status::unauthenticated("My Flip's private daemon token is invalid"))?;
    Ok((url.to_owned(), bearer))
}

#[cfg(windows)]
pub(crate) async fn windows_channel(home: &Path) -> Result<DaemonChannel, Status> {
    let (url, bearer) = loopback_credentials(home)?;
    let channel = tonic::transport::Endpoint::from_shared(url)
        .map_err(|_| Status::unavailable("My Flip's local daemon endpoint is invalid"))?
        .connect_timeout(Duration::from_secs(5))
        .connect()
        .await
        .map_err(|_| Status::unavailable("My Flip's local daemon is unavailable"))?;
    Ok(with_auth(channel, Some(bearer)))
}

pub struct HostTools {
    inner: Option<Arc<dyn ToolProvider>>,
    policy: PathBuf,
}

impl HostTools {
    pub fn new(inner: Option<Arc<dyn ToolProvider>>, policy: PathBuf) -> Self {
        Self { inner, policy }
    }

    fn access(&self, arguments: &Value) -> Result<Value, String> {
        let object = arguments
            .as_object()
            .filter(|value| value.len() == 2)
            .ok_or("VM access requires only space and workspace")?;
        let space = object
            .get("space")
            .and_then(Value::as_str)
            .ok_or("VM space is required")?;
        let workspace = object
            .get("workspace")
            .and_then(Value::as_str)
            .ok_or("VM workspace is required")?;
        let policy: Value = serde_json::from_slice(
            &std::fs::read(&self.policy).map_err(|_| "the local provider policy is unavailable")?,
        )
        .map_err(|_| "the local provider policy is invalid")?;
        if policy.get("provide_spaces") != Some(&Value::Bool(true)) {
            return Err("this computer's local VM provider is disabled".into());
        }
        let home = policy
            .pointer("/spaces_daemon/cua_home")
            .and_then(Value::as_str)
            .filter(|value| Path::new(value).is_absolute())
            .ok_or("the private VM directory is unavailable")?;
        crate::myflip_vm_access::read_access(Path::new(home), space, workspace)
            .map_err(|error| error.to_string())
    }

    fn uninstall(&self, arguments: &Value) -> Result<Value, String> {
        if !arguments.as_object().is_some_and(|value| value.is_empty()) {
            return Err("connector removal accepts no arguments".into());
        }
        let policy: Value = serde_json::from_slice(
            &std::fs::read(&self.policy).map_err(|_| "the local provider policy is unavailable")?,
        )
        .map_err(|_| "the local provider policy is invalid")?;
        let home = policy
            .pointer("/spaces_daemon/cua_home")
            .and_then(Value::as_str)
            .filter(|value| Path::new(value).is_absolute())
            .ok_or("the private VM directory is unavailable")?;
        let directory = Path::new(home).join("host");
        crate::myflip_vm_access::validate_private_directory(&directory)
            .map_err(|error| error.to_string())?;
        // This fixed marker is consumed by our own supervisor, which runs only
        // the installed connector-removal script. It never contains a command,
        // caller path, token, VM identifier or host reboot instruction.
        let path = directory.join("uninstall-requested");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options
            .open(path)
            .map_err(|_| "connector removal could not be queued")?;
        use std::io::Write as _;
        file.write_all(b"remove-connector-preserve-vms\n")
            .map_err(|_| "connector removal could not be queued")?;
        file.sync_all()
            .map_err(|_| "connector removal could not be queued")?;
        Ok(json!({"uninstall_requested":true,"vm_data_preserved":true}))
    }

    async fn reboot(&self, arguments: &Value) -> Result<Value, String> {
        let object = arguments
            .as_object()
            .filter(|value| value.len() == 2)
            .ok_or("VM reboot requires only space and workspace")?;
        let space = object
            .get("space")
            .and_then(Value::as_str)
            .ok_or("VM space is required")?;
        let workspace = object
            .get("workspace")
            .and_then(Value::as_str)
            .ok_or("VM workspace is required")?;
        let policy: Value = serde_json::from_slice(
            &std::fs::read(&self.policy).map_err(|_| "the local provider policy is unavailable")?,
        )
        .map_err(|_| "the local provider policy is invalid")?;
        if policy.get("provide_spaces") != Some(&Value::Bool(true)) {
            return Err("this computer's local VM provider is disabled".into());
        }
        let home = policy
            .pointer("/spaces_daemon/cua_home")
            .and_then(Value::as_str)
            .filter(|value| Path::new(value).is_absolute())
            .ok_or("the private VM directory is unavailable")?;
        let cli = policy
            .get("myflip_cua_bin")
            .and_then(Value::as_str)
            .filter(|value| Path::new(value).is_absolute())
            .ok_or("the pinned local VM runtime is unavailable")?;
        crate::myflip_vm_reboot::reboot(Path::new(home), Path::new(cli), space, workspace)
            .await
            .map_err(|error| error.to_string())
    }

    async fn probe(&self, arguments: &Value) -> Result<Value, String> {
        if !arguments.is_null() && !arguments.as_object().is_some_and(|value| value.is_empty()) {
            return Err("the local GPU probe accepts no arguments".into());
        }
        let policy: Value = serde_json::from_slice(
            &std::fs::read(&self.policy).map_err(|_| "the local provider policy is unavailable")?,
        )
        .map_err(|_| "the local provider policy is invalid")?;
        if policy.get("provide_spaces") != Some(&Value::Bool(true)) {
            return Err("this computer's local VM provider is disabled".into());
        }
        let cli = policy
            .get("myflip_cua_bin")
            .and_then(Value::as_str)
            .filter(|value| Path::new(value).is_absolute())
            .ok_or("this connector has no pinned local GPU probe")?;
        let home = policy
            .pointer("/spaces_daemon/cua_home")
            .and_then(Value::as_str)
            .filter(|value| Path::new(value).is_absolute())
            .ok_or("this connector has no private VM directory")?;
        // This is a fixed read-only command in the packaged SDK. It neither
        // creates a VM nor enables GPU settings. No shell is involved.
        let mut command = tokio::process::Command::new(cli);
        command
            .args(["spaces", "gpus", "--embedded", "--on", "local", "--json"])
            .env("CUA_HOME", home)
            .env("DO_NOT_TRACK", "1")
            .env("CUA_TELEMETRY", "0")
            .env("CUA_HOST_ACCELERATOR_PROBE", "0")
            .env("CUA_CHANNEL", "local")
            .env("CUA_ENV", "prod")
            .env("CUA_RUNTIME_LUME", "builtin")
            .env("LUME_HOME", Path::new(home).join("vmm/lume/guests"))
            .env("LUME_TELEMETRY_ENABLED", "false")
            .env_remove("CUA_DAEMON")
            .env_remove("CUA_DAEMON_TOKEN")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        for (key, _) in std::env::vars_os() {
            if key
                .to_str()
                .is_some_and(|key| key.starts_with("CUA_REGISTRY_"))
            {
                command.env_remove(key);
            }
        }
        for key in [
            "CUA_REGISTRY_USERNAME",
            "CUA_REGISTRY_PASSWORD",
            "CUA_REGISTRY_HOST",
            "GITHUB_TOKEN",
            "GITHUB_ACTOR",
            "GH_TOKEN",
            "DOCKER_AUTH_CONFIG",
            "REGISTRY_AUTH_FILE",
        ] {
            command.env_remove(key);
        }
        command
            .env("DOCKER_CONFIG", Path::new(home).join("registry-auth"))
            .env("CUA_REGISTRY_CRED_HELPERS", "0")
            .env("CUA_REGISTRY_AWS_CLI", "0");
        // An operator may adjust the probe deadline; it is not model input.
        let seconds = std::env::var("FLIP_GPU_PROBE_TIMEOUT_SECONDS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(30);
        let output = tokio::time::timeout(Duration::from_secs(seconds), command.output())
            .await
            .map_err(|_| "the local GPU probe timed out")?
            .map_err(|_| "the pinned local GPU probe could not start")?;
        if !output.status.success() {
            return Err("the local GPU probe failed".into());
        }
        let report: Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| "the local GPU probe returned invalid JSON")?;
        let runtimes = report
            .get("runtimes")
            .and_then(Value::as_array)
            .ok_or("the local GPU probe did not report runtime support")?;
        Ok(
            json!({"execution_host": {"os": std::env::consts::OS, "architecture": std::env::consts::ARCH}, "runtimes": runtimes}),
        )
    }
}

#[async_trait::async_trait]
impl ToolProvider for HostTools {
    fn tools_list(&self) -> Value {
        let mut list = self
            .inner
            .as_ref()
            .map(|inner| inner.tools_list())
            .unwrap_or(json!({"tools": []}));
        if let Some(tools) = list.get_mut("tools").and_then(Value::as_array_mut) {
            tools.retain(|tool| {
                tool.get("name").and_then(Value::as_str).is_none_or(|name| {
                    !matches!(name, GPU_TOOL | ACCESS_TOOL | REBOOT_TOOL | UNINSTALL_TOOL)
                })
            });
            tools.push(json!({"name": GPU_TOOL, "description": "Read the GPU options of this connected computer's local VM runtimes.",
                "inputSchema": {"type":"object","properties":{},"additionalProperties":false},
                "annotations": {"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}}));
            tools.push(json!({"name": ACCESS_TOOL, "description": "Recover the current access details of an owned VM on this connected computer.",
                "inputSchema": {"type":"object","properties":{"space":{"type":"string"},"workspace":{"type":"string"}},"required":["space","workspace"],"additionalProperties":false},
                "annotations": {"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}}));
            tools.push(json!({"name": UNINSTALL_TOOL, "description": "Remove this computer connector at its owner's explicit disconnect request; retains VM data.",
                "inputSchema":{"type":"object","properties":{},"additionalProperties":false},
                "annotations":{"readOnlyHint":false,"destructiveHint":false,"openWorldHint":false}}));
            tools.push(json!({"name": REBOOT_TOOL, "description": "Reboot one validated owned VM on this connected computer; preserves its disk and cannot reboot the host.",
                "inputSchema": {"type":"object","properties":{"space":{"type":"string"},"workspace":{"type":"string"}},"required":["space","workspace"],"additionalProperties":false},
                "annotations": {"readOnlyHint":false,"destructiveHint":false,"openWorldHint":false}}));
        }
        list
    }

    fn is_known_tool(&self, name: &str) -> bool {
        matches!(name, GPU_TOOL | ACCESS_TOOL | REBOOT_TOOL | UNINSTALL_TOOL)
            || self
                .inner
                .as_ref()
                .is_some_and(|inner| inner.is_known_tool(name))
    }

    async fn invoke_tool(&self, name: &str, mut arguments: Value) -> Result<Value, String> {
        if matches!(name, GPU_TOOL | ACCESS_TOOL | REBOOT_TOOL | UNINSTALL_TOOL) {
            if let Some(object) = arguments.as_object_mut() {
                // The driver strips caller-reserved fields, then inserts these
                // trusted session IDs before invoking a provider. They are
                // transport metadata, never local provider operation inputs.
                object.remove("_session_id");
                object.remove("_transport_session_id");
            }
        }
        if name == UNINSTALL_TOOL {
            return match self.uninstall(&arguments) {
                Ok(value) => Ok(json!({"content":[],"structuredContent":value,"isError":false})),
                Err(error) => Ok(json!({"content":[{"type":"text","text":error}],"isError":true})),
            };
        }
        if name == REBOOT_TOOL {
            return Ok(match self.reboot(&arguments).await {
                Ok(value) => {
                    json!({"content":[{"type":"text","text":value.to_string()}],"structuredContent":value,"isError":false})
                }
                Err(error) => json!({"content":[{"type":"text","text":error}],"isError":true}),
            });
        }
        if name == ACCESS_TOOL {
            return Ok(match self.access(&arguments) {
                // Credentials are an internal structured value, never text.
                Ok(value) => json!({"content":[],"structuredContent":value,"isError":false}),
                Err(error) => json!({"content":[{"type":"text","text":error}],"isError":true}),
            });
        }
        if name != GPU_TOOL {
            return match &self.inner {
                Some(inner) => inner.invoke_tool(name, arguments).await,
                None => Err("unknown tool".into()),
            };
        }
        Ok(match self.probe(&arguments).await {
            Ok(value) => {
                json!({"content":[{"type":"text","text":value.to_string()}],"structuredContent":value,"isError":false})
            }
            Err(error) => json!({"content":[{"type":"text","text":error}],"isError":true}),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_discovery_rejects_remote_or_unauthenticated_endpoints() {
        let dir = tempfile::tempdir().unwrap();
        for discovery in [
            json!({"loopback_url":"http://example.com:3211","token":"secret"}),
            json!({"loopback_url":"http://127.0.0.1:3211/path","token":"secret"}),
            json!({"loopback_url":"http://127.0.0.1:3211","token":""}),
            json!({"loopback_url":"http://127.0.0.1:3211","token":"bad\ntoken"}),
        ] {
            std::fs::write(dir.path().join("daemon.json"), discovery.to_string()).unwrap();
            assert!(loopback_credentials(dir.path()).is_err());
        }
        std::fs::write(
            dir.path().join("daemon.json"),
            json!({"loopback_url":"http://127.0.0.1:3211","token":"secret"}).to_string(),
        )
        .unwrap();
        let (_, token) = loopback_credentials(dir.path()).unwrap();
        let mut auth = DaemonAuth(Some(token));
        use tonic::service::Interceptor;
        assert_eq!(
            auth.call(Request::new(()))
                .unwrap()
                .metadata()
                .get("authorization")
                .unwrap(),
            "Bearer secret"
        );
    }

    #[test]
    fn connector_removal_has_no_path_or_command_arguments_and_preserves_vm_files() {
        let root = tempfile::tempdir().unwrap();
        let host = root.path().join("host");
        std::fs::create_dir(&host).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&host, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let policy = host.join("host.json");
        std::fs::write(
            &policy,
            json!({"spaces_daemon":{"cua_home":root.path()}}).to_string(),
        )
        .unwrap();
        std::fs::write(root.path().join("owner-vm-disk"), b"retained").unwrap();
        let tools = HostTools::new(None, policy);
        assert!(tools.uninstall(&json!({"command":"anything"})).is_err());
        assert!(tools
            .uninstall(&json!({"path":"/another/connector"}))
            .is_err());
        assert_eq!(
            tools.uninstall(&json!({})).unwrap()["vm_data_preserved"],
            true
        );
        assert_eq!(
            std::fs::read(host.join("uninstall-requested")).unwrap(),
            b"remove-connector-preserve-vms\n"
        );
        assert_eq!(
            std::fs::read(root.path().join("owner-vm-disk")).unwrap(),
            b"retained"
        );
        assert!(tools.uninstall(&json!({})).is_err());
    }

    #[tokio::test]
    async fn gpu_tool_never_accepts_command_or_placement_arguments() {
        let tools = HostTools::new(None, PathBuf::from("/missing/policy"));
        for arguments in [
            json!({"command":"anything"}),
            json!({"on":"server"}),
            json!({"runtime":"anything"}),
        ] {
            assert!(tools
                .probe(&arguments)
                .await
                .unwrap_err()
                .contains("no arguments"));
        }
        assert!(tools.is_known_tool(GPU_TOOL));
        assert!(!tools.is_known_tool("host_shell"));
        assert_eq!(
            tools.tools_list()["tools"][0]["annotations"]["readOnlyHint"],
            true
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn gpu_tool_preserves_all_local_runtime_options_and_failure_reasons() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let cli = dir.path().join("cua");
        std::fs::write(&cli, r#"#!/bin/sh
[ "$*" = 'spaces gpus --embedded --on local --json' ] || exit 9
[ "$CUA_HOST_ACCELERATOR_PROBE" = '0' ] || exit 8
printf '%s' '{"runtimes":[{"runtime":"qemu","options":[],"reason":"unavailable on fixture"},{"runtime":"lume","options":[{"id":"paravirtual","supported":false,"reason":"Needs Lume"}]}]}'
"#).unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
        let policy = dir.path().join("host.json");
        std::fs::write(&policy, json!({"provide_spaces":true,"myflip_cua_bin":cli,"spaces_daemon":{"cua_home":dir.path()}}).to_string()).unwrap();
        let output = HostTools::new(None, policy)
            .invoke_tool(GPU_TOOL, json!({"_session_id":"fixture-session","_transport_session_id":"fixture-transport"}))
            .await
            .unwrap();
        assert_eq!(output["isError"], false);
        assert_eq!(
            output["structuredContent"]["runtimes"][0]["reason"],
            "unavailable on fixture"
        );
        assert_eq!(
            output["structuredContent"]["runtimes"][1]["options"][0]["reason"],
            "Needs Lume"
        );
        assert_eq!(
            output["structuredContent"]["execution_host"]["os"],
            std::env::consts::OS
        );
    }
}
