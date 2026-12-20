//! Running cua-spacesd as a per-OS service.
//!
//! The file generators ([`systemd_unit`], [`launchd_plist`],
//! [`windows_task_xml`]) are pure functions; the [`ServiceManager`]s shell
//! out to `systemctl`, `launchctl` and `schtasks`, or (the fallback for
//! containers without an init system) spawn a detached process with a
//! pidfile. Tests use [`FakeServiceManager`].
//!
//! - Linux: a systemd unit. System-wide (`/etc/systemd/system`) when run as
//!   root, otherwise a user unit (`~/.config/systemd/user`) so the driver
//!   lives in the user's graphical session.
//! - macOS: a LaunchAgent in the GUI (Aqua) session, so screen capture and
//!   accessibility run with the user's TCC grants. The user grants Screen
//!   Recording and Accessibility in System Settings; nothing here grants or
//!   opens anything. With the Cua Spaces app installed, the agent is the
//!   app's own login item ([`AppHelper`]): the app's executable in its
//!   service mode, registered with `SMAppService`, so macOS shows and keeps
//!   every permission under one name, "Cua Spaces", and the Team ID;
//!   without the app, a hand-written LaunchAgent ([`Launchd`]) runs the
//!   downloaded binary.
//! - Windows: a scheduled task that starts at logon with the user's
//!   interactive token, which is the interactive-session helper: a Windows
//!   service lives in session 0 and cannot capture the desktop or inject
//!   input, so the task (not a service) runs the driver in the user session.

use crate::{Error, Result};
use cua_home::channel::CuaChannel;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

/// Service name / label used everywhere.
pub const SERVICE_NAME: &str = "cua-spacesd-host";
/// Windows task name.
pub const WINDOWS_TASK_NAME: &str = "Cua\\SpacesdHost";

/// Keeps the services of a separate Cua home apart: with `CUA_HOME` set to
/// anything but `~/.cua`, the unit and launchd label carry `-<8 hex>` of
/// that path, so a second install (a cluster host beside a personal one, a
/// test home) never replaces the first one's service.
pub fn instance_suffix() -> String {
    suffix_for(
        CuaChannel::Stable,
        std::env::var_os("CUA_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
}

/// [`instance_suffix`] for `channel`: a home is "separate" when it is not
/// that channel's own (`~/.cua`, or `~/.cua-local` for Local), so Local's
/// own home adds nothing to its label.
fn suffix_for(
    channel: CuaChannel,
    cua_home: Option<&std::ffi::OsStr>,
    user_home: Option<&std::ffi::OsStr>,
) -> String {
    use sha2::{Digest, Sha256};
    let Some(home) = cua_home.filter(|h| !h.is_empty()).map(PathBuf::from) else {
        return String::new();
    };
    let default = user_home.map(|h| channel_home_in(channel, Path::new(h)));
    if Some(&home) == default.as_ref() {
        return String::new();
    }
    let digest = Sha256::digest(home.to_string_lossy().as_bytes());
    format!("-{}", &hex::encode(digest)[..8])
}

/// `channel`'s cua home below `user_home`: `<user_home>/.cua`, or
/// `<user_home>/.cua-local`. The directory name is [`CuaChannel::home_dir`]'s
/// (the one place that owns it); only the user home is the caller's.
fn channel_home_in(channel: CuaChannel, user_home: &Path) -> PathBuf {
    match channel.home_dir().file_name() {
        Some(name) => user_home.join(name),
        None => channel.home_dir(),
    }
}

/// The systemd unit name of this home's host service.
pub fn service_name() -> String {
    format!("{SERVICE_NAME}{}", instance_suffix())
}

/// The launchd label of this home's host service: the channel's
/// [`CuaChannel::host_label`] (`com.trycua.spacesd.host`, or
/// `com.trycua.spacesd.host.local` for Local) plus [`suffix_for`].
pub fn launchd_label() -> String {
    launchd_label_for(
        CuaChannel::current(),
        std::env::var_os("CUA_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
}

fn launchd_label_for(
    channel: CuaChannel,
    cua_home: Option<&std::ffi::OsStr>,
    user_home: Option<&std::ffi::OsStr>,
) -> String {
    format!(
        "{}{}",
        channel.host_label(),
        suffix_for(channel, cua_home, user_home)
    )
}

/// What macOS shows for the app's login item (System Settings: Privacy &
/// Security, Login Items): the app's own name, since the app's executable
/// runs it. "Cua Spaces", or "Cua Spaces Local" for the Local build.
pub fn app_helper_name() -> &'static str {
    CuaChannel::current().app_name()
}
/// The cua-spacesd the app ships, inside the app (the service runs only
/// this one). In `Contents/Helpers`, not `Contents/MacOS`: from there, AppKit
/// (its cursor overlay) registered it with LaunchServices as the app itself,
/// and opening the app activated the windowless daemon instead of launching
/// it.
pub const APP_HELPER_DAEMON: &str = "Contents/Helpers/cua-spacesd";
/// Where apps before 0.15 kept it (they run it from there).
pub const APP_HELPER_DAEMON_BEFORE_0_15: &str = "Contents/MacOS/cua-spacesd";
/// The `SMAppService.agent` plist of `channel`'s app, inside the app:
/// `Contents/Library/LaunchAgents/<helper label>.plist` (the label is
/// [`CuaChannel::helper_label`]; `build-app.sh` stamps it per channel).
pub fn app_helper_plist(channel: CuaChannel) -> String {
    format!(
        "Contents/Library/LaunchAgents/{}.plist",
        channel.helper_label()
    )
}
/// The app's own executable (which registers the helper), inside the app.
pub const APP_EXECUTABLE: &str = "Contents/MacOS/CuaSpacesMac";

/// The names installs made before the cua-spacesd rename used. `install` and
/// `uninstall` remove a service left under them (best effort), so an upgrade
/// never runs two copies.
pub const LEGACY_SERVICE_NAME: &str = "cua-env-driver-host";
/// Pre-rename launchd label.
pub const LEGACY_LAUNCHD_LABEL: &str = "com.trycua.env-driver.host";
/// Pre-rename Windows task name.
pub const LEGACY_WINDOWS_TASK_NAME: &str = "Cua\\EnvDriverHost";

/// What to run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSpec {
    /// Absolute path of the cua-spacesd binary.
    pub program: PathBuf,
    /// Arguments.
    pub args: Vec<String>,
    /// Environment variables.
    pub env: Vec<(String, String)>,
    /// Log file (stdout + stderr).
    pub log_path: PathBuf,
    /// Working directory.
    pub working_dir: PathBuf,
}

/// Which runner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunnerKind {
    /// Pick for this OS ([`RunnerKind::detect`]).
    #[default]
    Auto,
    /// systemd (system unit as root, user unit otherwise).
    Systemd,
    /// launchd LaunchAgent in the GUI session.
    Launchd,
    /// macOS: the Cua Spaces app's login item (the app's own executable)
    /// ([`AppHelper`]).
    AppHelper,
    /// Windows scheduled task at logon (interactive token).
    WindowsTask,
    /// A detached process with a pidfile (no init system, e.g. containers).
    Process,
}

impl RunnerKind {
    /// The runner for this machine: on macOS the Cua Spaces app's helper
    /// when the app (with one) is installed, else launchd; the scheduled
    /// task on Windows, systemd on Linux when it is PID 1, else a plain
    /// process.
    pub fn detect() -> Self {
        if cfg!(target_os = "macos") {
            if find_app_helper().is_some() {
                RunnerKind::AppHelper
            } else {
                RunnerKind::Launchd
            }
        } else if cfg!(windows) {
            RunnerKind::WindowsTask
        } else {
            linux_runner(Path::new("/run/systemd/system"))
        }
    }

    /// Resolves `Auto`.
    pub fn resolve(self) -> Self {
        if self == RunnerKind::Auto {
            Self::detect()
        } else {
            self
        }
    }

    /// Wire name (`systemd`, `launchd`, `windows-task`, `process`).
    pub fn as_str(self) -> &'static str {
        match self {
            RunnerKind::Auto => "auto",
            RunnerKind::Systemd => "systemd",
            RunnerKind::Launchd => "launchd",
            RunnerKind::AppHelper => "app-helper",
            RunnerKind::WindowsTask => "windows-task",
            RunnerKind::Process => "process",
        }
    }

    /// Parses a wire name.
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "auto" | "" => RunnerKind::Auto,
            "systemd" => RunnerKind::Systemd,
            "launchd" => RunnerKind::Launchd,
            "app-helper" => RunnerKind::AppHelper,
            "windows-task" | "schtasks" => RunnerKind::WindowsTask,
            "process" => RunnerKind::Process,
            other => return Err(Error::InvalidArgument(format!("unknown runner {other:?}"))),
        })
    }
}

/// Service state as reported by the runner.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceState {
    /// The unit / agent / task / pidfile exists.
    pub installed: bool,
    /// The driver is running.
    pub running: bool,
    /// `systemd`, `launchd`, `app-helper`, `windows-task` or `process`.
    pub kind: String,
    /// Human detail (unit path, pid, runner output).
    pub detail: String,
}

/// Installs and controls the host service.
pub trait ServiceManager: Send + Sync {
    /// The runner kind.
    fn kind(&self) -> RunnerKind;
    /// Refuses changing service files when an unconfirmed writer can still
    /// use them. OS-managed services retain their native control identity.
    fn check_reconfiguration(&self) -> Result<()> {
        Ok(())
    }
    /// Writes the unit / agent / task and enables it (does not start).
    fn install(&self, spec: &ServiceSpec) -> Result<()>;
    /// Starts (or restarts) it.
    fn start(&self) -> Result<()>;
    /// Stops it.
    fn stop(&self) -> Result<()>;
    /// Stops, disables and deletes it. Idempotent.
    fn uninstall(&self) -> Result<()>;
    /// Current state.
    fn state(&self) -> ServiceState;
    /// Whether the service this runs could bind `addr` for `transport`
    /// now (setup asks before it chooses the service's ports). The real
    /// runners ask the operating system ([`crate::ports::os_port_free`]).
    fn port_free(&self, addr: std::net::SocketAddr, transport: crate::ports::Transport) -> bool;
}

// ------------------------------------------------------------- generators

fn systemd_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@,+".contains(c))
    {
        arg.to_string()
    } else {
        format!(
            "\"{}\"",
            arg.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('%', "%%")
        )
    }
}

/// The systemd unit. `system` = a system unit (root), else a user unit.
pub fn systemd_unit(spec: &ServiceSpec, system: bool) -> String {
    let exec = std::iter::once(spec.program.to_string_lossy().into_owned())
        .chain(spec.args.iter().cloned())
        .map(|a| systemd_quote(&a))
        .collect::<Vec<_>>()
        .join(" ");
    let mut env = String::new();
    for (k, v) in &spec.env {
        env.push_str(&format!(
            "Environment={}\n",
            systemd_quote(&format!("{k}={v}"))
        ));
    }
    let (after, wanted) = if system {
        ("network-online.target", "multi-user.target")
    } else {
        (
            "network-online.target graphical-session.target",
            "default.target",
        )
    };
    let oom = if system {
        // Only a system unit may lower its OOM score.
        "OOMScoreAdjust=-1000\nMemoryMin=64M\n"
    } else {
        ""
    };
    format!(
        "# Generated by cua-host (`cua host setup` / Cua Spaces \"Set up for access\").\n\
         # Unattended access to this computer through cua-spacesd.\n\
         [Unit]\n\
         Description=Cua unattended access (cua-spacesd)\n\
         Documentation=https://github.com/trycua/cua/tree/main/libs/cua-spacesd\n\
         After={after}\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec}\n\
         WorkingDirectory={wd}\n\
         {env}\
         Restart=always\n\
         RestartSec=2\n\
         OOMPolicy=continue\n\
         {oom}\
         KillMode=process\n\
         SendSIGKILL=no\n\
         TimeoutStopSec=10\n\
         StandardOutput=append:{log}\n\
         StandardError=append:{log}\n\
         \n\
         [Install]\n\
         WantedBy={wanted}\n",
        wd = systemd_quote(&spec.working_dir.to_string_lossy()),
        log = spec.log_path.to_string_lossy(),
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// The LaunchAgent plist (GUI session, kept alive).
pub fn launchd_plist(spec: &ServiceSpec) -> String {
    let mut args = format!(
        "    <string>{}</string>\n",
        xml_escape(&spec.program.to_string_lossy())
    );
    for a in &spec.args {
        args.push_str(&format!("    <string>{}</string>\n", xml_escape(a)));
    }
    let mut env = String::new();
    for (k, v) in &spec.env {
        env.push_str(&format!(
            "    <key>{}</key>\n    <string>{}</string>\n",
            xml_escape(k),
            xml_escape(v)
        ));
    }
    let log = xml_escape(&spec.log_path.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Generated by cua-host: unattended access through cua-spacesd, in the
     logged-in GUI session so capture and input run with the user's own
     Screen Recording / Accessibility grants. -->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
{args}  </array>
  <key>EnvironmentVariables</key>
  <dict>
{env}  </dict>
  <key>WorkingDirectory</key>
  <string>{wd}</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>AbandonProcessGroup</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#,
        label = launchd_label(),
        wd = xml_escape(&spec.working_dir.to_string_lossy()),
    )
}

fn windows_quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

/// The program and arguments that run the driver in the user's session:
/// `conhost.exe --headless cmd.exe /d /c [set K=V&& ...] driver args >> log`.
/// `--headless` keeps the console out of sight; a visible one was an empty
/// window that stopped the host when closed. `system_root` is
/// `%SystemRoot%` in the task (which expands it) and the real directory in
/// the logon entry.
pub fn windows_action(spec: &ServiceSpec, system_root: &str) -> (String, String) {
    let driver = std::iter::once(windows_quote(&spec.program.to_string_lossy()))
        .chain(spec.args.iter().map(|a| windows_quote(a)))
        .collect::<Vec<_>>()
        .join(" ");
    let log = windows_quote(&spec.log_path.to_string_lossy());
    let mut chain = String::new();
    for (k, v) in &spec.env {
        chain.push_str(&format!("set \"{k}={v}\"&& "));
    }
    (
        format!("{system_root}\\System32\\conhost.exe"),
        format!(
            "--headless {} /d /c {chain}{driver} >> {log} 2>&1",
            windows_quote(&format!("{system_root}\\System32\\cmd.exe"))
        ),
    )
}

/// The Task Scheduler XML: at logon of `user` (DOMAIN\\name, or empty for
/// any user), interactive token, restart on failure, no time limit.
/// Environment variables are passed as `--env`-free arguments: the task
/// runs `cmd.exe /d /c set K=V&& … && driver args` only when `env` is
/// non-empty, since tasks have no environment block.
pub fn windows_task_xml(spec: &ServiceSpec, user: &str) -> String {
    let (command, arguments) = windows_action(spec, "%SystemRoot%");
    let user_id = if user.is_empty() {
        String::new()
    } else {
        format!("      <UserId>{}</UserId>\n", xml_escape(user))
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<!-- Generated by cua-host: unattended access through cua-spacesd in the
     user's interactive session (a Windows service runs in session 0 and
     cannot see the desktop, so this logon task is the interactive helper). -->
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Cua unattended access (cua-spacesd)</Description>
    <URI>\{name}</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
{user_id}    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
{user_id}      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>{arguments}</Arguments>
      <WorkingDirectory>{wd}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#,
        name = xml_escape(WINDOWS_TASK_NAME),
        command = xml_escape(&command),
        arguments = xml_escape(&arguments),
        wd = xml_escape(&spec.working_dir.to_string_lossy()),
    )
}

// ---------------------------------------------------------------- runners

/// Windows: start console helpers (schtasks, reg) without a console window;
/// the Spaces app calls them from a GUI process.
fn no_window(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

fn run(cmd: &mut Command) -> Result<String> {
    no_window(cmd);
    let shown = format!("{cmd:?}");
    let out = cmd
        .output()
        .map_err(|e| Error::Service(format!("{shown}: {e}")))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text)
    } else {
        Err(Error::Service(format!("{shown} failed: {}", text.trim())))
    }
}

/// launchctl's documented absent-service result is distinct from a denied
/// or unreadable launchd domain. Only this typed absence is idempotent.
fn run_launchctl(args: &[&str]) -> Result<String> {
    let mut command = Command::new("launchctl");
    command.args(args).env("LC_ALL", "C");
    let out = command
        .output()
        .map_err(|e| Error::Service(e.to_string()))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if args.first() == Some(&"print") && out.status.code() == Some(113) {
        if let Some(label) = args.get(1).and_then(|target| target.rsplit('/').next()) {
            if text.contains(&format!("Could not find service \"{label}\"")) {
                return Err(Error::NotFound(args[1].into()));
            }
        }
    }
    if out.status.success() {
        Ok(text)
    } else {
        Err(Error::Service(format!(
            "{command:?} failed: {}",
            text.trim()
        )))
    }
}

fn remove_service_record(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn systemd_loaded(name: &str, command: &mut dyn FnMut(&[&str]) -> Result<String>) -> Result<bool> {
    match command(&["show", name, "--property=LoadState", "--value"]) {
        Ok(state) if state.trim() == "not-found" => Ok(false),
        Ok(state) if !state.trim().is_empty() => Ok(true),
        Ok(_) => Err(Error::Service(
            "systemd unit state is unconfirmed; records preserved".into(),
        )),
        Err(Error::NotFound(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

fn systemd_end(name: &str, command: &mut dyn FnMut(&[&str]) -> Result<String>) -> Result<()> {
    if systemd_loaded(name, command)? {
        require_systemd_stop_policy(name, command)?;
        command(&["stop", name])?;
        command(&["disable", name])?;
    }
    Ok(())
}

fn safe_systemd_stop_policy(text: &str) -> bool {
    let lines: Vec<_> = text.lines().map(str::trim).collect();
    lines.len() == 2 && lines.contains(&"KillMode=process") && lines.contains(&"SendSIGKILL=no")
}

fn require_systemd_stop_policy(
    name: &str,
    command: &mut dyn FnMut(&[&str]) -> Result<String>,
) -> Result<()> {
    let properties = command(&[
        "show",
        name,
        "--property=KillMode",
        "--property=SendSIGKILL",
    ])?;
    if !safe_systemd_stop_policy(&properties) {
        return Err(Error::Service(
            "loaded systemd stop policy could terminate child writers; records preserved".into(),
        ));
    }
    Ok(())
}

fn systemd_remove_record(
    path: &Path,
    name: &str,
    command: &mut dyn FnMut(&[&str]) -> Result<String>,
) -> Result<()> {
    systemd_end(name, command)?;
    remove_service_record(path)
}

fn write_file(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, content)?;
    Ok(())
}

fn is_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// systemd.
pub struct Systemd {
    /// System unit (root) vs user unit.
    pub system: bool,
    /// Unit directory.
    pub unit_dir: PathBuf,
}

impl Systemd {
    /// A system unit when running as root, else a user unit under `home`.
    pub fn for_current_user(user_home: &Path) -> Self {
        if is_root() {
            Self {
                system: true,
                unit_dir: PathBuf::from("/etc/systemd/system"),
            }
        } else {
            Self {
                system: false,
                unit_dir: user_home.join(".config/systemd/user"),
            }
        }
    }

    fn unit_path(&self) -> PathBuf {
        self.unit_dir.join(format!("{}.service", service_name()))
    }

    fn remove_legacy(&self) -> Result<()> {
        let legacy = self.unit_dir.join(format!("{LEGACY_SERVICE_NAME}.service"));
        // An unlinked unit can still be loaded and running in systemd.
        systemd_remove_record(&legacy, LEGACY_SERVICE_NAME, &mut |args| self.command(args))
    }

    fn systemctl(&self) -> Command {
        let mut c = Command::new("systemctl");
        if !self.system {
            c.arg("--user");
        }
        c
    }

    fn command(&self, args: &[&str]) -> Result<String> {
        if args.first() != Some(&"show") {
            return run(self.systemctl().args(args));
        }
        let out = self
            .systemctl()
            .args(args)
            .output()
            .map_err(|e| Error::Service(e.to_string()))?;
        let value = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if value == "not-found" && matches!(out.status.code(), Some(0 | 1)) {
            return Err(Error::NotFound(args[1].into()));
        }
        if out.status.success() {
            Ok(value)
        } else {
            Err(Error::Service(format!(
                "systemd state is unconfirmed: {}",
                String::from_utf8_lossy(&out.stderr)
            )))
        }
    }
}

impl ServiceManager for Systemd {
    fn kind(&self) -> RunnerKind {
        RunnerKind::Systemd
    }
    fn install(&self, spec: &ServiceSpec) -> Result<()> {
        self.remove_legacy()?;
        write_file(&self.unit_path(), &systemd_unit(spec, self.system))?;
        run(self.systemctl().arg("daemon-reload"))?;
        run(self.systemctl().args(["enable", &service_name()]))?;
        Ok(())
    }
    fn start(&self) -> Result<()> {
        let name = service_name();
        if systemd_loaded(&name, &mut |args| self.command(args))? {
            require_systemd_stop_policy(&name, &mut |args| self.command(args))?;
        }
        run(self.systemctl().args(["restart", &service_name()])).map(drop)
    }
    fn stop(&self) -> Result<()> {
        let name = service_name();
        if systemd_loaded(&name, &mut |args| self.command(args))? {
            require_systemd_stop_policy(&name, &mut |args| self.command(args))?;
            self.command(&["stop", &name])?;
        }
        Ok(())
    }
    fn uninstall(&self) -> Result<()> {
        systemd_remove_record(&self.unit_path(), &service_name(), &mut |args| {
            self.command(args)
        })?;
        self.remove_legacy()?;
        self.command(&["daemon-reload"])?;
        Ok(())
    }
    fn state(&self) -> ServiceState {
        let installed = self.unit_path().exists();
        let active = self
            .systemctl()
            .args(["is-active", &service_name()])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        ServiceState {
            installed,
            running: active == "active",
            kind: "systemd".into(),
            detail: format!(
                "{} ({})",
                self.unit_path().display(),
                if active.is_empty() {
                    "unknown"
                } else {
                    &active
                }
            ),
        }
    }
    fn port_free(&self, addr: std::net::SocketAddr, transport: crate::ports::Transport) -> bool {
        crate::ports::os_port_free(addr, transport)
    }
}

/// launchd LaunchAgent (GUI domain of the current user).
pub struct Launchd {
    /// `~/Library/LaunchAgents`.
    pub agents_dir: PathBuf,
    /// The user id (`gui/<uid>`).
    pub uid: u32,
}

impl Launchd {
    /// The current user's agents directory and uid.
    pub fn for_current_user(user_home: &Path) -> Self {
        #[cfg(unix)]
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        #[cfg(not(unix))]
        let uid = 0;
        Self {
            agents_dir: user_home.join("Library/LaunchAgents"),
            uid,
        }
    }

    fn plist_path(&self) -> PathBuf {
        self.agents_dir.join(format!("{}.plist", launchd_label()))
    }

    fn target(&self) -> String {
        format!("gui/{}/{}", self.uid, launchd_label())
    }

    fn remove_legacy(&self) -> Result<()> {
        let legacy = self
            .agents_dir
            .join(format!("{LEGACY_LAUNCHD_LABEL}.plist"));
        // A deleted plist does not unload its launchd job.
        let target = format!("gui/{}/{LEGACY_LAUNCHD_LABEL}", self.uid);
        launchd_remove_record(
            &legacy,
            &target,
            &mut run_launchctl,
            &mut std::thread::sleep,
        )
    }
}

impl ServiceManager for Launchd {
    fn kind(&self) -> RunnerKind {
        RunnerKind::Launchd
    }
    fn check_reconfiguration(&self) -> Result<()> {
        require_launchd_stop_policy(&self.target(), &mut run_launchctl)?;
        Ok(())
    }
    fn install(&self, spec: &ServiceSpec) -> Result<()> {
        self.check_reconfiguration()?;
        self.remove_legacy()?;
        write_file(&self.plist_path(), &launchd_plist(spec))
    }
    fn start(&self) -> Result<()> {
        let plist = self.plist_path().to_string_lossy().into_owned();
        launchd_restart(
            &format!("gui/{}", self.uid),
            &self.target(),
            &plist,
            &mut run_launchctl,
            &mut |d| std::thread::sleep(d),
        )
    }
    fn stop(&self) -> Result<()> {
        launchd_bootout(&self.target(), &mut run_launchctl, &mut std::thread::sleep)
    }
    fn uninstall(&self) -> Result<()> {
        launchd_remove_record(
            &self.plist_path(),
            &self.target(),
            &mut run_launchctl,
            &mut std::thread::sleep,
        )?;
        self.remove_legacy()?;
        Ok(())
    }
    fn state(&self) -> ServiceState {
        let printed = Command::new("launchctl")
            .args(["print", &self.target()])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        ServiceState {
            installed: self.plist_path().exists(),
            running: printed.contains("state = running"),
            kind: "launchd".into(),
            detail: self.plist_path().display().to_string(),
        }
    }
    fn port_free(&self, addr: std::net::SocketAddr, transport: crate::ports::Transport) -> bool {
        crate::ports::os_port_free(addr, transport)
    }
}

/// How long [`launchd_restart`] waits for a bootout to finish.
const LAUNCHD_BOOTOUT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// Bootstrap attempts before [`launchd_restart`] gives up.
const LAUNCHD_BOOTSTRAP_ATTEMPTS: u32 = 3;

/// `launchctl print <target>` succeeds: the service is loaded.
fn launchd_loaded(
    target: &str,
    launchctl: &mut dyn FnMut(&[&str]) -> Result<String>,
) -> Result<bool> {
    match launchctl(&["print", target]) {
        Ok(_) => Ok(true),
        Err(Error::NotFound(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

fn loaded_launchd_abandons_children(text: &str) -> bool {
    let mut properties = text
        .lines()
        .filter_map(|line| line.strip_prefix("\tproperties = "));
    let Some(flags) = properties.next() else {
        return false;
    };
    properties.next().is_none()
        && flags
            .split('|')
            .any(|flag| flag.trim() == "abandon process group")
}

fn require_launchd_stop_policy(
    target: &str,
    launchctl: &mut dyn FnMut(&[&str]) -> Result<String>,
) -> Result<bool> {
    match launchctl(&["print", target]) {
        Err(Error::NotFound(_)) => Ok(false),
        Err(e) => Err(e),
        Ok(text) if loaded_launchd_abandons_children(&text) => Ok(true),
        Ok(_) => Err(Error::Service(
            "loaded launchd child-writer policy is unconfirmed; process and records preserved"
                .into(),
        )),
    }
}

/// A successful bootout is followed by affirmative absence before any file
/// removal or replacement. A denied query or failed stop preserves records.
fn launchd_bootout(
    target: &str,
    launchctl: &mut dyn FnMut(&[&str]) -> Result<String>,
    sleep: &mut dyn FnMut(std::time::Duration),
) -> Result<()> {
    if !require_launchd_stop_policy(target, launchctl)? {
        return Ok(());
    }
    launchctl(&["bootout", target])?;
    wait_launchd_absent(target, launchctl, sleep)
}

fn wait_launchd_absent(
    target: &str,
    launchctl: &mut dyn FnMut(&[&str]) -> Result<String>,
    sleep: &mut dyn FnMut(std::time::Duration),
) -> Result<()> {
    let step = std::time::Duration::from_millis(100);
    let mut waited = std::time::Duration::ZERO;
    loop {
        if !launchd_loaded(target, launchctl)? {
            return Ok(());
        }
        if waited >= LAUNCHD_BOOTOUT_WAIT {
            return Err(Error::Service(format!(
                "launchd did not let go of {target}; records preserved"
            )));
        }
        sleep(step);
        waited += step;
    }
}

fn launchd_remove_record(
    path: &Path,
    target: &str,
    launchctl: &mut dyn FnMut(&[&str]) -> Result<String>,
    sleep: &mut dyn FnMut(std::time::Duration),
) -> Result<()> {
    launchd_bootout(target, launchctl, sleep)?;
    remove_service_record(path)
}

fn launchd_graceful_stop(
    target: &str,
    launchctl: &mut dyn FnMut(&[&str]) -> Result<String>,
    sleep: &mut dyn FnMut(std::time::Duration),
) -> Result<()> {
    let stopped = |result: Result<String>| -> Result<bool> {
        match result {
            Err(Error::NotFound(_)) => Ok(true),
            Err(e) => Err(e),
            Ok(text) if !loaded_launchd_abandons_children(&text) => Err(Error::Service(
                "loaded launchd child-writer policy is unconfirmed; records preserved".into(),
            )),
            Ok(text) => match text
                .lines()
                .find_map(|line| line.trim().strip_prefix("state = "))
            {
                Some("not running" | "exited") => Ok(true),
                Some("running") => Ok(false),
                _ => Err(Error::Service(
                    "launchd process state is unconfirmed; records preserved".into(),
                )),
            },
        }
    };
    if stopped(launchctl(&["print", target]))? {
        return Ok(());
    }
    launchctl(&["kill", "SIGTERM", target])?;
    let step = std::time::Duration::from_millis(100);
    let mut waited = std::time::Duration::ZERO;
    loop {
        if stopped(launchctl(&["print", target]))? {
            return Ok(());
        }
        if waited >= LAUNCHD_BOOTOUT_WAIT {
            return Err(Error::Service(format!(
                "launchd process did not exit: {target}; records preserved"
            )));
        }
        sleep(step);
        waited += step;
    }
}

fn launchd_start_loaded(
    target: &str,
    launchctl: &mut dyn FnMut(&[&str]) -> Result<String>,
) -> Result<String> {
    let text = launchctl(&["print", target])?;
    if !loaded_launchd_abandons_children(&text) {
        return Err(Error::Service(
            "loaded helper child-writer policy is unconfirmed; job and spec preserved".into(),
        ));
    }
    match text
        .lines()
        .find_map(|line| line.trim().strip_prefix("state = "))
    {
        Some("running") => Ok("already running".into()),
        Some("not running" | "exited") => launchctl(&["kickstart", target]),
        _ => Err(Error::Service(
            "loaded helper process state is unconfirmed; job and spec preserved".into(),
        )),
    }
}

/// (Re)starts a LaunchAgent so that running it twice, or while it is
/// loaded, never fails:
///
/// 1. `enable` clears a "disabled" override (left by turning the item off
///    in Login Items, or by an old `launchctl disable`), which otherwise
///    makes `bootstrap` fail with `5: Input/output error`.
/// 2. A loaded service is booted out, and this waits until launchd has
///    really let go of it: `bootout` returns before the teardown ends, and
///    a `bootstrap` in that window fails with `5: Input/output error` (or
///    `37: Operation already in progress`).
/// 3. `bootstrap`; when it fails but the service is already running with
///    the safe loaded policy, accept that result. Otherwise retry a known
///    absent service with a short backoff, preserving uncertain jobs.
///
/// The error left after every attempt names the service in plain words,
/// with launchd's own message at the end.
pub(crate) fn launchd_restart(
    domain: &str,
    target: &str,
    plist: &str,
    launchctl: &mut dyn FnMut(&[&str]) -> Result<String>,
    sleep: &mut dyn FnMut(std::time::Duration),
) -> Result<()> {
    launchctl(&["enable", target])?;
    launchd_bootout(target, launchctl, sleep)?;
    let mut last = String::new();
    for attempt in 0..LAUNCHD_BOOTSTRAP_ATTEMPTS {
        if attempt > 0 {
            sleep(std::time::Duration::from_millis(500 * u64::from(attempt)));
        }
        match launchctl(&["bootstrap", domain, plist]) {
            Ok(_) => return Ok(()),
            Err(e) => last = e.to_string(),
        }
        match launchctl(&["print", target]) {
            Err(Error::NotFound(_)) => {},
            Err(e) => return Err(e),
            Ok(text) if loaded_launchd_abandons_children(&text)
                && text.lines().any(|line| line.trim() == "state = running") => return Ok(()),
            Ok(_) => return Err(Error::Service("launchd loaded a job after bootstrap failed; identity or running state is unconfirmed, job and records preserved".into())),
        }
    }
    let why = last
        .split_once(" failed: ")
        .map_or(last.as_str(), |(_, why)| why)
        .trim()
        .trim_start_matches("service: ")
        .to_string();
    Err(Error::Service(format!(
        "macOS did not start the Cua host service (launchd: {why}); \
         try again, and if it keeps failing turn on cua-spacesd in System Settings > \
         General > Login Items & Extensions, or restart this Mac"
    )))
}

/// Ends and deletes the pre-rename task, if any (best effort).
fn remove_legacy_task() {
    let query = Command::new("schtasks")
        .args(["/Query", "/TN", LEGACY_WINDOWS_TASK_NAME])
        .output();
    if query.is_ok_and(|o| o.status.success()) {
        let _ = run(Command::new("schtasks").args(["/End", "/TN", LEGACY_WINDOWS_TASK_NAME]));
        let _ =
            run(Command::new("schtasks").args(["/Delete", "/TN", LEGACY_WINDOWS_TASK_NAME, "/F"]));
    }
}

/// HKCU `Run` value of the logon entry.
pub const WINDOWS_RUN_VALUE: &str = "CuaSpacesdHost";
const WINDOWS_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

/// The logon-entry command line: the task's action with real paths.
pub fn windows_run_value(spec: &ServiceSpec, system_root: &str) -> String {
    let (command, arguments) = windows_action(spec, system_root);
    format!("{} {arguments}", windows_quote(&command))
}

/// Windows: a scheduled task at logon, or, where Task Scheduler refuses this
/// user (CUA-1702: `schtasks /Create` said "Access is denied" from a normal,
/// non-elevated desktop session), a per-user logon entry (HKCU `Run`) plus a
/// hidden process started now. Both run the driver in the user's own
/// session with no administrator rights; the task adds restart on failure.
pub struct WindowsTask {
    /// Where the task XML is written before `schtasks /Create /XML`.
    pub xml_path: PathBuf,
    /// `DOMAIN\\user` the logon trigger fires for ("" = any user).
    pub user: String,
}

impl WindowsTask {
    /// The current user (`USERDOMAIN\\USERNAME`).
    pub fn for_current_user(host_dir: &Path) -> Self {
        let user = match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
            (Ok(d), Ok(u)) if !d.is_empty() && !u.is_empty() => format!("{d}\\{u}"),
            (_, Ok(u)) => u,
            _ => String::new(),
        };
        Self {
            xml_path: host_dir.join("task.xml"),
            user,
        }
    }

    /// The spec the logon entry runs (`service.json` next to the XML).
    fn spec_path(&self) -> PathBuf {
        self.xml_path.with_file_name("service.json")
    }

    fn run_entry_installed(&self) -> bool {
        no_window(Command::new("reg").args(["query", WINDOWS_RUN_KEY, "/v", WINDOWS_RUN_VALUE]))
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn remove_run_entry(&self) {
        if self.run_entry_installed() {
            let _ = run(Command::new("reg").args([
                "delete",
                WINDOWS_RUN_KEY,
                "/v",
                WINDOWS_RUN_VALUE,
                "/f",
            ]));
        }
        let _ = std::fs::remove_file(self.spec_path());
    }

    fn install_run_entry(&self, spec: &ServiceSpec) -> Result<()> {
        std::fs::write(
            self.spec_path(),
            serde_json::to_vec_pretty(spec).map_err(|e| Error::Internal(e.to_string()))?,
        )?;
        run(Command::new("reg").args([
            "add",
            WINDOWS_RUN_KEY,
            "/v",
            WINDOWS_RUN_VALUE,
            "/t",
            "REG_SZ",
            "/d",
            &windows_run_value(spec, &system_root()),
            "/f",
        ]))
        .map(drop)
    }

    fn spec(&self) -> Result<ServiceSpec> {
        serde_json::from_slice(&std::fs::read(self.spec_path())?)
            .map_err(|e| Error::Service(format!("service.json: {e}")))
    }
}

fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
}

/// Whether a `schtasks` failure is Task Scheduler refusing this user.
fn access_denied(e: &Error) -> bool {
    let s = e.to_string().to_ascii_lowercase();
    // English text, and the HRESULT localized Windows prints.
    s.contains("access is denied") || s.contains("0x80070005")
}

impl ServiceManager for WindowsTask {
    fn kind(&self) -> RunnerKind {
        RunnerKind::WindowsTask
    }
    fn check_reconfiguration(&self) -> Result<()> {
        if self.run_entry_installed() {
            self.stop()?;
        }
        Ok(())
    }
    fn install(&self, spec: &ServiceSpec) -> Result<()> {
        if self.run_entry_installed() {
            self.stop()?;
        }
        // schtasks reads UTF-16 (the header says so) but also accepts UTF-8
        // without a BOM when the declaration matches; write UTF-16LE + BOM.
        let xml = windows_task_xml(spec, &self.user);
        let mut bytes = vec![0xFF, 0xFE];
        for unit in xml.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        if let Some(parent) = self.xml_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&self.xml_path, bytes)?;
        remove_legacy_task();
        let created = run(Command::new("schtasks").args([
            "/Create",
            "/TN",
            WINDOWS_TASK_NAME,
            "/XML",
            &self.xml_path.to_string_lossy(),
            "/F",
        ]));
        match created {
            Ok(_) => {
                self.remove_run_entry();
                Ok(())
            }
            Err(e) if access_denied(&e) => {
                tracing::info!("scheduled task refused ({e}); using the logon entry");
                self.install_run_entry(spec)
            }
            Err(e) => Err(e),
        }
    }
    fn start(&self) -> Result<()> {
        if !self.run_entry_installed() {
            // IgnoreNew makes Run idempotent while this OS-owned task is
            // already active. Starting it never implicitly stops a writer.
            return run(Command::new("schtasks").args(["/Run", "/TN", WINDOWS_TASK_NAME]))
                .map(drop);
        }
        self.stop()?;
        let spec = self.spec()?;
        let (command, arguments) = windows_action(&spec, &system_root());
        let mut cmd = Command::new(&command);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // The arguments are a cmd.exe line, passed as is.
            cmd.raw_arg(&arguments);
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
        }
        #[cfg(not(windows))]
        cmd.arg(&arguments);
        cmd.current_dir(&spec.working_dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map(drop)
            .map_err(|e| Error::Service(format!("start {command}: {e}")))
    }
    fn stop(&self) -> Result<()> {
        if !self.run_entry_installed() {
            return run(Command::new("schtasks").args(["/End", "/TN", WINDOWS_TASK_NAME]))
                .map(drop);
        }
        Err(Error::Service(
            "logon-process ownership is unconfirmed; process and service records preserved".into(),
        ))
    }
    fn uninstall(&self) -> Result<()> {
        self.stop()?;
        self.remove_run_entry();
        let _ = run(Command::new("schtasks").args(["/End", "/TN", WINDOWS_TASK_NAME]));
        let _ = run(Command::new("schtasks").args(["/Delete", "/TN", WINDOWS_TASK_NAME, "/F"]));
        // The OS task identity controls its own task. Executable-path
        // enumeration is diagnostic data and never authorizes taskkill.
        let _ = std::fs::remove_file(&self.xml_path);
        remove_legacy_task();
        Ok(())
    }
    fn state(&self) -> ServiceState {
        if self.run_entry_installed() {
            let pids = self
                .spec()
                .map(|s| windows_procs::pids_of(&s.program))
                .unwrap_or_default();
            return ServiceState {
                installed: true,
                running: !pids.is_empty(),
                kind: "windows-task".into(),
                detail: format!(
                    "logon entry {WINDOWS_RUN_KEY}\\{WINDOWS_RUN_VALUE}; pids {pids:?}"
                ),
            };
        }
        let out = no_window(Command::new("schtasks").args([
            "/Query",
            "/TN",
            WINDOWS_TASK_NAME,
            "/FO",
            "CSV",
            "/NH",
        ]))
        .output();
        let (installed, text) = match out {
            Ok(o) if o.status.success() => (true, String::from_utf8_lossy(&o.stdout).to_string()),
            _ => (false, String::new()),
        };
        ServiceState {
            installed,
            running: text.contains("Running"),
            kind: "windows-task".into(),
            detail: text.trim().to_string(),
        }
    }
    fn port_free(&self, addr: std::net::SocketAddr, transport: crate::ports::Transport) -> bool {
        crate::ports::os_port_free(addr, transport)
    }
}

/// Running processes by executable path (the logon entry has no pidfile:
/// the driver it starts at logon is not our child).
mod windows_procs {
    use std::path::Path;

    #[cfg(windows)]
    pub fn pids_of(program: &Path) -> Vec<u32> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        };
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        };
        let want = program.to_string_lossy().to_lowercase();
        let want_name = program
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let mut out = vec![];
        // SAFETY: plain Win32 calls on handles we own and close; buffers
        // are sized and their lengths passed.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return out;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut e) != 0;
            while ok {
                let len = e
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(e.szExeFile.len());
                let name = String::from_utf16_lossy(&e.szExeFile[..len]).to_lowercase();
                if name == want_name {
                    let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, e.th32ProcessID);
                    if !h.is_null() {
                        let mut buf = [0u16; 1024];
                        let mut n = buf.len() as u32;
                        if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) != 0
                            && String::from_utf16_lossy(&buf[..n as usize]).to_lowercase() == want
                        {
                            out.push(e.th32ProcessID);
                        }
                        CloseHandle(h);
                    }
                }
                ok = Process32NextW(snap, &mut e) != 0;
            }
            CloseHandle(snap);
        }
        out
    }

    #[cfg(not(windows))]
    pub fn pids_of(_program: &Path) -> Vec<u32> {
        vec![]
    }
}

/// Systemd when `systemd_dir` (`/run/systemd/system`) exists, else the plain
/// process. A seam for tests: it checks the filesystem.
fn linux_runner(systemd_dir: &Path) -> RunnerKind {
    if systemd_dir.is_dir() {
        RunnerKind::Systemd
    } else {
        RunnerKind::Process
    }
}

/// The warning `cua host setup` prints when `requested` was `Auto` and the
/// stored runner `resolved` is the plain process; `None` otherwise.
pub fn auto_fallback_warning(requested: RunnerKind, resolved: &str) -> Option<&'static str> {
    (requested == RunnerKind::Auto && resolved == RunnerKind::Process.as_str()).then_some(
        "warning: systemd is not running here, so `--runner auto` set the host up as a plain process.\n\
It will not come back after a reboot or a crash. To fix it, either:\n\
\x20 - turn on systemd (on WSL: systemd=true under [boot] in /etc/wsl.conf, then wsl --shutdown) and run `cua host setup --runner systemd` again with the same options, or\n\
\x20 - run `cua host start` after each boot (from your init system or container start script).\n\
Pass `--runner process` to keep the plain process without this warning.",
    )
}

/// The note `cua host status` prints under a `process` runner.
pub const PROCESS_RUNNER_NOTE: &str = "  note: the process runner does not start the host again after a reboot or a crash; run `cua host start` after each boot.";

/// A detached process with a diagnostic pidfile. Legacy live records have
/// no process capability: stop/restart/uninstall refuse uncertain cleanup.
/// A system service manager supplies durable lifecycle ownership instead.
pub struct ProcessRunner {
    /// Directory for `service.json` and `driver.pid`.
    pub dir: PathBuf,
}

impl ProcessRunner {
    fn spec_path(&self) -> PathBuf {
        self.dir.join("service.json")
    }
    fn pid_path(&self) -> PathBuf {
        self.dir.join("driver.pid")
    }
    fn pending_path(&self) -> PathBuf {
        self.dir.join("driver.launching")
    }
    fn pid(&self) -> Option<u32> {
        std::fs::read_to_string(self.pid_path())
            .ok()?
            .trim()
            .parse()
            .ok()
    }
}

/// Whether a process is live or its exit cannot be confirmed. Query failure
/// never authorizes clearing a persisted process record.
pub fn process_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some(state) = stat
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().next())
            {
                return state != "Z" && state != "X";
            }
        }
        // SAFETY: positive representable PID; signal zero has no effect.
        let result = unsafe { libc::kill(pid as libc::pid_t, 0) };
        return result == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{
            CloseHandle, ERROR_INVALID_PARAMETER, GetLastError, STILL_ACTIVE,
        };
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: query-only process handle, closed exactly once below.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return unsafe { GetLastError() } != ERROR_INVALID_PARAMETER;
        }
        let mut code = 0;
        unsafe {
            let queried = GetExitCodeProcess(handle, &mut code) != 0;
            CloseHandle(handle);
            return !queried || code == STILL_ACTIVE as u32;
        }
    }
    #[cfg(not(any(unix, windows)))]
    true
}

impl ServiceManager for ProcessRunner {
    fn kind(&self) -> RunnerKind {
        RunnerKind::Process
    }
    fn check_reconfiguration(&self) -> Result<()> {
        self.stop()
    }
    fn install(&self, spec: &ServiceSpec) -> Result<()> {
        self.stop()?;
        std::fs::create_dir_all(&self.dir)?;
        std::fs::write(
            self.spec_path(),
            serde_json::to_vec_pretty(spec).map_err(|e| Error::Internal(e.to_string()))?,
        )?;
        Ok(())
    }
    fn start(&self) -> Result<()> {
        self.stop()?;
        let spec: ServiceSpec = serde_json::from_slice(&std::fs::read(self.spec_path())?)
            .map_err(|e| Error::Service(format!("service.json: {e}")))?;
        if let Some(parent) = spec.log_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&spec.log_path)?;
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .envs(spec.env.iter().map(|(k, v)| (k, v)))
            .current_dir(&spec.working_dir)
            .stdin(std::process::Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            cmd.process_group(0);
        }
        // Record uncertainty before spawn. Every known pre-spawn failure
        // clears this marker; an unconfirmed post-spawn failure preserves it.
        let mut pending = std::fs::OpenOptions::new();
        pending.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            pending.mode(0o600);
        }
        drop(pending.open(self.pending_path())?);
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                std::fs::remove_file(self.pending_path())?;
                return Err(Error::Service(format!(
                    "start {}: {e}",
                    spec.program.display()
                )));
            }
        };
        let recorded = std::fs::write(self.pid_path(), child.id().to_string());
        if let Err(e) = recorded {
            // The actual Child is still unreaped, so its PID cannot be
            // reused. Ask it to exit gracefully; a driver can use GPUs,
            // and ownership alone never authorizes forced termination.
            #[cfg(unix)]
            unsafe {
                libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
            }
            // Windows has no authenticated graceful endpoint here. Keep
            // the child in the reaper and preserve pending state while live.
            if child.try_wait().is_ok_and(|exit| exit.is_some()) {
                let _ = std::fs::remove_file(self.pid_path());
                let _ = std::fs::remove_file(self.pending_path());
            }
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            return Err(e.into());
        }
        let completed = std::fs::remove_file(self.pending_path());
        // Reap it from a thread so it never lingers as a zombie of ours.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        completed?;
        Ok(())
    }
    fn stop(&self) -> Result<()> {
        match std::fs::symlink_metadata(self.pending_path()) {
            Ok(_) => {
                return Err(Error::Service(
                    "driver launch ownership is unconfirmed; process and service records preserved"
                        .into(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let raw = match std::fs::read_to_string(self.pid_path()) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let pid = raw
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|pid| *pid != 0 && *pid <= i32::MAX as u32);
        if pid.is_none_or(process_alive) {
            return Err(Error::Service(
                "driver process ownership is unconfirmed; process and service records preserved"
                    .into(),
            ));
        }
        std::fs::remove_file(self.pid_path())?;
        Ok(())
    }
    fn uninstall(&self) -> Result<()> {
        self.stop()?;
        let _ = std::fs::remove_file(self.spec_path());
        Ok(())
    }
    fn state(&self) -> ServiceState {
        let pid = self.pid();
        ServiceState {
            installed: self.spec_path().exists(),
            running: pid.is_some_and(process_alive),
            kind: "process".into(),
            detail: pid.map(|p| format!("pid {p}")).unwrap_or_default(),
        }
    }
    fn port_free(&self, addr: std::net::SocketAddr, transport: crate::ports::Transport) -> bool {
        crate::ports::os_port_free(addr, transport)
    }
}

// ------------------------------------------------------------- app helper

/// `~/.cua/helper/service.json` (Local: `~/.cua-local/helper/service.json`):
/// what the Cua Spaces app's helper runs (a [`ServiceSpec`] as JSON, 0600).
/// A fixed path under the user's home, per channel: the helper's launchd
/// plist is sealed in the app and cannot name a cua home, so the app's
/// `CuaHome` Info.plist key (stamped per channel) says where it is. Read by
/// `ServiceLauncher.swift`.
pub fn helper_spec_path(user_home: &Path) -> PathBuf {
    helper_spec_path_for(CuaChannel::current(), user_home)
}

/// [`helper_spec_path`] for `channel`: [`CuaChannel::helper_spec_path`]
/// below `user_home`.
pub fn helper_spec_path_for(channel: CuaChannel, user_home: &Path) -> PathBuf {
    channel_home_in(channel, user_home)
        .join("helper")
        .join("service.json")
}

/// The service's launcher inside `app`: the app's own executable (what
/// `config.driver_bin` names for the app-helper runner; `<launcher>
/// check-permissions` answers for the app's permissions).
pub fn app_helper_launcher(app: &Path) -> PathBuf {
    app.join(APP_EXECUTABLE)
}

/// Whether `app` is a Cua Spaces app of `channel` that carries the helper.
///
/// The channel is told by the helper's plist, which is named after the
/// channel's launchd label ([`app_helper_plist`]): a Stable app has only
/// `com.trycua.spaces.helper.plist`, a Local app only
/// `com.trycua.spaces.local.helper.plist`. So an app of the other channel
/// never matches, and one channel never registers, starts or writes the spec
/// of the other's helper.
pub fn has_app_helper(app: &Path, channel: CuaChannel) -> bool {
    app.join(app_helper_plist(channel)).is_file()
        && (app.join(APP_HELPER_DAEMON).is_file()
            || app.join(APP_HELPER_DAEMON_BEFORE_0_15).is_file())
        && app.join(APP_EXECUTABLE).is_file()
}

/// Whether `launcher` is a Cua Spaces app's executable (a host set up with
/// the app-helper runner names it as its driver).
pub fn is_app_helper_launcher(launcher: &Path) -> bool {
    launcher.ends_with(APP_EXECUTABLE)
        && launcher
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .is_some_and(|app| app.extension().is_some_and(|e| e == "app"))
}

/// The installed Cua Spaces app that carries the helper, if any (macOS), of
/// this process's channel ([`CuaChannel::current`]); see
/// [`find_app_helper_for`].
pub fn find_app_helper() -> Option<PathBuf> {
    find_app_helper_for(CuaChannel::current())
}

/// The installed Cua Spaces app of `channel` that carries the helper, if
/// any (macOS): `CUA_SPACES_APP` when set (empty or `none`: no app), else
/// the app this process runs from (the app itself, or the `cua` it links
/// onto PATH), else where the channel installs its app
/// ([`CuaChannel::app_path`]: `/Applications/Cua Spaces.app`, or
/// `~/Applications/Cua Spaces Local.app`), else `~/Applications` under the
/// channel's app name.
///
/// An app of the other channel is never picked, whichever way it was named
/// ([`has_app_helper`]): a Local CLI must never drive Stable's helper, nor
/// the Stable CLI the Local one.
pub fn find_app_helper_for(channel: CuaChannel) -> Option<PathBuf> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let spaces_app = std::env::var_os("CUA_SPACES_APP");
    let exe_app = std::env::current_exe()
        .and_then(|e| e.canonicalize())
        .ok()
        .and_then(|exe| app_containing(&exe));
    let candidates = app_helper_candidates(channel, exe_app, std::env::var_os("HOME").as_deref());
    pick_app_helper(channel, spaces_app.as_deref(), candidates)
}

/// `X.app` for `.../X.app/Contents/MacOS/<exe>`.
fn app_containing(exe: &Path) -> Option<PathBuf> {
    exe.parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .filter(|app| app.extension().is_some_and(|e| e == "app"))
        .map(Path::to_path_buf)
}

/// The places to look for `channel`'s app, best first: the app this process
/// runs from, where the channel installs its app, then `~/Applications`
/// under the channel's app name. Never the other channel's.
fn app_helper_candidates(
    channel: CuaChannel,
    exe_app: Option<PathBuf>,
    home: Option<&std::ffi::OsStr>,
) -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = exe_app.into_iter().collect();
    candidates.push(channel.app_path());
    if let Some(home) = home {
        candidates.push(
            PathBuf::from(home)
                .join("Applications")
                .join(format!("{}.app", channel.app_name())),
        );
    }
    candidates
}

/// The app of `channel` with the helper among `candidates`, or the one
/// `CUA_SPACES_APP` names (`spaces_app`; empty or `none`: no app, and the
/// candidates are not consulted).
fn pick_app_helper(
    channel: CuaChannel,
    spaces_app: Option<&std::ffi::OsStr>,
    candidates: Vec<PathBuf>,
) -> Option<PathBuf> {
    if let Some(v) = spaces_app {
        let p = PathBuf::from(v);
        return (!v.is_empty() && v != "none" && has_app_helper(&p, channel)).then_some(p);
    }
    candidates
        .into_iter()
        .find(|app| has_app_helper(app, channel))
}

/// What `CuaSpacesMac --service-helper <command>` reports: the
/// `SMAppService` status of the helper (`enabled`, `not-registered`,
/// `requires-approval`, `not-found`) and an error, if the command failed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct HelperRegistration {
    /// The status after the command.
    pub status: String,
    /// Why the command failed.
    #[serde(default)]
    pub error: Option<String>,
}

/// The Cua Spaces app's login item: the app's own executable
/// (`CuaSpacesMac --service-helper run`), registered with
/// `SMAppService.agent` by that executable. It reads [`helper_spec_path`]
/// and runs the cua-spacesd sealed in the app with it, in the GUI session;
/// macOS holds the app responsible for it, so Screen Recording and
/// Accessibility are granted to "Cua Spaces" (bundle id
/// `com.trycua.spaces.macos`, the Cua team), once, and survive app updates.
/// The Local app's helper is its own (launchd label
/// `com.trycua.spaces.local.helper`, spec in `~/.cua-local`), beside
/// Stable's.
/// (A separate helper bundle got two names in System Settings: macOS lists
/// a login item's Screen Recording under the app that contains it.)
pub struct AppHelper {
    /// The app (`/Applications/Cua Spaces.app`).
    pub app: PathBuf,
    /// [`helper_spec_path_for`] the app's channel.
    pub spec_path: PathBuf,
    /// The user id (`gui/<uid>`).
    pub uid: u32,
    /// The channel of `app`: names its launchd label and the app in
    /// messages.
    pub channel: CuaChannel,
}

impl AppHelper {
    /// The helper of `app` (of this process's channel) for the current user.
    pub fn for_current_user(app: PathBuf, user_home: &Path) -> Self {
        Self::for_channel(CuaChannel::current(), app, user_home)
    }

    /// The helper of `app`, the app of `channel`, for the current user.
    pub fn for_channel(channel: CuaChannel, app: PathBuf, user_home: &Path) -> Self {
        #[cfg(unix)]
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        #[cfg(not(unix))]
        let uid = 0;
        Self {
            app,
            spec_path: helper_spec_path_for(channel, user_home),
            uid,
            channel,
        }
    }

    fn target(&self) -> String {
        format!("gui/{}/{}", self.uid, self.channel.helper_label())
    }

    /// `CuaSpacesMac --service-helper <command>`.
    pub fn registration(&self, command: &str) -> Result<HelperRegistration> {
        let exe = self.app.join(APP_EXECUTABLE);
        let out = Command::new(&exe)
            .args(["--service-helper", command])
            .output()
            .map_err(|e| Error::Service(format!("{}: {e}", exe.display())))?;
        let text = String::from_utf8_lossy(&out.stdout);
        let reg: HelperRegistration = text
            .lines()
            .rev()
            .find_map(|l| serde_json::from_str(l.trim()).ok())
            .ok_or_else(|| {
                Error::Service(format!(
                    "Cua Spaces could not {command} its helper: {}{}",
                    text.trim(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            })?;
        Ok(reg)
    }

    fn loaded(&self) -> bool {
        run(Command::new("launchctl").args(["print", &self.target()])).is_ok()
    }

    /// launchd could not start the helper's program at its last try.
    fn spawn_failed(&self) -> bool {
        Command::new("launchctl")
            .args(["print", &self.target()])
            .output()
            .map(|o| {
                let p = String::from_utf8_lossy(&o.stdout);
                p.contains("spawn failed") || p.contains("last exit code = 78")
            })
            .unwrap_or(false)
    }
}

impl ServiceManager for AppHelper {
    fn kind(&self) -> RunnerKind {
        RunnerKind::AppHelper
    }
    fn check_reconfiguration(&self) -> Result<()> {
        require_launchd_stop_policy(&self.target(), &mut run_launchctl)?;
        Ok(())
    }
    fn install(&self, spec: &ServiceSpec) -> Result<()> {
        self.check_reconfiguration()?;
        let mut spec = spec.clone();
        // The service runs only the app's own cua-spacesd; the spec says
        // which launcher it was written for.
        spec.program = app_helper_launcher(&self.app);
        let json =
            serde_json::to_string_pretty(&spec).map_err(|e| Error::Internal(e.to_string()))?;
        crate::host::write_secret(&self.spec_path, &json)?;
        // A registration made by another copy of the app (replaced since:
        // an update, a reinstall, a downgrade and back) can leave launchd
        // resolving the helper in a bundle that is gone ("Invalid or missing
        // Program", exit 78). Registering again from this app binds it here.
        if !self.state().running {
            let _ = self.registration("unregister");
        }
        let reg = self.registration("register")?;
        helper_registered(&reg, self.channel.app_name())
    }
    fn start(&self) -> Result<()> {
        // A fresh registration can take a moment to reach launchd.
        let mut waited = std::time::Duration::ZERO;
        let step = std::time::Duration::from_millis(200);
        while !self.loaded() && waited < std::time::Duration::from_secs(5) {
            std::thread::sleep(step);
            waited += step;
        }
        let mut result = launchd_start_loaded(&self.target(), &mut run_launchctl);
        // A failed spawn does not authorize unregistering and replacing a
        // job that may have acquired a writer since the status query.
        std::thread::sleep(std::time::Duration::from_secs(2));
        if result.is_ok() && !self.state().running && self.spawn_failed() {
            result = Err(Error::Service(
                "the helper did not start; job and spec preserved for recovery".into(),
            ));
        }
        result.map(drop).map_err(|e| {
            let name = self.channel.app_name();
            Error::Service(format!(
                "macOS did not start {name} ({e}); if it keeps failing, turn on \
                     {name} in System Settings > General > Login Items & Extensions"
            ))
        })
    }
    fn stop(&self) -> Result<()> {
        launchd_graceful_stop(&self.target(), &mut run_launchctl, &mut std::thread::sleep)
    }
    fn uninstall(&self) -> Result<()> {
        self.stop()?;
        // Unregistering also takes it out of Login Items. A framework
        // refusal or unknown status never removes the helper's only spec.
        let reg = self.registration("unregister")?;
        if !matches!(reg.status.as_str(), "not-registered" | "not-found") {
            return Err(Error::Service(format!(
                "helper unregister is unconfirmed ({}): {}; spec preserved",
                reg.status,
                reg.error.unwrap_or_default()
            )));
        }
        wait_launchd_absent(&self.target(), &mut run_launchctl, &mut std::thread::sleep)?;
        remove_service_record(&self.spec_path)
    }

    fn state(&self) -> ServiceState {
        let printed = Command::new("launchctl")
            .args(["print", &self.target()])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string());
        ServiceState {
            installed: self.spec_path.is_file() && printed.is_some(),
            running: printed
                .as_deref()
                .is_some_and(|p| p.contains("state = running")),
            kind: RunnerKind::AppHelper.as_str().into(),
            detail: format!("{} in {}", self.channel.app_name(), self.app.display()),
        }
    }
    fn port_free(&self, addr: std::net::SocketAddr, transport: crate::ports::Transport) -> bool {
        crate::ports::os_port_free(addr, transport)
    }
}

/// A registration that did not leave the helper allowed to run, in words.
fn helper_registered(reg: &HelperRegistration, name: &str) -> Result<()> {
    match (reg.status.as_str(), &reg.error) {
        ("enabled", _) => Ok(()),
        ("requires-approval", _) => Err(Error::Service(format!(
            "macOS needs you to allow {name}: turn on {name} in System Settings > \
             General > Login Items & Extensions, then try again"
        ))),
        (status, Some(e)) => Err(Error::Service(format!(
            "{name} could not register {name} ({status}): {e}"
        ))),
        (status, None) => Err(Error::Service(format!(
            "{name} could not register {name} ({status})"
        ))),
    }
}

/// The app-helper runner on a Mac whose Cua Spaces app (with the helper)
/// is gone: nothing installed, nothing runs, and nothing can start.
pub struct MissingAppHelper;

fn require_helper_absent(
    target: &str,
    launchctl: &mut dyn FnMut(&[&str]) -> Result<String>,
) -> Result<()> {
    if launchd_loaded(target, launchctl)? {
        return Err(Error::Service(
            "missing helper app does not prove process exit; records preserved".into(),
        ));
    }
    Ok(())
}

fn missing_helper_stopped() -> Result<()> {
    let target = format!(
        "gui/{}/{}",
        crate::preflight::current_uid(),
        CuaChannel::current().helper_label()
    );
    require_helper_absent(&target, &mut run_launchctl)
}

impl ServiceManager for MissingAppHelper {
    fn kind(&self) -> RunnerKind {
        RunnerKind::AppHelper
    }
    fn install(&self, _: &ServiceSpec) -> Result<()> {
        Err(missing_app())
    }
    fn start(&self) -> Result<()> {
        Err(missing_app())
    }
    fn stop(&self) -> Result<()> {
        missing_helper_stopped()
    }
    fn uninstall(&self) -> Result<()> {
        self.stop()
    }
    fn state(&self) -> ServiceState {
        ServiceState {
            installed: false,
            running: false,
            kind: RunnerKind::AppHelper.as_str().into(),
            detail: format!("{}: the Cua Spaces app is not installed", app_helper_name()),
        }
    }
    fn port_free(&self, addr: std::net::SocketAddr, transport: crate::ports::Transport) -> bool {
        crate::ports::os_port_free(addr, transport)
    }
}

fn missing_app() -> Error {
    Error::Service(format!(
        "{name} lives in the Cua Spaces app, which is not installed; install it \
         again, or run `{cli} host setup --runner launchd`",
        name = app_helper_name(),
        cli = crate::cli()
    ))
}

/// The hand-written LaunchAgent an install made before the helper (`cua
/// host setup` without the app, or Cua Spaces 0.9.4 and earlier), as found
/// on this Mac.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LegacyAgent {
    /// `~/Library/LaunchAgents/com.trycua.spacesd.host.plist` exists.
    pub plist: bool,
    /// launchd has it loaded.
    pub loaded: bool,
    /// It runs now.
    pub running: bool,
}

impl LegacyAgent {
    /// Anything of it is left.
    pub fn present(&self) -> bool {
        self.plist || self.loaded
    }
}

impl Launchd {
    /// What is left of this LaunchAgent.
    pub fn legacy(&self) -> LegacyAgent {
        let printed = Command::new("launchctl")
            .args(["print", &self.target()])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string());
        LegacyAgent {
            plist: self.plist_path().is_file(),
            loaded: printed.is_some(),
            running: printed
                .as_deref()
                .is_some_and(|p| p.contains("state = running")),
        }
    }

    /// The plist's path.
    pub fn plist_file(&self) -> PathBuf {
        self.plist_path()
    }

    /// Stops it and takes it out of launchd, leaving the plist in place.
    pub fn bootout(&self) -> Result<()> {
        launchd_bootout(&self.target(), &mut run_launchctl, &mut std::thread::sleep)
    }
}

/// Records calls; for tests of everything above the runner.
#[derive(Default)]
pub struct FakeServiceManager {
    /// `install`, `start`, `stop`, `uninstall` in order.
    pub calls: Mutex<Vec<String>>,
    /// The last installed spec.
    pub spec: Mutex<Option<ServiceSpec>>,
    running: Mutex<bool>,
    /// `start` fails while this is set.
    pub fail_start: Mutex<bool>,
    /// Ports another program holds (any address, TCP and UDP alike): never
    /// free. Every other port is free, so no test binds a real one.
    pub held_by_others: Mutex<Vec<u16>>,
    /// Ports this service holds while it runs (free once it is stopped).
    pub held_while_running: Mutex<Vec<u16>>,
}

impl ServiceManager for FakeServiceManager {
    fn kind(&self) -> RunnerKind {
        RunnerKind::Process
    }
    fn install(&self, spec: &ServiceSpec) -> Result<()> {
        self.calls.lock().unwrap().push("install".into());
        *self.spec.lock().unwrap() = Some(spec.clone());
        Ok(())
    }
    fn start(&self) -> Result<()> {
        self.calls.lock().unwrap().push("start".into());
        if *self.fail_start.lock().unwrap() {
            return Err(Error::Service("the service would not start".into()));
        }
        *self.running.lock().unwrap() = true;
        Ok(())
    }
    fn stop(&self) -> Result<()> {
        self.calls.lock().unwrap().push("stop".into());
        *self.running.lock().unwrap() = false;
        Ok(())
    }
    fn uninstall(&self) -> Result<()> {
        self.calls.lock().unwrap().push("uninstall".into());
        *self.spec.lock().unwrap() = None;
        *self.running.lock().unwrap() = false;
        Ok(())
    }
    fn state(&self) -> ServiceState {
        ServiceState {
            installed: self.spec.lock().unwrap().is_some(),
            running: *self.running.lock().unwrap(),
            kind: "fake".into(),
            detail: String::new(),
        }
    }
    fn port_free(&self, addr: std::net::SocketAddr, _: crate::ports::Transport) -> bool {
        let port = addr.port();
        !self.held_by_others.lock().unwrap().contains(&port)
            && !(*self.running.lock().unwrap()
                && self.held_while_running.lock().unwrap().contains(&port))
    }
}

/// The manager for `kind` (resolving `Auto`), for the current user.
pub fn manager_for(kind: RunnerKind, user_home: &Path, host_dir: &Path) -> Box<dyn ServiceManager> {
    match kind.resolve() {
        RunnerKind::Systemd => Box::new(Systemd::for_current_user(user_home)),
        RunnerKind::Launchd => Box::new(Launchd::for_current_user(user_home)),
        RunnerKind::AppHelper => match find_app_helper() {
            Some(app) => Box::new(AppHelper::for_current_user(app, user_home)),
            // The app was removed (or replaced by one without the helper):
            // nothing can run it; report it as not installed.
            None => Box::new(MissingAppHelper),
        },
        RunnerKind::WindowsTask => Box::new(WindowsTask::for_current_user(host_dir)),
        RunnerKind::Process | RunnerKind::Auto => Box::new(ProcessRunner {
            dir: host_dir.to_path_buf(),
        }),
    }
}

#[cfg(test)]
mod tests {

    /// A scripted `launchctl`: `loaded` says whether `print` succeeds (by
    /// call), `bootstrap` whether each bootstrap succeeds.
    struct FakeLaunchctl {
        calls: Vec<String>,
        loaded: Box<dyn FnMut(usize) -> bool>,
        bootstraps: Vec<bool>,
        prints: usize,
    }

    impl FakeLaunchctl {
        fn new(loaded: impl FnMut(usize) -> bool + 'static, bootstraps: Vec<bool>) -> Self {
            Self {
                calls: vec![],
                loaded: Box::new(loaded),
                bootstraps,
                prints: 0,
            }
        }
        fn call(&mut self, args: &[&str]) -> Result<String> {
            self.calls.push(args[0].to_string());
            let fail = |m: &str| {
                Err(Error::Service(format!(
                    "\"launchctl\" \"{}\" failed: {m}",
                    args[0]
                )))
            };
            match args[0] {
                "print" => {
                    self.prints += 1;
                    if (self.loaded)(self.prints) {
                        Ok("state = running\n\tproperties = abandon process group | inferred program".into())
                    } else {
                        Err(Error::NotFound(args[1].into()))
                    }
                }
                "bootstrap" => {
                    if self.bootstraps.is_empty() || self.bootstraps.remove(0) {
                        Ok(String::new())
                    } else {
                        fail("Bootstrap failed: 5: Input/output error")
                    }
                }
                _ => Ok(String::new()),
            }
        }
        fn restart(&mut self) -> Result<()> {
            launchd_restart(
                "gui/501",
                "gui/501/x",
                "/p.plist",
                &mut |a: &[&str]| self.call(a),
                &mut |_| {},
            )
        }
    }

    #[test]
    fn launchd_start_when_not_loaded_bootstraps_once() {
        let mut lc = FakeLaunchctl::new(|_| false, vec![true]);
        lc.restart().unwrap();
        assert_eq!(lc.calls, ["enable", "print", "bootstrap"]);
    }

    #[test]
    fn launchd_start_waits_for_the_bootout_to_finish() {
        // Loaded for the first three prints: bootout is asynchronous.
        let mut lc = FakeLaunchctl::new(|n| n <= 3, vec![true]);
        lc.restart().unwrap();
        assert_eq!(
            lc.calls,
            [
                "enable",
                "print",
                "bootout",
                "print",
                "print",
                "print",
                "bootstrap"
            ]
        );
    }

    #[test]
    fn launchd_start_accepts_a_safe_running_service_loaded_after_bootstrap_failure() {
        // Not loaded at first; bootstrap fails (launchd loaded it itself).
        let mut lc = FakeLaunchctl::new(|n| n >= 2, vec![false]);
        lc.restart().unwrap();
        assert_eq!(lc.calls, ["enable", "print", "bootstrap", "print"]);
    }

    #[test]
    fn launchd_start_retries_then_says_what_failed_in_words() {
        let mut lc = FakeLaunchctl::new(|_| false, vec![false, false, true]);
        lc.restart().unwrap();
        assert_eq!(lc.calls.iter().filter(|c| *c == "bootstrap").count(), 3);

        let mut lc = FakeLaunchctl::new(|_| false, vec![false, false, false]);
        let e = lc.restart().unwrap_err().to_string();
        assert!(
            e.contains("macOS did not start the Cua host service"),
            "{e}"
        );
        assert!(e.contains("Bootstrap failed: 5: Input/output error"), "{e}");
        assert!(!e.contains("\"launchctl\""), "{e}");
    }
    use super::*;

    #[test]
    fn loaded_service_stop_policies_reject_legacy_unknown_and_nested_lookalikes() {
        assert!(safe_systemd_stop_policy(
            "KillMode=process\nSendSIGKILL=no\n"
        ));
        for text in [
            "",
            "KillMode=mixed\nSendSIGKILL=no",
            "KillMode=process\nSendSIGKILL=yes",
            "KillMode=process\nKillMode=process",
            "SendSIGKILL=no",
        ] {
            assert!(!safe_systemd_stop_policy(text), "{text:?}");
        }
        assert!(loaded_launchd_abandons_children(
            "job = {\n\tproperties = abandon process group | inferred program\n}"
        ));
        for text in [
            "",
            "\tproperties = keepalive | runatload | inferred program",
            "\t\tproperties = abandon process group",
            " properties = abandon process group",
            "\tproperties = abandon process group impostor",
            "\tproperties = abandon process group\n\tproperties = keepalive",
        ] {
            assert!(!loaded_launchd_abandons_children(text), "{text:?}");
        }
        let mut calls = Vec::new();
        assert!(
            launchd_bootout(
                "gui/501/owned",
                &mut |args| {
                    calls.push(args[0].to_string());
                    Ok("\tproperties = keepalive | runatload".into())
                },
                &mut |_| {}
            )
            .is_err()
        );
        assert_eq!(calls, ["print"]);
    }

    #[test]
    fn a_job_loaded_after_failed_bootstrap_is_never_forcibly_restarted() {
        let mut calls = Vec::new();
        let mut prints = 0;
        let result = launchd_restart(
            "gui/501",
            "gui/501/owned",
            "/owned.plist",
            &mut |args| {
                calls.push(args[0].to_string());
                match args[0] {
                    "print" => {
                        prints += 1;
                        if prints == 1 {
                            Err(Error::NotFound("owned".into()))
                        } else {
                            Ok("state = running\n\tproperties = keepalive | runatload".into())
                        }
                    }
                    "bootstrap" => Err(Error::Service("bootstrap failed".into())),
                    _ => Ok(String::new()),
                }
            },
            &mut |_| {},
        );
        assert!(result.unwrap_err().to_string().contains("unconfirmed"));
        assert_eq!(calls, ["enable", "print", "bootstrap", "print"]);
    }

    #[test]
    fn app_helper_start_is_idempotent_and_never_forces_an_unknown_or_running_writer() {
        for state in ["running", "not running", "unknown"] {
            let mut calls = Vec::new();
            let result = launchd_start_loaded("gui/501/helper", &mut |args| {
                calls.push(args.join(" "));
                Ok(format!(
                    "state = {state}\n\tproperties = abandon process group"
                ))
            });
            match state {
                "running" => {
                    assert!(result.is_ok());
                    assert_eq!(calls, ["print gui/501/helper"]);
                }
                "not running" => {
                    assert!(result.is_ok());
                    assert_eq!(calls, ["print gui/501/helper", "kickstart gui/501/helper"]);
                }
                _ => {
                    assert!(result.is_err());
                    assert_eq!(calls, ["print gui/501/helper"]);
                }
            }
        }
        let mut calls = Vec::new();
        assert!(
            launchd_start_loaded("gui/501/helper", &mut |args| {
                calls.push(args[0].to_string());
                Ok("state = running\n\tproperties = keepalive | runatload".into())
            })
            .is_err()
        );
        assert_eq!(calls, ["print"]);
    }

    #[test]
    fn legacy_jobs_are_queried_even_when_their_unit_or_plist_was_deleted() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("absent-record");
        assert!(!path.exists());
        let mut calls = Vec::new();
        assert!(
            systemd_remove_record(&path, "legacy", &mut |args| {
                calls.push(args[0].to_string());
                if args.contains(&"--property=LoadState") {
                    Ok("loaded".into())
                } else if args[0] == "show" {
                    Ok("KillMode=process\nSendSIGKILL=no".into())
                } else {
                    Err(Error::Service("stop unconfirmed".into()))
                }
            })
            .is_err()
        );
        assert_eq!(calls, ["show", "show", "stop"]);
        calls.clear();
        assert!(
            launchd_remove_record(
                &path,
                "gui/501/legacy",
                &mut |args| {
                    calls.push(args[0].to_string());
                    if args[0] == "print" {
                        Ok("\tproperties = abandon process group".into())
                    } else {
                        Err(Error::Service("stop unconfirmed".into()))
                    }
                },
                &mut |_| {}
            )
            .is_err()
        );
        assert_eq!(calls, ["print", "bootout"]);
    }

    #[test]
    fn failed_systemd_queries_stop_or_disable_preserve_the_unit_record() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("owned.service");
        for failure in ["show", "stop", "disable"] {
            std::fs::write(&path, b"retain service record").unwrap();
            let mut calls = Vec::new();
            let result = systemd_remove_record(&path, "owned", &mut |args| {
                calls.push(args[0].to_string());
                if args[0] == failure {
                    return Err(Error::Service("control denied".into()));
                }
                Ok(if args.contains(&"--property=LoadState") {
                    "loaded".into()
                } else if args[0] == "show" {
                    "KillMode=process\nSendSIGKILL=no".into()
                } else {
                    String::new()
                })
            });
            assert!(result.is_err());
            assert_eq!(std::fs::read(&path).unwrap(), b"retain service record");
            assert_eq!(calls.last().unwrap(), failure);
        }
        let mut calls = Vec::new();
        systemd_remove_record(&path, "owned", &mut |args| {
            calls.push(args[0].to_string());
            Err(Error::NotFound("owned".into()))
        })
        .unwrap();
        assert!(!path.exists());
        assert_eq!(calls, ["show"]);
        std::fs::write(&path, b"exited unit").unwrap();
        systemd_remove_record(&path, "owned", &mut |args| {
            Ok(if args.contains(&"--property=LoadState") {
                "loaded".into()
            } else if args[0] == "show" {
                "KillMode=process\nSendSIGKILL=no".into()
            } else {
                String::new()
            })
        })
        .unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn uncertain_launchd_teardown_preserves_plist_and_blocks_replacement() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("owned.plist");
        for failure in ["query", "bootout", "after-stop", "still-loaded"] {
            std::fs::write(&path, b"retain launch record").unwrap();
            let mut stopped = false;
            let mut command = |args: &[&str]| -> Result<String> {
                match args[0] {
                    "print" if failure == "query" || (stopped && failure == "after-stop") => {
                        Err(Error::Service("query denied".into()))
                    }
                    "bootout" if failure == "bootout" => Err(Error::Service("stop denied".into())),
                    "bootout" => {
                        stopped = true;
                        Ok(String::new())
                    }
                    _ => Ok(
                        "state = running\n\tproperties = abandon process group | inferred program"
                            .into(),
                    ),
                }
            };
            assert!(
                launchd_remove_record(&path, "gui/501/owned", &mut command, &mut |_| {}).is_err()
            );
            assert_eq!(std::fs::read(&path).unwrap(), b"retain launch record");
        }
        let mut calls = Vec::new();
        assert!(launchd_restart("gui/501", "gui/501/owned", "/owned.plist", &mut |args| {
            calls.push(args[0].to_string());
            if args[0] == "bootout" { Err(Error::Service("stop unconfirmed".into())) }
            else { Ok("state = running\n\tproperties = abandon process group | inferred program".into()) }
        }, &mut |_| {}).is_err());
        assert_eq!(calls, ["enable", "print", "bootout"]);
        launchd_remove_record(
            &path,
            "gui/501/owned",
            &mut |_| Err(Error::NotFound("owned".into())),
            &mut |_| {},
        )
        .unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn helper_graceful_stop_and_missing_app_require_confirmed_process_absence() {
        for result in [
            Ok("state = running\n\tproperties = abandon process group | inferred program".into()),
            Err(Error::Service("query denied".into())),
        ] {
            let mut result = Some(result);
            assert!(
                require_helper_absent("gui/501/owned", &mut |_| result.take().unwrap()).is_err()
            );
        }
        require_helper_absent("gui/501/owned", &mut |_| {
            Err(Error::NotFound("owned".into()))
        })
        .unwrap();
        assert!(
            launchd_graceful_stop(
                "gui/501/owned",
                &mut |_| Ok("unknown state".into()),
                &mut |_| {}
            )
            .is_err()
        );
        let mut stopped = false;
        let mut calls = Vec::new();
        launchd_graceful_stop(
            "gui/501/owned",
            &mut |args| {
                calls.push(args.join(" "));
                if args[0] == "kill" {
                    stopped = true;
                    return Ok(String::new());
                }
                Ok(if stopped {
                    "state = not running\n\tproperties = abandon process group".into()
                } else {
                    "state = running\n\tproperties = abandon process group".into()
                })
            },
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(
            calls,
            [
                "print gui/501/owned",
                "kill SIGTERM gui/501/owned",
                "print gui/501/owned"
            ]
        );
    }

    #[test]
    fn auto_detection_falls_back_to_a_process_without_systemd() {
        let dir = tempfile::tempdir().unwrap();
        let probe = dir.path().join("system");
        assert_eq!(linux_runner(&probe), RunnerKind::Process);
        std::fs::create_dir(&probe).unwrap();
        assert_eq!(linux_runner(&probe), RunnerKind::Systemd);
    }

    #[test]
    fn only_auto_resolved_to_a_process_warns() {
        let text = auto_fallback_warning(RunnerKind::Auto, "process").expect("warns");
        assert!(text.contains("will not come back after a reboot"), "{text}");
        assert!(text.contains("host setup --runner systemd"), "{text}");
        assert!(text.contains("host start"), "{text}");
        for (req, resolved) in [
            (RunnerKind::Process, "process"),
            (RunnerKind::Auto, "systemd"),
            (RunnerKind::Auto, "launchd"),
            (RunnerKind::Auto, "app-helper"),
            (RunnerKind::Auto, "windows-task"),
        ] {
            assert_eq!(auto_fallback_warning(req, resolved), None, "{resolved}");
        }
    }

    fn spec() -> ServiceSpec {
        ServiceSpec {
            program: "/home/ada/.cua/host/bin/cua-spacesd".into(),
            args: vec![
                "join".into(),
                "--relay".into(),
                "https://relay.cua.ai".into(),
                "--relay-token-file".into(),
                "/home/ada/.cua/host/machine token".into(),
            ],
            env: vec![("CUA_ENV_LOG".into(), "info".into())],
            log_path: "/home/ada/.cua/host/driver.log".into(),
            working_dir: "/home/ada".into(),
        }
    }

    #[test]
    fn systemd_user_and_system_units() {
        let user = systemd_unit(&spec(), false);
        assert!(user.contains("WantedBy=default.target"));
        assert!(user.contains("graphical-session.target"));
        assert!(!user.contains("OOMScoreAdjust"));
        assert!(user.contains(
            "ExecStart=/home/ada/.cua/host/bin/cua-spacesd join --relay https://relay.cua.ai --relay-token-file \"/home/ada/.cua/host/machine token\"\n"
        ));
        assert!(user.contains("Environment=CUA_ENV_LOG=info\n"));
        assert!(user.contains("Restart=always"));
        // A Space or the daemon killed for memory does not stop the service.
        assert!(user.contains("OOMPolicy=continue\n"));
        assert!(user.contains("KillMode=process\n"));
        assert!(user.contains("SendSIGKILL=no\n"));
        assert!(user.contains("StandardOutput=append:/home/ada/.cua/host/driver.log"));
        let system = systemd_unit(&spec(), true);
        assert!(system.contains("WantedBy=multi-user.target"));
        assert!(system.contains("OOMScoreAdjust=-1000"));
    }

    #[test]
    fn systemd_quotes_specials() {
        assert_eq!(systemd_quote("plain-arg"), "plain-arg");
        assert_eq!(systemd_quote("a b"), "\"a b\"");
        assert_eq!(systemd_quote("100%"), "\"100%%\"");
        assert_eq!(systemd_quote(""), "\"\"");
    }

    #[test]
    fn launchd_plist_is_a_gui_agent() {
        let mut s = spec();
        s.args.push("<&>".into());
        let p = launchd_plist(&s);
        assert!(p.contains("<string>com.trycua.spacesd.host</string>"));
        assert!(p.contains("<key>LimitLoadToSessionType</key>\n  <string>Aqua</string>"));
        assert!(p.contains("<key>KeepAlive</key>\n  <true/>"));
        assert!(p.contains("<key>AbandonProcessGroup</key>\n  <true/>"));
        assert!(p.contains("<string>&lt;&amp;&gt;</string>"));
        assert!(p.contains("<key>CUA_ENV_LOG</key>\n    <string>info</string>"));
        assert!(p.contains("<string>/home/ada/.cua/host/machine token</string>"));
        // Well-formed enough for plutil: every <dict>/<array> closes.
        assert_eq!(p.matches("<dict>").count(), p.matches("</dict>").count());
        assert_eq!(p.matches("<array>").count(), p.matches("</array>").count());
    }

    #[test]
    fn windows_task_runs_interactively_at_logon() {
        let mut s = spec();
        s.program = r"C:\Users\Ada\.cua\host\bin\cua-spacesd.exe".into();
        s.log_path = r"C:\Users\Ada\.cua\host\driver.log".into();
        let x = windows_task_xml(&s, r"PC\Ada");
        assert!(x.contains("<LogonTrigger>"));
        assert!(x.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(x.contains(r"<UserId>PC\Ada</UserId>"));
        assert!(x.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(x.contains("<AllowHardTerminate>false</AllowHardTerminate>"));
        assert!(x.contains("<RestartOnFailure>"));
        assert!(x.contains(r"<URI>\Cua\SpacesdHost</URI>"));
        // Arguments: env chain, quoted path with a space, log redirect.
        assert!(x.contains("set &quot;CUA_ENV_LOG=info&quot;&amp;&amp; "));
        assert!(x.contains("&quot;/home/ada/.cua/host/machine token&quot;"));
        assert!(x.contains(r"&gt;&gt; C:\Users\Ada\.cua\host\driver.log 2&gt;&amp;1"));
        let any = windows_task_xml(&s, "");
        assert!(!any.contains("<UserId>"));
    }

    #[test]
    fn windows_driver_runs_in_a_headless_console() {
        let mut s = spec();
        s.program = r"C:\Users\Ada\.cua\host\bin\cua-spacesd.exe".into();
        s.log_path = r"C:\Users\Ada\.cua\host\driver.log".into();
        let x = windows_task_xml(&s, r"PC\Ada");
        assert!(x.contains(r"<Command>%SystemRoot%\System32\conhost.exe</Command>"));
        assert!(x.contains(r"<Arguments>--headless %SystemRoot%\System32\cmd.exe /d /c set "));
        // The logon entry runs the same line with real paths.
        let v = windows_run_value(&s, r"C:\Windows");
        assert!(v.starts_with(
            r"C:\Windows\System32\conhost.exe --headless C:\Windows\System32\cmd.exe /d /c set "
        ));
        assert!(v.contains(r"C:\Users\Ada\.cua\host\bin\cua-spacesd.exe"));
        assert!(v.ends_with(r">> C:\Users\Ada\.cua\host\driver.log 2>&1"));
        let v = windows_run_value(&s, r"C:\Program Files\Win");
        assert!(v.starts_with(r#""C:\Program Files\Win\System32\conhost.exe" --headless "#));
    }

    #[test]
    fn a_refused_scheduled_task_is_recognized() {
        // What schtasks printed on a normal Windows 11 desktop (CUA-1702).
        let e = Error::Service(
            r#""schtasks" "/Create" "/TN" "Cua\SpacesdHost" "/XML" "C:\Users\a\.cua\host\task.xml" "/F" failed: ERROR: Access is denied."#.into(),
        );
        assert!(access_denied(&e));
        assert!(access_denied(&Error::Service(
            "FEHLER: (0x80070005)".into()
        )));
        assert!(!access_denied(&Error::Service(
            "ERROR: The task XML is malformed.".into()
        )));
    }

    #[test]
    fn windows_quoting_follows_the_crt_rules() {
        assert_eq!(windows_quote("plain"), "plain");
        assert_eq!(windows_quote("a b"), "\"a b\"");
        assert_eq!(windows_quote(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(
            windows_quote(r"C:\dir with space\"),
            r#""C:\dir with space\\""#
        );
    }

    #[test]
    fn runner_names_round_trip() {
        for k in [
            RunnerKind::Auto,
            RunnerKind::Systemd,
            RunnerKind::Launchd,
            RunnerKind::AppHelper,
            RunnerKind::WindowsTask,
            RunnerKind::Process,
        ] {
            assert_eq!(RunnerKind::parse(k.as_str()).unwrap(), k);
        }
        assert!(RunnerKind::parse("init.d").is_err());
        assert_ne!(RunnerKind::Auto.resolve(), RunnerKind::Auto);
    }

    #[test]
    fn the_app_helper_is_found_by_its_bundle_layout() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("Cua Spaces.app");
        let stable = CuaChannel::Stable;
        assert!(!has_app_helper(&app, stable));
        for f in [app_helper_plist(stable).as_str(), APP_EXECUTABLE] {
            std::fs::create_dir_all(app.join(f).parent().unwrap()).unwrap();
            std::fs::write(app.join(f), "").unwrap();
        }
        assert!(
            !has_app_helper(&app, stable),
            "an app without its own cua-spacesd (0.9.4)"
        );
        std::fs::create_dir_all(app.join(APP_HELPER_DAEMON).parent().unwrap()).unwrap();
        std::fs::write(app.join(APP_HELPER_DAEMON), "").unwrap();
        assert!(has_app_helper(&app, stable));
        // An app before 0.15 kept it in Contents/MacOS.
        std::fs::remove_file(app.join(APP_HELPER_DAEMON)).unwrap();
        std::fs::write(app.join(APP_HELPER_DAEMON_BEFORE_0_15), "").unwrap();
        assert!(has_app_helper(&app, stable));
        let launcher = app_helper_launcher(&app);
        assert_eq!(launcher, app.join(APP_EXECUTABLE));
        assert!(is_app_helper_launcher(&launcher));
        assert!(!is_app_helper_launcher(Path::new(
            "/usr/local/bin/CuaSpacesMac"
        )));
        assert!(!is_app_helper_launcher(Path::new(
            "/Users/ada/.cua/host/bin/cua-spacesd"
        )));
        assert_eq!(
            helper_spec_path_for(stable, Path::new("/Users/ada")),
            Path::new("/Users/ada/.cua/helper/service.json")
        );
    }

    #[test]
    fn the_app_helper_daemon_is_outside_contents_macos() {
        // Any executable in Contents/MacOS is the app to LaunchServices once
        // it starts AppKit; the daemon there took over the app's launch.
        assert!(APP_HELPER_DAEMON.starts_with("Contents/Helpers/"));
        assert!(!APP_HELPER_DAEMON.starts_with("Contents/MacOS/"));
    }

    /// A Cua Spaces app of `channel` with the helper, in `parent`.
    fn fake_app(parent: &Path, channel: CuaChannel) -> PathBuf {
        let app = parent.join(format!("{}.app", channel.app_name()));
        for f in [
            app_helper_plist(channel).as_str(),
            APP_HELPER_DAEMON,
            APP_EXECUTABLE,
        ] {
            std::fs::create_dir_all(app.join(f).parent().unwrap()).unwrap();
            std::fs::write(app.join(f), "").unwrap();
        }
        app
    }

    #[test]
    fn stable_keeps_its_helper_names() {
        let stable = CuaChannel::Stable;
        assert_eq!(stable.helper_label(), "com.trycua.spaces.helper");
        assert_eq!(
            app_helper_plist(stable),
            "Contents/Library/LaunchAgents/com.trycua.spaces.helper.plist"
        );
        assert_eq!(
            helper_spec_path_for(stable, Path::new("/Users/ada")),
            Path::new("/Users/ada/.cua/helper/service.json")
        );
        assert_eq!(stable.host_label(), "com.trycua.spacesd.host");
        let user = Some(std::ffi::OsStr::new("/Users/ada"));
        assert_eq!(
            launchd_label_for(stable, None, user),
            "com.trycua.spacesd.host"
        );
        assert_eq!(
            launchd_label_for(stable, Some(std::ffi::OsStr::new("/Users/ada/.cua")), user),
            "com.trycua.spacesd.host"
        );
        let helper = AppHelper::for_channel(
            stable,
            PathBuf::from("/Applications/Cua Spaces.app"),
            Path::new("/Users/ada"),
        );
        assert_eq!(
            helper.target(),
            format!("gui/{}/com.trycua.spaces.helper", helper.uid)
        );
        assert_eq!(
            helper.spec_path,
            Path::new("/Users/ada/.cua/helper/service.json")
        );
    }

    #[test]
    fn local_has_its_own_helper_names() {
        let local = CuaChannel::Local;
        assert_eq!(local.helper_label(), "com.trycua.spaces.local.helper");
        assert_eq!(
            app_helper_plist(local),
            "Contents/Library/LaunchAgents/com.trycua.spaces.local.helper.plist"
        );
        assert_eq!(
            helper_spec_path_for(local, Path::new("/Users/ada")),
            Path::new("/Users/ada/.cua-local/helper/service.json")
        );
        // The plain runner: Local's own home adds no suffix; another home
        // still gets one, so two Local test homes stay apart.
        let user = Some(std::ffi::OsStr::new("/Users/ada"));
        assert_eq!(
            launchd_label_for(local, None, user),
            "com.trycua.spacesd.host.local"
        );
        assert_eq!(
            launchd_label_for(
                local,
                Some(std::ffi::OsStr::new("/Users/ada/.cua-local")),
                user
            ),
            "com.trycua.spacesd.host.local"
        );
        let other = launchd_label_for(local, Some(std::ffi::OsStr::new("/tmp/h")), user);
        assert!(
            other.starts_with("com.trycua.spacesd.host.local-"),
            "{other}"
        );
        // Stable's home is not Local's: it is a separate home to Local.
        assert!(
            launchd_label_for(local, Some(std::ffi::OsStr::new("/Users/ada/.cua")), user)
                .starts_with("com.trycua.spacesd.host.local-")
        );
        let helper = AppHelper::for_channel(
            local,
            PathBuf::from("/Users/ada/Applications/Cua Spaces Local.app"),
            Path::new("/Users/ada"),
        );
        assert_eq!(
            helper.target(),
            format!("gui/{}/com.trycua.spaces.local.helper", helper.uid)
        );
        assert_eq!(
            helper.spec_path,
            Path::new("/Users/ada/.cua-local/helper/service.json")
        );
        // Nothing of Local's is Stable's.
        for (l, s) in [
            (local.helper_label(), CuaChannel::Stable.helper_label()),
            (local.host_label(), CuaChannel::Stable.host_label()),
        ] {
            assert_ne!(l, s);
        }
        assert_ne!(
            helper_spec_path_for(local, Path::new("/Users/ada")),
            helper_spec_path_for(CuaChannel::Stable, Path::new("/Users/ada"))
        );
    }

    #[test]
    fn an_app_of_the_other_channel_is_never_the_helper() {
        let dir = tempfile::tempdir().unwrap();
        let stable_app = fake_app(dir.path(), CuaChannel::Stable);
        let local_app = fake_app(dir.path(), CuaChannel::Local);
        assert_ne!(stable_app, local_app);

        // Each app is the helper of its own channel only.
        assert!(has_app_helper(&stable_app, CuaChannel::Stable));
        assert!(has_app_helper(&local_app, CuaChannel::Local));
        assert!(!has_app_helper(&stable_app, CuaChannel::Local));
        assert!(!has_app_helper(&local_app, CuaChannel::Stable));

        // Both installed: each channel finds its own, whatever the order.
        let both = vec![stable_app.clone(), local_app.clone()];
        let both_rev = vec![local_app.clone(), stable_app.clone()];
        for found in [both, both_rev] {
            assert_eq!(
                pick_app_helper(CuaChannel::Stable, None, found.clone()),
                Some(stable_app.clone())
            );
            assert_eq!(
                pick_app_helper(CuaChannel::Local, None, found),
                Some(local_app.clone())
            );
        }
        // Only the other channel's app installed: no helper.
        assert_eq!(
            pick_app_helper(CuaChannel::Local, None, vec![stable_app.clone()]),
            None
        );
        assert_eq!(
            pick_app_helper(CuaChannel::Stable, None, vec![local_app.clone()]),
            None
        );

        // `CUA_SPACES_APP` cannot point a channel at the other one's app.
        let spaces_app = |p: &Path| Some(p.as_os_str().to_owned());
        assert_eq!(
            pick_app_helper(
                CuaChannel::Local,
                spaces_app(&stable_app).as_deref(),
                vec![]
            ),
            None
        );
        assert_eq!(
            pick_app_helper(
                CuaChannel::Stable,
                spaces_app(&local_app).as_deref(),
                vec![]
            ),
            None
        );
        assert_eq!(
            pick_app_helper(CuaChannel::Local, spaces_app(&local_app).as_deref(), vec![]),
            Some(local_app.clone())
        );
        // `none` and empty still mean no app, whatever is installed.
        for off in ["none", ""] {
            assert_eq!(
                pick_app_helper(
                    CuaChannel::Stable,
                    Some(std::ffi::OsStr::new(off)),
                    vec![stable_app.clone()]
                ),
                None
            );
        }
    }

    #[test]
    fn each_channel_looks_only_for_its_own_app() {
        let home = Some(std::ffi::OsStr::new("/Users/ada"));
        let names = |channel| -> Vec<String> {
            app_helper_candidates(channel, None, home)
                .iter()
                .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
                .collect()
        };
        assert!(
            names(CuaChannel::Stable)
                .iter()
                .all(|n| n == "Cua Spaces.app")
        );
        assert!(
            names(CuaChannel::Local)
                .iter()
                .all(|n| n == "Cua Spaces Local.app")
        );
        assert_eq!(
            app_helper_candidates(CuaChannel::Stable, None, home)[0],
            Path::new("/Applications/Cua Spaces.app")
        );
        // The app this process runs from comes first.
        let exe = Path::new("/Users/ada/Applications/Cua Spaces Local.app/Contents/MacOS/cua");
        let from = app_containing(exe);
        assert_eq!(
            from.as_deref(),
            Some(Path::new("/Users/ada/Applications/Cua Spaces Local.app"))
        );
        assert_eq!(
            app_helper_candidates(CuaChannel::Local, from.clone(), home)[0],
            from.unwrap()
        );
        assert_eq!(app_containing(Path::new("/usr/local/bin/cua")), None);
    }

    #[test]
    fn a_helper_registration_says_what_to_do_in_words() {
        let reg = |status: &str, error: Option<&str>| HelperRegistration {
            status: status.into(),
            error: error.map(Into::into),
        };
        assert!(helper_registered(&reg("enabled", None), "Cua Spaces").is_ok());
        let e = helper_registered(&reg("requires-approval", None), "Cua Spaces")
            .unwrap_err()
            .to_string();
        assert!(e.contains("Login Items"), "{e}");
        let e = helper_registered(&reg("not-found", Some("Invalid argument")), "Cua Spaces")
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("Cua Spaces") && e.contains("Invalid argument"),
            "{e}"
        );
        // The JSON CuaSpacesMac --service-helper prints.
        let r: HelperRegistration = serde_json::from_str(
            r#"{"error":"Operation not permitted","status":"not-registered"}"#,
        )
        .unwrap();
        assert_eq!(r.status, "not-registered");
    }

    #[test]
    fn without_the_app_the_helper_runner_reports_and_refuses_in_words() {
        let m = MissingAppHelper;
        assert!(!m.state().installed && !m.state().running);
        assert_eq!(m.state().kind, "app-helper");
        assert!(
            m.start()
                .unwrap_err()
                .to_string()
                .contains("--runner launchd")
        );
    }

    #[cfg(any(unix, windows))]
    struct OwnedDriver(std::process::Child);

    #[cfg(any(unix, windows))]
    impl Drop for OwnedDriver {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(any(unix, windows))]
    fn driver_fixture(root: &Path) -> (ProcessRunner, ServiceSpec) {
        let runner = ProcessRunner {
            dir: root.join("host"),
        };
        let spec = ServiceSpec {
            program: root.join("uninvoked-driver"),
            args: vec![],
            env: vec![],
            log_path: root.join("host/driver.log"),
            working_dir: root.into(),
        };
        runner.install(&spec).unwrap();
        (runner, spec)
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a_live_persisted_driver_pid_never_authorizes_stop_restart_or_uninstall() {
        let root = tempfile::tempdir().unwrap();
        let (runner, spec) = driver_fixture(root.path());
        #[cfg(unix)]
        let mut command = {
            use std::os::unix::process::CommandExt;
            let mut command = Command::new("sleep");
            command.arg("300").process_group(0);
            command
        };
        #[cfg(windows)]
        let mut command = {
            let mut command = Command::new("powershell.exe");
            command.args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 300",
            ]);
            command
        };
        let mut child = OwnedDriver(command.spawn().unwrap());
        std::fs::write(runner.pid_path(), child.0.id().to_string()).unwrap();
        let before = std::fs::read(runner.spec_path()).unwrap();
        let pid_before = std::fs::read(runner.pid_path()).unwrap();
        for result in [
            runner.stop(),
            runner.start(),
            runner.install(&spec),
            runner.uninstall(),
        ] {
            assert!(result.unwrap_err().to_string().contains("unconfirmed"));
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "foreign Child survives"
            );
            assert_eq!(std::fs::read(runner.spec_path()).unwrap(), before);
            assert_eq!(std::fs::read(runner.pid_path()).unwrap(), pid_before);
        }
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn host_setup_preserves_files_before_an_unconfirmed_process_is_reconfigured() {
        let root = tempfile::tempdir().unwrap();
        let (runner, _) = driver_fixture(root.path());
        std::fs::write(runner.pending_path(), b"unconfirmed launch").unwrap();
        let before = std::fs::read(runner.spec_path()).unwrap();
        let host = crate::Host::new(root.path()).with_service_manager(std::sync::Arc::new(
            ProcessRunner {
                dir: runner.dir.clone(),
            },
        ));
        let options = crate::SetupOptions::direct("127.0.0.1:0".parse().unwrap());
        let error = host
            .setup(options, &crate::StaticToken("unused".into()))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("unconfirmed"));
        assert_eq!(std::fs::read(runner.spec_path()).unwrap(), before);
        assert_eq!(
            std::fs::read(runner.pending_path()).unwrap(),
            b"unconfirmed launch"
        );
        assert!(!host.paths().config().exists());
        assert!(!host.paths().env_token().exists());
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a_failed_spawn_clears_pending_state_but_an_uncertain_launch_preserves_it() {
        let root = tempfile::tempdir().unwrap();
        let (runner, _) = driver_fixture(root.path());
        assert!(runner.start().is_err(), "fixture executable does not exist");
        assert!(!runner.pending_path().exists());
        assert!(!runner.pid_path().exists());
        std::fs::write(runner.pending_path(), b"uncertain spawn").unwrap();
        for result in [runner.stop(), runner.start(), runner.uninstall()] {
            assert!(result.unwrap_err().to_string().contains("unconfirmed"));
            assert_eq!(
                std::fs::read(runner.pending_path()).unwrap(),
                b"uncertain spawn"
            );
            assert!(runner.spec_path().exists());
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn an_exited_driver_record_can_be_cleared_but_an_unknown_record_is_preserved() {
        let root = tempfile::tempdir().unwrap();
        let (runner, _) = driver_fixture(root.path());
        #[cfg(unix)]
        let mut child = Command::new("true").spawn().unwrap();
        #[cfg(windows)]
        let mut child = Command::new("cmd").args(["/C", "exit 0"]).spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        std::fs::write(runner.pid_path(), pid.to_string()).unwrap();
        runner.stop().unwrap();
        assert!(!runner.pid_path().exists());
        std::fs::write(runner.pid_path(), b"unknown").unwrap();
        assert!(runner.uninstall().is_err());
        assert_eq!(std::fs::read(runner.pid_path()).unwrap(), b"unknown");
        assert!(runner.spec_path().exists());
        std::fs::write(runner.pid_path(), pid.to_string()).unwrap();
        runner.uninstall().unwrap();
        assert!(!runner.spec_path().exists());
    }
}

#[cfg(test)]
mod instance_tests {
    use super::suffix_for;
    use cua_home::channel::CuaChannel::{Local, Stable};
    use std::ffi::OsStr;

    #[test]
    fn a_separate_cua_home_gets_its_own_service_names() {
        let user = Some(OsStr::new("/home/ada"));
        assert_eq!(suffix_for(Stable, None, user), "");
        assert_eq!(suffix_for(Stable, Some(OsStr::new("")), user), "");
        assert_eq!(
            suffix_for(Stable, Some(OsStr::new("/home/ada/.cua")), user),
            ""
        );
        let a = suffix_for(Stable, Some(OsStr::new("/home/ada/fb/home")), user);
        let b = suffix_for(Stable, Some(OsStr::new("/home/ada/other")), user);
        assert_eq!(a.len(), 9);
        assert!(a.starts_with('-'));
        assert_ne!(a, b);
        assert_eq!(
            a,
            suffix_for(Stable, Some(OsStr::new("/home/ada/fb/home")), user)
        );
    }

    #[test]
    fn a_channel_own_home_is_not_a_separate_home() {
        let user = Some(OsStr::new("/home/ada"));
        assert_eq!(
            suffix_for(Local, Some(OsStr::new("/home/ada/.cua-local")), user),
            ""
        );
        // Each channel's home is a separate home to the other.
        assert_eq!(
            suffix_for(Local, Some(OsStr::new("/home/ada/.cua")), user).len(),
            9
        );
        assert_eq!(
            suffix_for(Stable, Some(OsStr::new("/home/ada/.cua-local")), user).len(),
            9
        );
    }
}
