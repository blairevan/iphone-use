//! Remote access from any network: Tailscale and Cloudflare Tunnel.
//!
//! Helpers are opt-in transports for the HTTPS endpoint already approved by
//! `remote enable`. The local `<state>/remote.json` profile is the authority;
//! helper settings under `<state>/remote/remote.json` cannot grant access.
//! Tailscale serves HTTPS only. Cloudflare requires a named tunnel with the
//! exact approved public URL; quick public tunnels are never substituted.
//! A password remains mandatory, and the daemon's existing authentication,
//! trusted proxy and revocation rules still apply to every forwarded request.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{bail, ensure, Context};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// How often the supervisor rereads the config and checks its children.
const TICK: Duration = Duration::from_secs(2);
/// A helper that died is restarted after this, doubling up to the cap.
const RESTART_BASE: Duration = Duration::from_secs(2);
const RESTART_MAX: Duration = Duration::from_secs(60);
/// The tailnet helper rewrites its status at least every 5 s; older than this
/// and the status no longer describes a live process.
const STATUS_STALE: Duration = Duration::from_secs(20);
/// Helper logs are cut back to nothing when they pass this at a (re)start.
const LOG_CAP_BYTES: u64 = 4 * 1024 * 1024;

pub const TAILNET_BIN: &str = "iphone-use-tailnet";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteConfig {
    pub tailscale: TailscaleConfig,
    pub cloudflare: CloudflareConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TailscaleConfig {
    pub enabled: bool,
    /// The tailnet device name; empty means [`default_hostname`].
    pub hostname: String,
    /// Admit every member of the tailnet, not only the node's owner.
    pub allow_tailnet_members: bool,
    /// Another control server, such as Headscale.
    pub control_url: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CloudflareConfig {
    pub enabled: bool,
    /// A file holding the named tunnel's token; required before activation.
    pub token_file: Option<PathBuf>,
    /// The named tunnel's public URL (as set up in the Cloudflare dashboard).
    pub public_url: Option<String>,
}

impl CloudflareConfig {
    pub fn mode(&self) -> &'static str {
        if self.token_file.is_some() {
            "named"
        } else {
            "quick"
        }
    }
}

pub fn dir(state_dir: &Path) -> PathBuf {
    state_dir.join("remote")
}
fn config_path(state_dir: &Path) -> PathBuf {
    dir(state_dir).join("remote.json")
}
fn tailnet_state_dir(state_dir: &Path) -> PathBuf {
    dir(state_dir).join("tailscale")
}
fn tailnet_status_path(state_dir: &Path) -> PathBuf {
    dir(state_dir).join("tailscale-status.json")
}
fn cloudflare_status_path(state_dir: &Path) -> PathBuf {
    dir(state_dir).join("cloudflare-status.json")
}
/// A one-time Tailscale auth key handed to the helper on its first start.
pub fn tailnet_auth_key_path(state_dir: &Path) -> PathBuf {
    dir(state_dir).join("tailscale-authkey")
}
/// Where `iphone-use remote cloudflare on --token-file` keeps its copy.
pub fn cloudflare_token_path(state_dir: &Path) -> PathBuf {
    dir(state_dir).join("cloudflare-token")
}
/// Asking the running helper for a fresh sign-in link.
fn tailnet_login_request_path(state_dir: &Path) -> PathBuf {
    dir(state_dir).join("tailscale-login-request")
}

pub fn load(state_dir: &Path) -> RemoteConfig {
    std::fs::read(config_path(state_dir))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

pub fn save(state_dir: &Path, cfg: &RemoteConfig) -> std::io::Result<()> {
    let path = config_path(state_dir);
    let mut bytes = serde_json::to_vec_pretty(cfg).map_err(std::io::Error::other)?;
    bytes.push(b'\n');
    write_private(&path, &bytes)
}

/// Write `bytes` to `path` (mode 0600) by rename, creating the directory.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    crate::secure_store::write(path, bytes).map_err(std::io::Error::other)
}

/// `iphone-use` for the default phone, `iphone-use-<instance>` otherwise.
pub fn default_hostname(instance: &str) -> String {
    if instance.is_empty() || instance == crate::instance::DEFAULT_NAME {
        "iphone-use".to_string()
    } else {
        format!("iphone-use-{instance}")
    }
}

/// One DNS label: 1–63 ASCII letters, digits or hyphens, no hyphen at
/// either end.
pub fn valid_hostname(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// A public URL a user typed: `https://host[/path]`, no query or fragment.
pub fn normalize_public_url(raw: &str) -> Option<String> {
    crate::remote_access::https_url(raw)
        .ok()
        .map(|url| url.as_str().trim_end_matches('/').to_string())
}

/// Load the explicit HTTPS authorization; helper config never grants consent.
pub fn authorized_public_url(state_dir: &Path) -> Result<String, String> {
    let bytes = crate::secure_store::read(&state_dir.join("remote.json"), 16 * 1024)
        .map_err(|_| "enable and verify this instance's HTTPS entry point with `iphone-use remote enable` first")?;
    let profile: crate::remote_access::Profile =
        serde_json::from_slice(&bytes).map_err(|_| "invalid explicit remote authorization")?;
    crate::remote_access::validate(&profile).map_err(|e| e.to_string())?;
    if !profile.enabled {
        return Err("remote access is explicitly disabled".into());
    }
    let url = profile
        .public_url
        .ok_or("remote authorization has no HTTPS entry point")?;
    normalize_public_url(&url).ok_or_else(|| "invalid approved HTTPS entry point".into())
}

/// Require a helper address to be exactly the existing operator-approved URL.
pub fn require_authorized_url(state_dir: &Path, url: &str) -> Result<(), String> {
    let approved = authorized_public_url(state_dir)?;
    let requested = normalize_public_url(url).ok_or("transport URL must be explicit HTTPS")?;
    if approved != requested {
        return Err("transport URL differs from the approved HTTPS entry point; use `iphone-use remote enable` to authorize and verify it first".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

/// What `iphone-use-tailnet` writes to its status file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TailnetStatus {
    pub pid: Option<u32>,
    pub state: String,
    pub backend_state: Option<String>,
    pub login_url: Option<String>,
    pub dns_name: Option<String>,
    pub tailnet_ips: Vec<String>,
    pub https: bool,
    pub https_pending: bool,
    pub magic_dns: bool,
    pub owner: Option<String>,
    pub hint: Option<String>,
    pub error: Option<String>,
}

/// What the supervisor records about `cloudflared`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CloudflareStatus {
    pub pid: Option<u32>,
    pub state: String,
    pub url: Option<String>,
    pub connections: u32,
    pub error: Option<String>,
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<(T, SystemTime)> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let bytes = std::fs::read(path).ok()?;
    Some((serde_json::from_slice(&bytes).ok()?, modified))
}

fn fresh(modified: SystemTime) -> bool {
    modified
        .elapsed()
        .map(|age| age < STATUS_STALE)
        .unwrap_or(true)
}

/// The daemon's view of remote access, for `/agent/status` and the CLI.
pub fn status(state_dir: &Path, password_set: bool, port: u16) -> Value {
    let cfg = load(state_dir);
    let mut st = json!({
        "tailscale": tailscale_status(state_dir, &cfg.tailscale, password_set, port),
        "cloudflare": cloudflare_status(state_dir, &cfg.cloudflare, password_set),
    });
    for (name, enabled) in [
        ("tailscale", cfg.tailscale.enabled),
        ("cloudflare", cfg.cloudflare.enabled),
    ] {
        if enabled && password_set {
            let policy = authorized_public_url(state_dir).and_then(|_| {
                if name == "cloudflare" {
                    if cfg.cloudflare.token_file.is_none() {
                        return Err(
                            "quick public tunnels are disabled; configure a named tunnel".into(),
                        );
                    }
                    require_authorized_url(
                        state_dir,
                        cfg.cloudflare
                            .public_url
                            .as_deref()
                            .ok_or("named tunnel needs the approved HTTPS URL")?,
                    )?;
                }
                if let Some(url) = st[name]["url"].as_str() {
                    require_authorized_url(state_dir, url)?;
                }
                Ok(())
            });
            if let Err(error) = policy {
                st[name] = json!({"enabled": true, "state": "error", "error": "https_authorization_required", "hint": error});
            }
        }
    }
    st
}

/// Why remote access stays off without a password; the same words wherever a
/// path to this daemon from outside the LAN is refused (status, the relay).
pub const REQUIRES_PASSWORD: &str =
    "remote access needs a password: re-run install.sh, or set IPHONE_USE_PASSWORD, then turn it on again";

pub(crate) fn requires_password() -> Value {
    json!(REQUIRES_PASSWORD)
}

/// May the cloud relay (`IPHONE_USE_RELAY_URL`, or the `relay.json` a Mac
/// drops for the phone-hosted daemon) be dialled? Only a daemon with a
/// password: the relay makes every route reachable from the internet, and an
/// open daemon's routes are open.
pub fn relay_allowed(password_set: bool, url: Option<&str>) -> bool {
    password_set && url.is_some_and(|url| crate::remote_access::https_url(url).is_ok())
}

fn tailscale_status(
    state_dir: &Path,
    cfg: &TailscaleConfig,
    password_set: bool,
    port: u16,
) -> Value {
    if !cfg.enabled {
        return json!({"enabled": false, "state": "off"});
    }
    if !password_set {
        return json!({"enabled": true, "state": "error", "error": "password_required", "hint": requires_password()});
    }
    let Some((st, modified)) = read_json::<TailnetStatus>(&tailnet_status_path(state_dir)) else {
        return json!({"enabled": true, "state": "starting"});
    };
    let state = if fresh(modified) || st.state == "stopped" {
        st.state.clone()
    } else {
        "stale".to_string()
    };
    let (url, plain_url) = tailnet_urls(&st, port);
    json!({
        "enabled": true,
        "state": state,
        "hostname": cfg.hostname,
        "dns_name": st.dns_name,
        "url": if state == "running" { url } else { None },
        "plain_url": if state == "running" { plain_url } else { None },
        "login_url": if state == "needs_login" { st.login_url.clone() } else { None },
        "https": st.https,
        "https_pending": st.https_pending,
        "magic_dns": st.magic_dns,
        "owner": st.owner,
        "allow_tailnet_members": cfg.allow_tailnet_members,
        "hint": st.hint,
        "error": st.error,
    })
}

/// The HTTPS URL (MagicDNS name, when the tailnet issues certificates) and
/// the plain one on the tailnet IPv4 address and the daemon's port.
fn tailnet_urls(st: &TailnetStatus, _port: u16) -> (Option<String>, Option<String>) {
    let https = st
        .dns_name
        .as_deref()
        .filter(|_| st.https)
        .and_then(|name| normalize_public_url(&format!("https://{}", name.trim_end_matches('.'))));
    (https, None)
}

fn cloudflare_status(state_dir: &Path, cfg: &CloudflareConfig, password_set: bool) -> Value {
    if !cfg.enabled {
        return json!({"enabled": false, "state": "off"});
    }
    if !password_set {
        return json!({"enabled": true, "mode": cfg.mode(), "state": "error", "error": "password_required", "hint": requires_password()});
    }
    let st = read_json::<CloudflareStatus>(&cloudflare_status_path(state_dir))
        .map(|(st, _)| st)
        .unwrap_or_else(|| CloudflareStatus {
            state: "starting".into(),
            ..Default::default()
        });
    let url = match cfg.mode() {
        "named" => cfg.public_url.clone(),
        _ => st.url.clone(),
    };
    let running = st.state == "running";
    json!({
        "enabled": true,
        "mode": cfg.mode(),
        "state": st.state,
        "url": if running { url } else { None },
        "connections": st.connections,
        // Quick tunnels hold a streamed response until it ends, so the live
        // H.264/MJPEG view never arrives there; clients poll stills instead.
        "streams_buffered": cfg.mode() == "quick",
        "error": st.error,
        "hint": if cfg.mode() == "named" && cfg.public_url.is_none() {
            Some("set the tunnel's public hostname with: iphone-use remote cloudflare on --token-file FILE --url https://phone.example.com")
        } else { None },
    })
}

/// The URLs a phone or browser elsewhere can use right now, best first:
/// Tailscale HTTPS, a named Cloudflare tunnel, a quick tunnel, plain tailnet.
pub fn public_urls(state_dir: &Path, password_set: bool, port: u16) -> Vec<String> {
    let st = status(state_dir, password_set, port);
    let mut urls = Vec::new();
    let ts = &st["tailscale"];
    let cf = &st["cloudflare"];
    if let Some(url) = ts["url"].as_str() {
        urls.push(url.to_string());
    }
    if let Some(url) = cf["url"].as_str() {
        if cf["mode"] == "named" {
            urls.insert(urls.len().min(1), url.to_string());
        } else {
            urls.push(url.to_string());
        }
    }
    if let Some(url) = ts["plain_url"].as_str() {
        urls.push(url.to_string());
    }
    urls.dedup();
    urls
}

// ---------------------------------------------------------------------------
// Supervisor
// ---------------------------------------------------------------------------

/// Where the helpers are and what they connect to.
#[derive(Clone)]
pub struct SupervisorInputs {
    pub state_dir: PathBuf,
    pub instance: String,
    /// The daemon as the helpers reach it, e.g. `http://127.0.0.1:44321`.
    pub upstream: String,
    pub port: u16,
    pub password_set: bool,
}

/// Keep the configured helpers running for the life of the daemon.
pub fn spawn_supervisor(inputs: SupervisorInputs) {
    let _ = std::thread::Builder::new()
        .name("remote-supervisor".into())
        .spawn(move || {
            let mut tailnet = Helper::new("tailnet");
            let mut cloudflare = Helper::new("cloudflared");
            let cf_status = Arc::new(Mutex::new(CloudflareStatus::default()));
            if let Err(error) = reap_orphans(&inputs.state_dir) {
                tracing::warn!(%error, "remote helper cleanup is unverified; supervisor remains stopped");
                return;
            }
            loop {
                let cfg = load(&inputs.state_dir);
                let allowed =
                    inputs.password_set && authorized_public_url(&inputs.state_dir).is_ok();
                let ts_want = (cfg.tailscale.enabled && allowed)
                    .then(|| tailnet_command(&inputs, &cfg.tailscale));
                tailnet.reconcile(&inputs.state_dir, ts_want, None, |_| {});
                if tailnet.child.is_some() {
                    forward_login_request(&inputs.state_dir, &tailnet);
                }

                let cf_want = (cfg.cloudflare.enabled && allowed)
                    .then(|| cloudflared_command(&inputs, &cfg.cloudflare));
                cloudflare.reconcile(
                    &inputs.state_dir,
                    cf_want,
                    Some(cloudflared_line_hook(
                        cf_status.clone(),
                        inputs.state_dir.clone(),
                    )),
                    // Before its log reader starts, so no line of the new
                    // process is applied to the old one's status.
                    |pid| {
                        let mut st = cf_status.lock().unwrap();
                        *st = CloudflareStatus {
                            pid: Some(pid),
                            state: "starting".into(),
                            ..Default::default()
                        };
                        write_cloudflare_status(&inputs.state_dir, &st);
                    },
                );
                if !cfg.cloudflare.enabled || !allowed {
                    let _ = std::fs::remove_file(cloudflare_status_path(&inputs.state_dir));
                } else if let Some(error) = cloudflare.last_error.take() {
                    let mut st = cf_status.lock().unwrap();
                    st.state = "error".into();
                    st.error = Some(error);
                    write_cloudflare_status(&inputs.state_dir, &st);
                } else if cloudflare.child.is_none() {
                    // cloudflared exited and waits for its restart: its URL no
                    // longer answers (a quick tunnel gets a new one).
                    let mut st = cf_status.lock().unwrap();
                    if mark_cloudflared_down(&mut st) {
                        write_cloudflare_status(&inputs.state_dir, &st);
                    }
                }
                std::thread::sleep(TICK);
            }
        });
}

/// A helper the supervisor runs: the command it was started with, so a
/// config change restarts it, and the restart backoff.
struct Helper {
    name: &'static str,
    child: Option<Child>,
    running: Option<Vec<String>>,
    next_start: Instant,
    backoff: Duration,
    last_error: Option<String>,
}

impl Helper {
    fn new(name: &'static str) -> Helper {
        Helper {
            name,
            child: None,
            running: None,
            next_start: Instant::now(),
            backoff: RESTART_BASE,
            last_error: None,
        }
    }

    /// Bring the helper in line with `want`. Returns true when it started.
    fn reconcile(
        &mut self,
        state_dir: &Path,
        want: Option<Result<Vec<String>, String>>,
        on_line: Option<LineHook>,
        on_spawn: impl FnOnce(u32),
    ) -> bool {
        // Notice an exit first.
        if let Some(child) = self.child.as_mut() {
            if let Ok(Some(exit)) = child.try_wait() {
                tracing::warn!("remote access: {} exited ({exit})", self.name);
                self.child = None;
                self.running = None;
                self.next_start = Instant::now() + self.backoff;
                self.backoff = (self.backoff * 2).min(RESTART_MAX);
                let _ = std::fs::remove_file(pid_path(state_dir, self.name));
            }
        }
        let want = match want {
            None => {
                self.stop(state_dir);
                return false;
            }
            Some(Err(error)) => {
                self.stop(state_dir);
                if self.last_error.as_deref() != Some(&error) {
                    tracing::warn!("remote access: {}: {error}", self.name);
                }
                self.last_error = Some(error);
                return false;
            }
            Some(Ok(argv)) => argv,
        };
        if self.running.as_ref() == Some(&want) {
            // Healthy for a while: forget earlier crashes.
            if self.child.is_some() && Instant::now() > self.next_start + RESTART_MAX {
                self.backoff = RESTART_BASE;
            }
            return false;
        }
        self.stop(state_dir);
        if Instant::now() < self.next_start {
            return false;
        }
        let log = dir(state_dir).join(format!("{}.log", self.name));
        let log_file = match open_log(&log) {
            Ok(file) => file,
            Err(error) => {
                self.last_error = Some(format!("private helper log refused: {error}"));
                tracing::warn!(%error, "remote helper log is unsafe; helper was not started");
                return false;
            }
        };
        let mut cmd = Command::new(&want[0]);
        cmd.args(&want[1..])
            .stdin(Stdio::null())
            .stdout(
                log_file
                    .try_clone()
                    .map(Stdio::from)
                    .unwrap_or(Stdio::null()),
            )
            .stderr(Stdio::piped())
            // Never let the helper find the daemon's secrets in its env.
            .env_remove("IPHONE_USE_PASSWORD")
            .env_remove("IPHONE_USE_AGENT_TOKEN")
            .env_remove("IPHONE_USE_SECRET")
            .env_remove("PHONE_REMOTE_PASSWORD")
            .env_remove("PHONE_REMOTE_AGENT_TOKEN")
            .env_remove("PHONE_REMOTE_SECRET")
            .env_remove("TUNNEL_TOKEN")
            // tsnet uploads its logs to Tailscale unless told not to; keep
            // the daemon's no-telemetry default (docs/privacy.md).
            .env("TS_NO_LOGS_NO_SUPPORT", "true");
        match cmd.spawn() {
            Ok(mut child) => {
                tracing::info!("remote access: started {} (pid {})", self.name, child.id());
                if let Err(error) = write_helper_record(state_dir, self.name, &want, child.id()) {
                    terminate(&mut child);
                    self.last_error = Some(format!("helper process identity was not recorded: {error}"));
                    tracing::warn!(%error, "remote helper identity is unverified; child stopped");
                    return false;
                }
                on_spawn(child.id());
                if let Some(stderr) = child.stderr.take() {
                    let mut log_file = log_file;
                    let mut on_line = on_line;
                    let pid = child.id();
                    let _ = std::thread::Builder::new()
                        .name(format!("{}-log", self.name))
                        .spawn(move || {
                            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                                let _ = writeln!(log_file, "{line}");
                                if let Some(hook) = on_line.as_mut() {
                                    hook(pid, &line);
                                }
                            }
                        });
                }
                self.child = Some(child);
                self.running = Some(want);
                self.last_error = None;
                true
            }
            Err(e) => {
                let error = format!("could not start {}: {e}", want[0]);
                tracing::warn!("remote access: {error}");
                self.last_error = Some(error);
                self.next_start = Instant::now() + self.backoff;
                self.backoff = (self.backoff * 2).min(RESTART_MAX);
                false
            }
        }
    }

    fn stop(&mut self, state_dir: &Path) {
        if let Some(mut child) = self.child.take() {
            tracing::info!("remote access: stopping {}", self.name);
            terminate(&mut child);
            let _ = std::fs::remove_file(pid_path(state_dir, self.name));
        }
        self.running = None;
    }
}

/// SIGTERM, then SIGKILL after 5 s.
fn terminate(child: &mut Child) {
    // SAFETY: signalling our own child by pid.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn pid_path(state_dir: &Path, name: &str) -> PathBuf {
    dir(state_dir).join(format!("{name}.pid"))
}

/// Complete OS identity of a helper; argv is an array, never a joined substring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HelperProcess {
    pid: u32,
    uid: u32,
    domain: String,
    started: u64,
    executable: PathBuf,
    argv: Vec<String>,
}

/// A private record binds one exact helper process to this instance's state.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HelperRecord {
    version: u32,
    name: String,
    state: PathBuf,
    process: HelperProcess,
}

/// Inspect process identity before and after collecting its executable/argv.
fn helper_process(pid: u32) -> anyhow::Result<HelperProcess> {
    ensure!(pid > 1 && pid <= i32::MAX as u32, "unsafe helper PID");
    let before = core::owner_process::probe(pid);
    let core::owner_process::Probe::Alive { started, .. } = before else {
        bail!("helper process is gone or cannot be inspected");
    };
    let (uid, executable, argv) = process_details(pid)?;
    ensure!(
        core::owner_process::probe(pid) == before,
        "process changed during inspection"
    );
    Ok(HelperProcess {
        pid,
        uid,
        domain: core::owner_process::domain()
            .context("process namespace unavailable")?
            .into(),
        started,
        executable,
        argv,
    })
}

/// Read the kernel's executable and NUL-separated argument vector on macOS.
#[cfg(target_os = "macos")]
fn process_details(pid: u32) -> anyhow::Result<(u32, PathBuf, Vec<String>)> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as i32;
    let received = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    ensure!(received == size, "cannot inspect helper UID");
    let mut path = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let count =
        unsafe { libc::proc_pidpath(pid as i32, path.as_mut_ptr().cast(), path.len() as u32) };
    ensure!(
        count > 0 && count as usize <= path.len(),
        "cannot inspect helper executable"
    );
    let raw_path = path[..count as usize]
        .split(|b| *b == 0)
        .next()
        .context("empty executable")?;
    let executable = PathBuf::from(std::str::from_utf8(raw_path)?);
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as i32];
    let mut length = 0usize;
    let status = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    ensure!(
        status == 0 && (4..=1024 * 1024).contains(&length),
        "cannot inspect helper argv size"
    );
    let mut bytes = vec![0u8; length];
    let status = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            bytes.as_mut_ptr().cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    ensure!(
        status == 0 && length <= bytes.len(),
        "cannot inspect helper argv"
    );
    bytes.truncate(length);
    let count = i32::from_ne_bytes(bytes.get(..4).context("missing argc")?.try_into()?);
    ensure!((1..=256).contains(&count), "invalid helper argc");
    let mut cursor = 4
        + bytes[4..]
            .iter()
            .position(|b| *b == 0)
            .context("missing exec terminator")?
        + 1;
    while bytes.get(cursor) == Some(&0) {
        cursor += 1;
    }
    let mut argv = Vec::new();
    for _ in 0..count {
        let rest = bytes.get(cursor..).context("short helper argv")?;
        let end = rest
            .iter()
            .position(|b| *b == 0)
            .context("unterminated helper argument")?;
        argv.push(std::str::from_utf8(&rest[..end])?.to_owned());
        cursor += end + 1;
    }
    Ok((info.pbi_uid, executable, argv))
}

/// Linux exposes the same exact executable and argument vector through procfs.
#[cfg(target_os = "linux")]
fn process_details(pid: u32) -> anyhow::Result<(u32, PathBuf, Vec<String>)> {
    use std::os::unix::fs::MetadataExt;
    let root = PathBuf::from(format!("/proc/{pid}"));
    let uid = std::fs::metadata(&root)?.uid();
    let executable = std::fs::read_link(root.join("exe"))?;
    let bytes = std::fs::read(root.join("cmdline"))?;
    let argv = bytes
        .strip_suffix(&[0])
        .context("unterminated process argv")?
        .split(|b| *b == 0)
        .map(|arg| Ok(std::str::from_utf8(arg)?.to_owned()))
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok((uid, executable, argv))
}

/// Unsupported kernels cannot establish ownership and must never signal a PID.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn process_details(_: u32) -> anyhow::Result<(u32, PathBuf, Vec<String>)> {
    bail!("helper process inspection unsupported")
}

/// Each helper must name its own exact state argument once.
fn helper_state_bound(name: &str, argv: &[String], state: &Path) -> bool {
    let (command, flag, target) = match name {
        "tailnet" => ("serve", "--state-dir", state.join("tailscale")),
        "cloudflared" => ("tunnel", "--config", state.join("cloudflared.yml")),
        _ => return false,
    };
    argv.get(1).is_some_and(|value| value == command)
        && argv.iter().filter(|arg| arg.as_str() == flag).count() == 1
        && argv
            .windows(2)
            .any(|pair| pair[0] == flag && state_argument_matches(Path::new(&pair[1]), &target))
}

/// Resolve only validated parents, allowing the known root-owned system aliases.
fn state_argument_matches(path: &Path, expected: &Path) -> bool {
    if crate::secure_store::no_symlink_components(path).is_err() {
        return false;
    }
    match (
        path.parent().and_then(|p| std::fs::canonicalize(p).ok()),
        path.file_name(),
    ) {
        (Some(parent), Some(name)) => parent.join(name) == expected,
        _ => false,
    }
}

/// Persist a child only after the OS confirms the exact executable and argv.
fn write_helper_record(
    state_dir: &Path,
    name: &str,
    argv: &[String],
    pid: u32,
) -> anyhow::Result<()> {
    let state = std::fs::canonicalize(dir(state_dir))?;
    let executable = std::fs::canonicalize(argv.first().context("helper executable missing")?)?;
    let process = helper_process(pid)?;
    ensure!(
        process.uid == unsafe { libc::geteuid() }
            && process.executable == executable
            && process.argv == argv
            && helper_state_bound(name, argv, &state),
        "spawned helper identity differs"
    );
    let record = HelperRecord {
        version: 1,
        name: name.into(),
        state,
        process,
    };
    crate::secure_store::write(&pid_path(state_dir, name), &serde_json::to_vec(&record)?)
}

/// Open a private regular, single-link file without following any symlink.
fn private_file(path: &Path, write: bool) -> anyhow::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    crate::secure_store::directory(path.parent().context("file parent missing")?)?;
    crate::secure_store::no_symlink_components(path)?;
    let mut options = std::fs::OpenOptions::new();
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    if write {
        options.create(true).append(true).mode(0o600);
    } else {
        options.read(true);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o077 == 0
            && meta.nlink() == 1,
        "file is not private owned single-link regular storage"
    );
    Ok(file)
}

/// Remove a completed record only if no concurrent writer changed its bytes.
fn remove_helper_record(path: &Path, expected: &[u8]) -> anyhow::Result<()> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    private_file(path, false)?
        .take(65537)
        .read_to_end(&mut bytes)?;
    ensure!(bytes == expected, "helper record changed during cleanup");
    std::fs::remove_file(path)?;
    Ok(())
}

/// Prove full ownership, recheck immediately before signalling, then verify exit.
fn reap_helper(state_dir: &Path, name: &str, executable: &Path) -> anyhow::Result<()> {
    use std::io::Read as _;
    let path = pid_path(state_dir, name);
    let mut bytes = Vec::new();
    private_file(&path, false)?
        .take(65537)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65536, "oversized helper record");
    let record: HelperRecord = serde_json::from_slice(&bytes)
        .context("legacy or invalid helper record cannot prove ownership")?;
    let state = std::fs::canonicalize(dir(state_dir))?;
    ensure!(
        record.version == 1
            && record.name == name
            && record.state == state
            && record.process.pid > 1
            && record.process.pid <= i32::MAX as u32
            && record.process.uid == unsafe { libc::geteuid() }
            && core::owner_process::domain() == Some(record.process.domain.as_str())
            && record.process.executable == std::fs::canonicalize(executable)?
            && helper_state_bound(name, &record.process.argv, &state),
        "helper record is not bound to this instance"
    );
    if core::owner_process::probe(record.process.pid) == core::owner_process::Probe::Gone {
        return remove_helper_record(&path, &bytes);
    }
    ensure!(
        helper_process(record.process.pid)? == record.process,
        "helper PID was reused or changed"
    );
    ensure!(
        helper_process(record.process.pid)? == record.process,
        "helper changed before signal"
    );
    let status = unsafe { libc::kill(record.process.pid as i32, libc::SIGTERM) };
    ensure!(status == 0, "could not signal verified helper");
    for _ in 0..50 {
        if core::owner_process::probe(record.process.pid) == core::owner_process::Probe::Gone {
            return remove_helper_record(&path, &bytes);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("verified helper did not exit; record retained")
}

/// Uncertain ownership is an error, never successful orphan cleanup.
fn reap_orphans(state_dir: &Path) -> anyhow::Result<()> {
    for name in ["tailnet", "cloudflared"] {
        let path = pid_path(state_dir, name);
        if !path.try_exists()? && path.symlink_metadata().is_err() {
            continue;
        }
        let binary = match name {
            "tailnet" => tailnet_binary(),
            _ => cloudflared_binary(),
        }
        .context("cannot locate the recorded helper executable")?;
        reap_helper(state_dir, name, &binary)?;
    }
    Ok(())
}

/// Validate before truncating; an unsafe log never receives a single byte.
fn open_log(path: &Path) -> std::io::Result<std::fs::File> {
    let file = private_file(path, true).map_err(std::io::Error::other)?;
    if file.metadata()?.len() > LOG_CAP_BYTES {
        file.set_len(0)?;
    }
    Ok(file)
}

/// The tailnet helper: next to this executable, or `IPHONE_USE_TAILNET_BIN`.
pub fn tailnet_binary() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("IPHONE_USE_TAILNET_BIN") {
        return Some(PathBuf::from(path));
    }
    let exe = std::env::current_exe().ok()?;
    let path = exe.parent()?.join(TAILNET_BIN);
    path.is_file().then_some(path)
}

/// `cloudflared`: `IPHONE_USE_CLOUDFLARED`, then PATH, then Homebrew.
/// launchd gives the daemon a minimal PATH, so the usual install places are
/// checked by name.
pub fn cloudflared_binary() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("IPHONE_USE_CLOUDFLARED") {
        return Some(PathBuf::from(path));
    }
    let mut candidates: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p)
                .map(|d| d.join("cloudflared"))
                .collect()
        })
        .unwrap_or_default();
    for fixed in [
        "/opt/homebrew/bin/cloudflared",
        "/usr/local/bin/cloudflared",
    ] {
        candidates.push(PathBuf::from(fixed));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn tailnet_command(
    inputs: &SupervisorInputs,
    cfg: &TailscaleConfig,
) -> Result<Vec<String>, String> {
    authorized_public_url(&inputs.state_dir)?;
    let bin = tailnet_binary().ok_or_else(|| {
        format!("{TAILNET_BIN} is missing next to iphone-use; reinstall or upgrade iphone-use")
    })?;
    let hostname = if cfg.hostname.is_empty() {
        default_hostname(&inputs.instance)
    } else {
        cfg.hostname.clone()
    };
    let approved = authorized_public_url(&inputs.state_dir)?;
    let approved = reqwest::Url::parse(&approved).map_err(|_| "invalid approved HTTPS URL")?;
    if approved.path() != "/"
        || approved.host_str().and_then(|h| h.split('.').next()) != Some(hostname.as_str())
    {
        return Err("tailnet device name differs from the approved HTTPS endpoint".into());
    }
    let mut argv = vec![
        bin.to_string_lossy().into_owned(),
        "serve".into(),
        "--state-dir".into(),
        tailnet_state_dir(&inputs.state_dir)
            .to_string_lossy()
            .into_owned(),
        "--hostname".into(),
        hostname,
        "--upstream".into(),
        inputs.upstream.clone(),
        "--status-file".into(),
        tailnet_status_path(&inputs.state_dir)
            .to_string_lossy()
            .into_owned(),
        "--https-only".into(),
    ];
    if cfg.allow_tailnet_members {
        argv.push("--allow-tailnet-members".into());
    }
    let key = tailnet_auth_key_path(&inputs.state_dir);
    if key.is_file() {
        argv.push("--auth-key-file".into());
        argv.push(key.to_string_lossy().into_owned());
    }
    if let Some(url) = cfg.control_url.as_deref().filter(|u| !u.is_empty()) {
        argv.push("--control-url".into());
        argv.push(url.to_string());
    }
    Ok(argv)
}

/// `iphone-use remote tailscale login` drops a request file; pass it on as
/// SIGUSR1, which makes the helper ask Tailscale for a new sign-in link.
fn forward_login_request(state_dir: &Path, helper: &Helper) {
    let path = tailnet_login_request_path(state_dir);
    if path.exists() {
        let _ = std::fs::remove_file(&path);
        if let Some(child) = helper.child.as_ref() {
            // SAFETY: signalling our own child by pid.
            unsafe {
                libc::kill(child.id() as libc::pid_t, libc::SIGUSR1);
            }
        }
    }
}

pub fn request_tailnet_login(state_dir: &Path) -> std::io::Result<()> {
    write_private(&tailnet_login_request_path(state_dir), b"1\n")
}

fn cloudflared_command(
    inputs: &SupervisorInputs,
    cfg: &CloudflareConfig,
) -> Result<Vec<String>, String> {
    let token = cfg
        .token_file
        .as_ref()
        .ok_or("quick public tunnels are disabled; configure a named tunnel")?;
    require_authorized_url(
        &inputs.state_dir,
        cfg.public_url
            .as_deref()
            .ok_or("named tunnel needs the approved HTTPS URL")?,
    )?;
    let bin = cloudflared_binary().ok_or_else(|| {
        "cloudflared is not installed; install it with: brew install cloudflared".to_string()
    })?;
    // An empty config of our own: the user's ~/.cloudflared/config.yml may
    // hold ingress rules for another tunnel, and those override `--url`
    // (every request then gets the catch-all 404).
    let empty_config = dir(&inputs.state_dir).join("cloudflared.yml");
    if !empty_config.is_file() {
        write_private(
            &empty_config,
            b"# iphone-use: intentionally empty, see remote.rs\n",
        )
        .map_err(|e| format!("write {}: {e}", empty_config.display()))?;
    }
    let mut argv = vec![
        bin.to_string_lossy().into_owned(),
        "tunnel".into(),
        "--config".into(),
        empty_config.to_string_lossy().into_owned(),
        "--no-autoupdate".into(),
        "--metrics".into(),
        "127.0.0.1:0".into(),
    ];
    argv.extend([
        "run".into(),
        "--token-file".into(),
        token.to_string_lossy().into_owned(),
    ]);
    Ok(argv)
}

/// Called with each stderr line of a helper (and its pid).
type LineHook = Box<dyn FnMut(u32, &str) + Send>;

/// Follow cloudflared's log for the quick-tunnel URL and its connections.
fn cloudflared_line_hook(status: Arc<Mutex<CloudflareStatus>>, state_dir: PathBuf) -> LineHook {
    Box::new(move |pid, line| {
        let mut st = status.lock().unwrap();
        if st.pid != Some(pid) {
            return; // an older cloudflared still flushing its last lines
        }
        if apply_cloudflared_line(&mut st, line) {
            write_cloudflare_status(&state_dir, &st);
        }
    })
}

/// cloudflared is not running: nothing answers at its URL. True when this
/// changed `st`.
fn mark_cloudflared_down(st: &mut CloudflareStatus) -> bool {
    if st.state == "running" || st.url.is_some() || st.connections > 0 {
        st.state = "starting".into();
        st.url = None;
        st.connections = 0;
        st.pid = None;
        return true;
    }
    false
}

/// Update `st` from one cloudflared log line; true when it changed.
pub fn apply_cloudflared_line(st: &mut CloudflareStatus, line: &str) -> bool {
    let before = st.clone();
    if let Some(url) = quick_tunnel_url(line) {
        st.url = Some(url);
    }
    if line.contains("Registered tunnel connection") {
        st.connections += 1;
        st.state = "running".into();
        st.error = None;
    } else if line.contains("Unregistered tunnel connection")
        || line.contains("Connection terminated")
    {
        st.connections = st.connections.saturating_sub(1);
        if st.connections == 0 {
            st.state = "starting".into();
        }
    } else if line.contains(" ERR ") && st.state != "running" {
        let message = line.split(" ERR ").nth(1).unwrap_or(line).trim();
        st.error = Some(message.chars().take(300).collect());
    }
    *st != before
}

fn quick_tunnel_url(line: &str) -> Option<String> {
    let start = line.find("https://")?;
    let rest = &line[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c == '|' || c == '"')
        .unwrap_or(rest.len());
    let url = &rest[..end];
    url.ends_with(".trycloudflare.com").then(|| url.to_string())
}

fn write_cloudflare_status(state_dir: &Path, st: &CloudflareStatus) {
    if let Ok(bytes) = serde_json::to_vec(st) {
        let _ = write_private(&cloudflare_status_path(state_dir), &bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_relay_needs_a_password_and_an_address() {
        assert!(relay_allowed(true, Some("https://relay.example")));
        assert!(
            !relay_allowed(false, Some("https://relay.example")),
            "no password: open routes stay on the LAN"
        );
        assert!(!relay_allowed(true, None));
        assert!(!relay_allowed(true, Some("")));
        assert!(!relay_allowed(false, None));
    }

    /// Helper settings never grant consent, and disabling survives rereads.
    #[test]
    fn helpers_require_explicit_and_current_https_authorization() {
        let dir = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(authorized_public_url(dir.path()).is_err());
        let enabled = crate::remote_access::Profile {
            version: 1,
            enabled: true,
            public_url: Some("https://phone.example".into()),
            relay_url: None,
            trusted_proxy_ips: vec!["127.0.0.1".into()],
        };
        let path = dir.path().join("remote.json");
        crate::secure_store::write(&path, &serde_json::to_vec(&enabled).unwrap()).unwrap();
        assert!(require_authorized_url(dir.path(), "https://phone.example").is_ok());
        assert!(require_authorized_url(dir.path(), "https://different.example").is_err());
        let disabled = crate::remote_access::Profile {
            version: 1,
            enabled: false,
            public_url: None,
            relay_url: None,
            trusted_proxy_ips: vec![],
        };
        crate::secure_store::write(&path, &serde_json::to_vec(&disabled).unwrap()).unwrap();
        assert!(authorized_public_url(dir.path()).is_err());
        assert!(require_authorized_url(dir.path(), "https://phone.example").is_err());
    }

    /// Quick tunnels fail before consulting binaries or writing helper files.
    #[test]
    fn quick_tunnels_are_never_substituted_for_an_approved_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let inputs = SupervisorInputs {
            state_dir: dir.path().to_path_buf(),
            instance: "default".into(),
            upstream: "http://127.0.0.1:44321".into(),
            port: 44321,
            password_set: true,
        };
        assert!(cloudflared_command(&inputs, &CloudflareConfig::default()).is_err());
        assert!(!dir.path().join("remote").exists());
    }

    #[test]
    fn hostnames_follow_the_instance_and_dns_rules() {
        assert_eq!(default_hostname("default"), "iphone-use");
        assert_eq!(default_hostname(""), "iphone-use");
        assert_eq!(default_hostname("i13"), "iphone-use-i13");
        assert!(valid_hostname("iphone-use-i13"));
        assert!(!valid_hostname("-x"));
        assert!(!valid_hostname("a.b"));
        assert!(!valid_hostname(&"a".repeat(64)));
    }

    #[test]
    fn public_urls_must_be_plain_https() {
        assert_eq!(normalize_public_url("phone.example.com/").as_deref(), None);
        assert_eq!(
            normalize_public_url("https://remote.example.com/ix").as_deref(),
            Some("https://remote.example.com/ix")
        );
        assert_eq!(normalize_public_url("http://phone.example.com"), None);
        assert_eq!(normalize_public_url("https://a@b.com"), None);
        assert_eq!(normalize_public_url("https://b.com/?x"), None);
    }

    #[test]
    fn cloudflared_lines_give_the_url_and_the_connection_state() {
        let mut st = CloudflareStatus {
            state: "starting".into(),
            ..Default::default()
        };
        assert!(apply_cloudflared_line(
            &mut st,
            "2026-11-07T04:10:30Z INF |  https://registrar-email-exploring-los.trycloudflare.com                                  |"
        ));
        assert_eq!(
            st.url.as_deref(),
            Some("https://registrar-email-exploring-los.trycloudflare.com")
        );
        assert_eq!(st.state, "starting");
        // The banner also names the terms-of-service page; not a tunnel URL.
        assert!(!apply_cloudflared_line(
            &mut st,
            "INF Thank you for trying Cloudflare Tunnel. https://www.cloudflare.com/website-terms/"
        ));
        assert!(apply_cloudflared_line(
            &mut st,
            "2026-11-07T04:10:36Z INF Registered tunnel connection connIndex=0 connection=5b00 event=0 ip=2606:4700:a8::6 location=nrt17 protocol=http2"
        ));
        assert_eq!((st.state.as_str(), st.connections), ("running", 1));
        assert!(apply_cloudflared_line(
            &mut st,
            "INF Unregistered tunnel connection connIndex=0"
        ));
        assert_eq!((st.state.as_str(), st.connections), ("starting", 0));
        assert!(apply_cloudflared_line(
            &mut st,
            "2026-11-07T04:11:00Z ERR Couldn't start tunnel error=\"Unauthorized: Invalid tunnel secret\""
        ));
        assert!(st
            .error
            .as_deref()
            .unwrap()
            .contains("Invalid tunnel secret"));
    }

    #[test]
    fn an_exited_cloudflared_no_longer_reports_its_url() {
        let mut st = CloudflareStatus {
            pid: Some(7),
            state: "running".into(),
            url: Some("https://a-b.trycloudflare.com".into()),
            connections: 4,
            error: None,
        };
        assert!(mark_cloudflared_down(&mut st));
        assert_eq!(
            (st.state.as_str(), st.url.as_deref(), st.connections),
            ("starting", None, 0)
        );
        assert!(!mark_cloudflared_down(&mut st));
    }

    #[test]
    fn tailnet_urls_never_publish_plain_transport() {
        let st = TailnetStatus {
            dns_name: Some("iphone-use.tail1eab92.ts.net.".into()),
            tailnet_ips: vec!["fd7a:115c:a1e0::1".into(), "100.101.102.103".into()],
            https: true,
            ..Default::default()
        };
        assert_eq!(
            tailnet_urls(&st, 44321),
            (Some("https://iphone-use.tail1eab92.ts.net".into()), None)
        );
        let no_certs = TailnetStatus { https: false, ..st };
        assert_eq!(tailnet_urls(&no_certs, 44321).0, None);
    }

    #[test]
    fn status_reports_off_and_refuses_without_a_password() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path();
        let off = status(state_dir, true, 44321);
        assert_eq!(off["tailscale"]["state"], "off");
        assert_eq!(off["cloudflare"]["state"], "off");
        let mut cfg = RemoteConfig::default();
        cfg.tailscale.enabled = true;
        cfg.cloudflare.enabled = true;
        save(state_dir, &cfg).unwrap();
        assert_eq!(load(state_dir), cfg);
        let open = status(state_dir, false, 44321);
        assert_eq!(open["tailscale"]["error"], "password_required");
        assert_eq!(open["cloudflare"]["error"], "password_required");
        assert!(public_urls(state_dir, false, 44321).is_empty());
        let starting = status(state_dir, true, 44321);
        assert_eq!(
            starting["tailscale"]["error"],
            "https_authorization_required"
        );
        assert_eq!(
            starting["cloudflare"]["error"],
            "https_authorization_required"
        );
    }

    #[test]
    fn helpers_publish_only_the_explicitly_approved_https_url() {
        let dir = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state_dir = dir.path();
        let mut cfg = RemoteConfig::default();
        cfg.tailscale.enabled = true;
        cfg.cloudflare.enabled = true;
        save(state_dir, &cfg).unwrap();
        write_private(
            &tailnet_status_path(state_dir),
            br#"{"version":1,"state":"running","dns_name":"iphone-use.tail1.ts.net","tailnet_ips":["100.1.2.3"],"https":true}"#,
        )
        .unwrap();
        write_cloudflare_status(
            state_dir,
            &CloudflareStatus {
                state: "running".into(),
                url: Some("https://a-b.trycloudflare.com".into()),
                connections: 1,
                ..Default::default()
            },
        );
        let port = 44321;
        assert!(public_urls(state_dir, true, port).is_empty());
        let profile = crate::remote_access::Profile {
            version: 1,
            enabled: true,
            public_url: Some("https://iphone-use.tail1.ts.net".into()),
            relay_url: None,
            trusted_proxy_ips: vec!["127.0.0.1".into()],
        };
        crate::secure_store::write(
            &state_dir.join("remote.json"),
            &serde_json::to_vec(&profile).unwrap(),
        )
        .unwrap();
        assert_eq!(
            public_urls(state_dir, true, port),
            vec!["https://iphone-use.tail1.ts.net"]
        );
        assert!(require_authorized_url(state_dir, "http://iphone-use.tail1.ts.net").is_err());
        assert!(require_authorized_url(state_dir, "https://different.example").is_err());
        assert!(require_authorized_url(state_dir, "https://iphone-use.tail1.ts.net").is_ok());
    }
}

#[cfg(test)]
#[path = "remote_lifecycle_tests.rs"]
mod lifecycle_tests;
