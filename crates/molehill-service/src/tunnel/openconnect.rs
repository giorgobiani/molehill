//! One OpenConnect tunnel (Cisco AnyConnect, Fortinet, and later GlobalProtect).
//!
//! Two steps, like NetworkManager does it: the `oc-auth` helper signs in with
//! libopenconnect (forms, certificate trust, browser SSO all become prompts in
//! the app), then `openconnect.exe` runs the tunnel with the session cookie and
//! the pinned server certificate.
//!
//! OpenConnect's script sets the address, the routes and the name servers.
//! It ignores the split-DNS domains and the search domain a server sends, so
//! Molehill wraps it ([`dns_script`]) to learn them and sets those itself.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use molehill_core::dns::{DnsSettings, address_list, domain_list};
use molehill_core::ipc::{Answer, Event, Prompt, TunnelState};
use molehill_core::paths;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::time::Instant;
use tracing::{info, warn};

use crate::components;
use crate::netstats;
use crate::openconnect_auth::{AuthRequest, AuthResult, HelperAnswer, HelperEvent};
use crate::server::{Manager, TunnelCmd, status};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct Spec {
    pub protocol: String,
    pub server: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub group: Option<String>,
    pub pin: Option<String>,
    pub sso: bool,
    /// Already signed in (by the app, with the user's client certificate).
    pub auth: Option<Box<AuthResult>>,
}

#[derive(Clone, Copy, PartialEq)]
enum Purpose {
    Form,
    Trust,
    WebAuth,
}

struct Session {
    mgr: Arc<Manager>,
    id: String,
    name: String,
    state: TunnelState,
    local_ip: Option<String>,
    since: Option<u64>,
    prompt_seq: u64,
    pending: Option<(u64, Purpose)>,
    last_error: Option<String>,
    /// The wrapper script and the file it writes, removed with the tunnel.
    files: Vec<PathBuf>,
    /// The script's last report that was acted on.
    dns_seen: Option<String>,
}

/// A script for `openconnect --script`: notes what the server sent about DNS
/// in `report`, then runs OpenConnect's own script as if it were called
/// directly. It runs as LocalSystem, like that script, and both paths are
/// Molehill's own, written as string literals.
fn dns_script(report: &Path, upstream: &Path) -> String {
    let literal = |p: &Path| serde_json::to_string(&p.display().to_string()).unwrap_or_else(|_| "\"\"".into());
    format!(
        r#"// Written by Molehill for one connection; removed when it ends.
var molehill = {{ report: {report}, script: {upstream} }};
(function () {{
    try {{
        var env = WScript.CreateObject("WScript.Shell").Environment("Process");
        var reason = env("reason");
        if (reason != "connect" && reason != "reconnect")
            return;
        var fso = WScript.CreateObject("Scripting.FileSystemObject");
        var names = ["INTERNAL_IP4_DNS", "INTERNAL_IP6_DNS", "CISCO_DEF_DOMAIN", "CISCO_SPLIT_DNS"];
        var file = fso.CreateTextFile(molehill.report + ".tmp", true, true);
        for (var i = 0; i < names.length; i++)
            file.WriteLine(names[i] + "=" + env(names[i]));
        file.Close();
        if (fso.FileExists(molehill.report))
            fso.DeleteFile(molehill.report);
        fso.MoveFile(molehill.report + ".tmp", molehill.report);
    }} catch (e) {{
    }}
}})();
eval(WScript.CreateObject("Scripting.FileSystemObject").OpenTextFile(molehill.script, 1).ReadAll());
"#,
        report = literal(report),
        upstream = literal(upstream),
    )
}

/// The DNS settings in a report written by [`dns_script`] (UTF-16, one
/// `NAME=value` per line).
fn parse_dns_report(bytes: &[u8]) -> DnsSettings {
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    let text = String::from_utf16_lossy(&units);
    let value = |name: &str| {
        text.lines()
            .filter_map(|l| l.trim_start_matches('\u{feff}').trim().split_once('='))
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.to_string())
            .unwrap_or_default()
    };
    DnsSettings {
        servers: address_list(&format!("{} {}", value("INTERNAL_IP4_DNS"), value("INTERNAL_IP6_DNS"))),
        resolve_domains: domain_list(&value("CISCO_SPLIT_DNS")),
        search_domains: domain_list(&value("CISCO_DEF_DOMAIN")),
        dnssec: false,
    }
}

pub async fn run(mgr: Arc<Manager>, id: String, name: String, spec: Spec, mut cmds: UnboundedReceiver<TunnelCmd>) {
    let mut s = Session {
        mgr,
        id,
        name,
        state: TunnelState::Disconnected,
        local_ip: None,
        since: None,
        prompt_seq: 0,
        pending: None,
        last_error: None,
        files: Vec::new(),
        dns_seen: None,
    };
    let result = s.run(spec, &mut cmds).await;
    s.drop_dns().await;
    s.clear_prompt();
    s.local_ip = None;
    s.since = None;
    match result {
        Ok(()) => s.set(TunnelState::Disconnected, ""),
        Err(e) => {
            warn!("{}: {e:#}", s.name);
            s.set(TunnelState::Failed, format!("{e:#}"));
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Forwards each line of `pipe` into `tx`.
fn pump(pipe: impl AsyncRead + Unpin + Send + 'static, tx: mpsc::UnboundedSender<String>) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(pipe).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
}

impl Session {
    fn set(&mut self, state: TunnelState, detail: impl Into<String>) {
        self.state = state;
        let mut st = status(&self.id, &self.name, state, detail);
        st.local_ip = self.local_ip.clone();
        st.since_unix = self.since;
        self.mgr.set_status(st);
    }

    fn log(&mut self, line: String) {
        let l = line.to_ascii_lowercase();
        if l.contains("error") || l.contains("fail") || l.contains("refused") || l.contains("denied") {
            self.last_error = Some(line.clone());
        }
        self.mgr.emit(Event::Log { id: self.id.clone(), line });
    }

    fn prompt(&mut self, purpose: Purpose, prompt: Prompt) {
        self.clear_prompt();
        self.prompt_seq += 1;
        self.pending = Some((self.prompt_seq, purpose));
        self.mgr.show_prompt(&self.id, self.prompt_seq, prompt);
        let detail = if purpose == Purpose::WebAuth { "Finish signing in in your browser" } else { "Waiting for you" };
        self.set(TunnelState::Authenticating, detail);
    }

    fn clear_prompt(&mut self) {
        if self.pending.take().is_some() {
            self.mgr.clear_prompt(&self.id);
        }
    }

    /// Wraps OpenConnect's script so it reports the server's DNS settings.
    /// Returns the script to run and where the report goes; on any trouble,
    /// OpenConnect's own script and no report.
    fn prepare_dns_script(&mut self, upstream: PathBuf) -> (PathBuf, Option<PathBuf>) {
        let run_dir = paths::service_dir().join("run");
        let (script, report) = (run_dir.join(format!("{}.js", self.id)), run_dir.join(format!("{}.net", self.id)));
        let _ = std::fs::remove_file(&report);
        match std::fs::write(&script, dns_script(&report, &upstream)) {
            Ok(()) => {
                self.files = vec![script.clone(), report.clone(), report.with_extension("net.tmp")];
                (script, Some(report))
            }
            Err(e) => {
                warn!("{}: could not write the DNS script, split DNS will not be set: {e}", self.name);
                (upstream, None)
            }
        }
    }

    /// Sets the split-DNS domains and search domains from the script's
    /// report, if it is new.
    async fn apply_dns(&mut self, adapter: &str, report: &Path) {
        let Ok(bytes) = std::fs::read(report) else { return };
        let settings = parse_dns_report(&bytes);
        let seen = format!("{settings:?}");
        if self.dns_seen.as_deref() == Some(seen.as_str()) {
            return;
        }
        self.dns_seen = Some(seen);
        let (id, plan) = (self.id.clone(), crate::dns::Plan::openconnect(adapter, &settings));
        let line = match tokio::task::spawn_blocking(move || crate::dns::apply(&id, &plan)).await {
            Ok(Ok(Some(what))) => format!("Molehill set DNS: {what}"),
            Ok(Ok(None)) => return,
            Ok(Err(e)) => format!("Molehill could not set DNS: {e:#}"),
            Err(e) => format!("Molehill could not set DNS: {e}"),
        };
        info!("{}: {line}", self.name);
        self.mgr.emit(Event::Log { id: self.id.clone(), line });
    }

    /// Takes back what [`Self::apply_dns`] set, and removes the script.
    async fn drop_dns(&mut self) {
        if self.dns_seen.take().is_some() {
            let id = self.id.clone();
            let _ = tokio::task::spawn_blocking(move || crate::dns::remove(&id)).await;
        }
        for f in self.files.drain(..) {
            let _ = std::fs::remove_file(f);
        }
    }

    async fn run(&mut self, spec: Spec, cmds: &mut UnboundedReceiver<TunnelCmd>) -> Result<()> {
        self.set(TunnelState::Connecting, "Signing in");
        // Anyone on the machine can reach the pipe; these become arguments of
        // a LocalSystem process.
        if !molehill_core::ocauth::PROTOCOLS.contains(&spec.protocol.as_str()) {
            bail!("Unsupported OpenConnect protocol “{}”", spec.protocol);
        }
        let dir = components::openconnect_dir().ok_or_else(|| anyhow!("OpenConnect is not installed. Install it from Components."))?;
        let auth = match spec.auth.clone() {
            Some(auth) => *auth,
            None => match self.authenticate(&spec, &dir, cmds).await? {
                Some(auth) => auth,
                None => return Ok(()), // cancelled by the user
            },
        };
        // Also for the helper's own result: it echoes what the server sent.
        auth.validate().map_err(|e| anyhow!("Refusing the sign-in result: {e}"))?;
        self.tunnel(&spec, &dir, auth, cmds).await
    }

    /// Step 1: the sign-in helper. `Ok(None)` means the user cancelled.
    async fn authenticate(&mut self, spec: &Spec, dir: &std::path::Path, cmds: &mut UnboundedReceiver<TunnelCmd>) -> Result<Option<AuthResult>> {
        let mut helper = Command::new(std::env::current_exe()?);
        for var in crate::security::ENGINE_ENV_REMOVE {
            helper.env_remove(var);
        }
        let mut helper = helper
            .arg("oc-auth")
            .envs(crate::security::engine_env(dir))
            .current_dir(dir)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("starting the sign-in helper")?;
        crate::job::adopt(&helper);
        let mut input = helper.stdin.take().unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        pump(helper.stdout.take().unwrap(), tx);
        let (etx, mut erx) = mpsc::unbounded_channel();
        pump(helper.stderr.take().unwrap(), etx);

        let req = AuthRequest {
            dir: dir.to_path_buf(),
            protocol: spec.protocol.clone(),
            server: spec.server.clone(),
            username: spec.username.clone(),
            password: spec.password.clone(),
            group: spec.group.clone(),
            pin: spec.pin.clone(),
            sso: spec.sso,
            saml_login: false,
            cert: None,
            key: None,
        };
        send_line(&mut input, &serde_json::to_string(&req)?).await?;

        let mut erx_open = true;
        loop {
            tokio::select! {
                line = rx.recv() => {
                    let Some(line) = line else {
                        let code = helper.wait().await.ok().and_then(|s| s.code());
                        bail!("The sign-in helper stopped unexpectedly (code {code:?}). {}", self.last_error.clone().unwrap_or_default());
                    };
                    let Ok(ev) = serde_json::from_str::<HelperEvent>(&line) else {
                        self.log(line);
                        continue;
                    };
                    match ev {
                        HelperEvent::Log { line } => self.log(line),
                        HelperEvent::Form { banner, error, fields } => self.prompt(Purpose::Form, Prompt::Form { banner, error, fields }),
                        HelperEvent::TrustCert { pin, reason } => {
                            let host = spec.server.clone();
                            self.prompt(Purpose::Trust, Prompt::TrustCert { host, pin, reason });
                        }
                        HelperEvent::OpenUrl { url } => self.prompt(Purpose::WebAuth, Prompt::OpenUrl { url }),
                        HelperEvent::PasswordRejected => self.mgr.emit(Event::AuthFailed { id: self.id.clone() }),
                        HelperEvent::Done(result) => {
                            self.clear_prompt();
                            return Ok(Some(result));
                        }
                        HelperEvent::Failed { message } => {
                            self.clear_prompt();
                            if message == "Cancelled" {
                                return Ok(None);
                            }
                            bail!("{message}");
                        }
                    }
                }
                line = erx.recv(), if erx_open => match line {
                    Some(line) => self.log(line),
                    None => erx_open = false,
                },
                cmd = cmds.recv() => match cmd {
                    Some(TunnelCmd::Answer { prompt_id, answer }) => {
                        let Some((pid, purpose)) = self.pending else { continue };
                        if pid != prompt_id {
                            continue;
                        }
                        let reply = match (purpose, answer) {
                            // The helper is waiting for the browser, not reading answers.
                            (Purpose::WebAuth, Answer::Cancel) => {
                                let _ = helper.start_kill();
                                return Ok(None);
                            }
                            (_, Answer::Cancel) => HelperAnswer::Cancel,
                            (Purpose::Form, Answer::Form { values }) => HelperAnswer::Form { values },
                            (Purpose::Trust, Answer::Text { value }) => HelperAnswer::Trust { accept: value == "trust" },
                            _ => continue,
                        };
                        self.clear_prompt();
                        self.set(TunnelState::Authenticating, "Signing in");
                        send_line(&mut input, &serde_json::to_string(&reply)?).await?;
                    }
                    Some(TunnelCmd::SsoCallback { url }) => {
                        if !matches!(self.pending, Some((_, Purpose::WebAuth))) {
                            continue;
                        }
                        self.clear_prompt();
                        self.set(TunnelState::Authenticating, "Signing in");
                        send_line(&mut input, &serde_json::to_string(&HelperAnswer::Callback { url })?).await?;
                    }
                    // Disconnect while signing in: just stop the helper.
                    Some(TunnelCmd::Disconnect) | None => {
                        let _ = helper.start_kill();
                        return Ok(None);
                    }
                },
            }
        }
    }

    /// Step 2: `openconnect.exe` with the cookie.
    async fn tunnel(&mut self, spec: &Spec, dir: &std::path::Path, auth: AuthResult, cmds: &mut UnboundedReceiver<TunnelCmd>) -> Result<()> {
        self.set(TunnelState::Connecting, "Starting the tunnel");
        let ifname = format!("Molehill-{}", &self.id[..self.id.len().min(8)]);
        // A ghost adapter by this name would make openconnect give up ("Set up tun device failed").
        let alias = ifname.clone();
        match tokio::task::spawn_blocking(move || netstats::remove_stale_wintun(&alias)).await {
            Ok(Ok(0)) | Err(_) => {}
            Ok(Ok(_)) => self.log(format!("Removed a stale {ifname} adapter left by an earlier session")),
            Ok(Err(e)) => warn!("{}: {e:#}", self.name),
        }
        // Just the path: on Windows openconnect runs `cscript.exe /e:JScript "<script>"` itself.
        let (script, dns_report) = self.prepare_dns_script(dir.join("vpnc-script-win.js"));
        let script = script.display().to_string();
        let mut cmd = Command::new(dir.join("openconnect.exe"));
        for var in crate::security::ENGINE_ENV_REMOVE {
            cmd.env_remove(var);
        }
        cmd.envs(crate::security::engine_env(dir));
        cmd.arg(format!("--protocol={}", spec.protocol))
            .arg("--cookie-on-stdin")
            .arg("--non-inter")
            .arg(format!("--interface={ifname}"))
            .arg(format!("--script={script}"));
        if let Some(pin) = &auth.pin {
            cmd.arg(format!("--servercert={pin}"));
        }
        if let Some(r) = &auth.resolve {
            cmd.arg(format!("--resolve={r}"));
        }
        // The server is the only positional argument; nothing after `--` is an option.
        cmd.arg("--").arg(&auth.connect_url);
        let mut child = cmd
            .current_dir(dir)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("starting openconnect.exe")?;
        crate::job::adopt(&child);
        info!("{}: openconnect started (pid {:?})", self.name, child.id());
        {
            let mut stdin = child.stdin.take().unwrap();
            send_line(&mut stdin, &auth.cookie).await?;
        }
        let (tx, mut lines) = mpsc::unbounded_channel();
        pump(child.stdout.take().unwrap(), tx.clone());
        pump(child.stderr.take().unwrap(), tx);

        let mut stopping = false;
        let mut lines_open = true;
        let mut kill_at: Option<Instant> = None;
        let mut stats = tokio::time::interval(Duration::from_secs(2));
        stats.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let far = || Instant::now() + Duration::from_secs(86400);
        let exit = loop {
            tokio::select! {
                line = lines.recv(), if lines_open => {
                    let Some(line) = line else { lines_open = false; continue };
                    self.on_output(&line);
                    self.log(line);
                    // The script has run by the time OpenConnect says it is
                    // connected, and runs again when it reconnects.
                    if self.state == TunnelState::Connected && let Some(report) = &dns_report {
                        self.apply_dns(&ifname, report).await;
                    }
                }
                _ = stats.tick(), if self.state == TunnelState::Connected => {
                    let alias = ifname.clone();
                    if let Ok(Some((bytes_in, bytes_out))) = tokio::task::spawn_blocking(move || netstats::interface_bytes(&alias)).await {
                        self.mgr.emit(Event::Stats { id: self.id.clone(), bytes_in, bytes_out });
                    }
                }
                cmd = cmds.recv(), if !stopping => match cmd {
                    Some(TunnelCmd::Answer { .. } | TunnelCmd::SsoCallback { .. }) => {}
                    Some(TunnelCmd::Disconnect) | None => {
                        stopping = true;
                        self.set(TunnelState::Disconnecting, "Closing");
                        // Ctrl+C makes openconnect log out and restore routes and DNS.
                        if let Some(pid) = child.id() {
                            stop_gracefully(pid).await;
                        }
                        kill_at = Some(Instant::now() + Duration::from_secs(10));
                    }
                },
                status = child.wait() => break status?,
                _ = tokio::time::sleep_until(kill_at.unwrap_or_else(far)), if kill_at.is_some() => {
                    warn!("{}: openconnect did not exit, killing it", self.name);
                    let _ = child.start_kill();
                    kill_at = None;
                }
            }
        };
        info!("{}: openconnect exited with {exit}", self.name);
        if stopping {
            Ok(())
        } else {
            Err(anyhow!("{}", self.last_error.clone().unwrap_or_else(|| format!("OpenConnect exited ({exit})"))))
        }
    }

    fn on_output(&mut self, line: &str) {
        // Cisco / GlobalProtect: "Connected as 10.1.2.3, using SSL, with DTLS in progress"
        // Fortinet: "Configured as 10.1.2.3, with SSL connected and DTLS disabled"
        if let Some(rest) = line.strip_prefix("Connected as ").or_else(|| line.strip_prefix("Configured as ")) {
            let ip = rest.split([',', ' ']).next().unwrap_or("").to_string();
            self.local_ip = (!ip.is_empty()).then_some(ip.clone());
            if self.since.is_none() {
                self.since = Some(now_unix());
            }
            self.last_error = None;
            self.set(TunnelState::Connected, ip);
            return;
        }
        let l = line.to_ascii_lowercase();
        if self.state == TunnelState::Connected && (l.contains("reconnect") || l.contains("dead peer detection detected")) {
            self.set(TunnelState::Reconnecting, "Connection lost, reconnecting");
        } else if self.state == TunnelState::Reconnecting && l.contains("established dtls") {
            self.set(TunnelState::Connected, self.local_ip.clone().unwrap_or_default());
        }
    }
}

async fn send_line(stdin: &mut ChildStdin, line: &str) -> Result<()> {
    stdin.write_all(format!("{line}\n").as_bytes()).await?;
    stdin.flush().await?;
    Ok(())
}

/// Sends Ctrl+C to openconnect.exe through the `oc-stop` helper (attaching to
/// another process's console can't be done from the service itself).
async fn stop_gracefully(pid: u32) {
    let Ok(exe) = std::env::current_exe() else { return };
    let child: std::io::Result<Child> = Command::new(exe).arg("oc-stop").arg(pid.to_string()).creation_flags(CREATE_NO_WINDOW).spawn();
    if let Ok(mut c) = child {
        let _ = tokio::time::timeout(Duration::from_secs(5), c.wait()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the wrapper the way OpenConnect does, with a stand-in for its script.
    fn run_script(dir: &Path, reason: &str) -> std::process::ExitStatus {
        std::process::Command::new(crate::security::system32("cscript.exe"))
            .args(["//nologo", "/e:JScript"])
            .arg(dir.join("wrapper.js"))
            .env("reason", reason)
            .env("INTERNAL_IP4_DNS", "10.1.0.10 10.1.0.11")
            .env("CISCO_DEF_DOMAIN", "corp.example")
            .env("CISCO_SPLIT_DNS", "corp.example,lab.example,bad/domain")
            .env("MARKER", dir.join("ran.txt"))
            .status()
            .unwrap()
    }

    #[test]
    fn wrapper_reports_dns_and_runs_the_real_script() {
        // A quote and a space in the path: both must survive as JS literals.
        let dir = std::env::temp_dir().join(format!("molehill oc'{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (report, upstream) = (dir.join("t.net"), dir.join("upstream.js"));
        // Uses what OpenConnect's script uses: globals, hoisting, WScript.Quit.
        std::fs::write(
            &upstream,
            "var ws = WScript.CreateObject(\"WScript.Shell\");\nvar env = ws.Environment(\"Process\");\nmark(env(\"reason\"));\n\
             function mark(r) { var f = WScript.CreateObject(\"Scripting.FileSystemObject\").OpenTextFile(env(\"MARKER\"), 8, true); f.WriteLine(r); f.Close(); }\n\
             WScript.Quit(env(\"reason\") == \"connect\" ? 0 : 3);\n",
        )
        .unwrap();
        std::fs::write(dir.join("wrapper.js"), dns_script(&report, &upstream)).unwrap();

        // Nothing is known before the tunnel is configured.
        assert_eq!(run_script(&dir, "pre-init").code(), Some(3));
        assert!(!report.exists());
        assert_eq!(run_script(&dir, "connect").code(), Some(0));
        let dns = parse_dns_report(&std::fs::read(&report).unwrap());
        assert_eq!(dns.servers, address_list("10.1.0.10 10.1.0.11"));
        assert_eq!(dns.search_domains, vec!["corp.example"]);
        // What isn't a domain is left out.
        assert_eq!(dns.resolve_domains, vec!["corp.example", "lab.example"]);
        // The real script ran both times, with its own exit code.
        assert_eq!(std::fs::read_to_string(dir.join("ran.txt")).unwrap().lines().collect::<Vec<_>>(), vec!["pre-init", "connect"]);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// OpenConnect's own script has to survive being run through the wrapper.
    #[test]
    fn the_installed_script_runs_through_the_wrapper() {
        let Some(oc) = paths::openconnect_dir() else { return };
        let dir = std::env::temp_dir().join(format!("molehill-oc-real-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("wrapper.js"), dns_script(&dir.join("t.net"), &oc.join("vpnc-script-win.js"))).unwrap();
        // `pre-init` is the one reason that script does nothing for.
        let out = std::process::Command::new(crate::security::system32("cscript.exe"))
            .args(["//nologo", "/e:JScript"])
            .arg(dir.join("wrapper.js"))
            .env("reason", "pre-init")
            .output()
            .unwrap();
        assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_empty_report_asks_for_nothing() {
        assert_eq!(parse_dns_report(b""), DnsSettings::default());
        let text: Vec<u8> = "\u{feff}INTERNAL_IP4_DNS=\r\nCISCO_SPLIT_DNS=\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(parse_dns_report(&text), DnsSettings::default());
    }
}
