//! One OpenVPN tunnel: openvpn.exe driven over its management interface.
//!
//! Every credential goes through the management interface, never through
//! files: username/password, static challenge (SCRV1), dynamic challenge
//! (CRV1), private key passphrase, and the SSO flows (WEB_AUTH / OPEN_URL /
//! CR_TEXT) that OpenVPN Access Server, CloudConnexa and others use.
//!
//! OpenVPN sets addresses and routes itself (the service runs it as
//! LocalSystem), but since 2.7 it leaves `dns server …` options to its own
//! interactive service. Molehill is not that service, so it applies them
//! here: see [`Session::apply_dns`].

use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use molehill_core::ipc::{Answer, Event, Prompt, TunnelState};
use molehill_core::{APP_VERSION, ovpn, paths};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::process::Command;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::Instant;
use tracing::{info, warn};

use crate::components;
use crate::server::{Manager, TunnelCmd, status};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// How long a tunnel may go without a connection (first connect, or after
/// losing one) before Molehill stops OpenVPN instead of letting it retry
/// forever. Time spent waiting for the user doesn't count.
const RETRY_BUDGET: Duration = Duration::from_secs(90);
/// `tapctl` normally answers in well under a second.
const ADAPTER_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq)]
enum Purpose {
    Credentials,
    StaticChallenge,
    PrivateKey,
    DynamicChallenge,
    CrText,
    WebAuth,
}

/// An outstanding `>PASSWORD:Need 'Auth'` request being filled in.
#[derive(Default)]
struct AuthRequest {
    /// (text, echo, concatenate) from `SC:<flags>,<text>`.
    static_challenge: Option<(String, bool, bool)>,
    username: Option<String>,
    password: Option<String>,
    challenge_response: Option<String>,
}

struct DynamicChallenge {
    state_id: String,
    username: String,
    response: Option<String>,
}

struct Session {
    mgr: Arc<Manager>,
    id: String,
    name: String,
    saved: Option<(String, String)>,
    saved_rejected: bool,
    auth_failed: bool,
    last_username: Option<String>,
    auth: Option<AuthRequest>,
    crv1: Option<DynamicChallenge>,
    prompt_seq: u64,
    pending: Option<(u64, Purpose)>,
    writer: Option<OwnedWriteHalf>,
    state: TunnelState,
    local_ip: Option<String>,
    since: Option<u64>,
    stopping: bool,
    fatal: Option<String>,
    log_tail: Arc<Mutex<VecDeque<String>>>,
    files: Vec<PathBuf>,
    /// The last credentials sent were a plain username/password (no OTP or
    /// challenge in them), so a rejection means the password itself is wrong.
    last_plain: bool,
    /// When to stop retrying if there's still no connection; `None` while
    /// connected. Paused while a prompt waits for the user.
    give_up_at: Option<Instant>,
    /// Why OpenVPN last said it was reconnecting.
    retry_reason: Option<String>,
    /// Set when Molehill stopped the tunnel for not connecting in time.
    gave_up: Option<String>,
    /// The profile as OpenVPN runs it, for its own `dns` lines.
    config: String,
    dns: DnsWatch,
    dns_applied: bool,
}

/// Follows OpenVPN's log and tunnel reports to know when DNS is Molehill's
/// to set, with what, and on which adapter.
#[derive(Default)]
struct DnsWatch {
    /// The options of the last PUSH_REPLY, and whether more of it is coming.
    pushed: Vec<String>,
    pushed_more: bool,
    /// OpenVPN asked its interactive service to set DNS and found none.
    wanted: bool,
    /// An `>UPDOWN:` report being read: true for UP.
    report: Option<bool>,
    /// The tunnel adapter, from the last UP report. It stays the same when
    /// OpenVPN keeps the adapter across a reconnect (`persist-tun`), which
    /// it does without another report.
    adapter: Option<Adapter>,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Adapter {
    name: String,
    index: Option<u32>,
}

impl DnsWatch {
    fn log(&mut self, message: &str) {
        if let Some((options, more)) = molehill_core::dns::pushed_options(message) {
            // A reply too long for one message comes in several.
            if !self.pushed_more {
                self.pushed.clear();
            }
            self.pushed.extend(options);
            self.pushed_more = more;
        } else if message.contains(DNS_NOT_SET) {
            self.wanted = true;
        }
    }

    /// `>UPDOWN:UP` or `DOWN`, then `ENV,name=value` lines, then `ENV,END`.
    /// True when the adapter is closing and its DNS has to go.
    fn updown(&mut self, rest: &str) -> bool {
        let Some(env) = rest.strip_prefix("ENV,") else {
            self.report = Some(rest == "UP");
            if rest == "UP" {
                self.adapter = Some(Adapter::default());
            }
            return false;
        };
        if env == "END" {
            if self.report.take() == Some(false) {
                // OpenVPN logged the same line while taking DNS down.
                self.wanted = false;
                self.adapter = None;
                return true;
            }
        } else if self.report == Some(true)
            && let Some(adapter) = self.adapter.as_mut()
        {
            if let Some(name) = env.strip_prefix("dev=") {
                adapter.name = name.to_string();
            } else if let Some(index) = env.strip_prefix("dev_idx=") {
                adapter.index = index.parse().ok();
            }
        }
        false
    }

    /// The tunnel is up: where to set DNS, if that is Molehill's to do.
    fn connected(&mut self) -> Option<Option<Adapter>> {
        std::mem::take(&mut self.wanted).then(|| self.adapter.clone().filter(|a| !a.name.is_empty() || a.index.is_some()))
    }
}

/// What OpenVPN logs when it has DNS settings for its interactive service and
/// no service to give them to; then, and only then, they are Molehill's job.
/// (With a TAP adapter in DHCP mode, or `dhcp-option DNS`, OpenVPN sets DNS
/// itself and never logs this.)
const DNS_NOT_SET: &str = "DNS: could not talk to service";

pub async fn run(
    mgr: Arc<Manager>,
    id: String,
    name: String,
    config: String,
    saved: Option<(String, String)>,
    mut cmds: UnboundedReceiver<TunnelCmd>,
) {
    let mut s = Session {
        mgr,
        id,
        name,
        last_username: saved.as_ref().map(|(u, _)| u.clone()),
        saved,
        saved_rejected: false,
        auth_failed: false,
        auth: None,
        crv1: None,
        prompt_seq: 0,
        pending: None,
        writer: None,
        state: TunnelState::Disconnected,
        local_ip: None,
        since: None,
        stopping: false,
        fatal: None,
        log_tail: Arc::new(Mutex::new(VecDeque::new())),
        files: Vec::new(),
        last_plain: false,
        give_up_at: None,
        retry_reason: None,
        gave_up: None,
        config: String::new(),
        dns: DnsWatch::default(),
        dns_applied: false,
    };
    let result = s.run(config, &mut cmds).await;
    s.drop_dns().await;
    s.clear_prompt();
    for f in &s.files {
        let _ = std::fs::remove_file(f);
    }
    match result {
        Ok(()) => s.set(TunnelState::Disconnected, ""),
        Err(e) => {
            warn!("{}: {e:#}", s.name);
            s.set(TunnelState::Failed, format!("{e:#}"));
        }
    }
}

fn quote(s: &str) -> String {
    let clean: String = s.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    format!("\"{}\"", clean.replace('\\', "\\\\").replace('"', "\\\""))
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Session {
    fn set(&mut self, state: TunnelState, detail: impl Into<String>) {
        self.state = state;
        let mut st = status(&self.id, &self.name, state, detail);
        st.local_ip = self.local_ip.clone();
        st.since_unix = self.since;
        self.mgr.set_status(st);
    }

    async fn send(&mut self, line: &str) {
        if let Some(w) = self.writer.as_mut() {
            let _ = w.write_all(format!("{line}\n").as_bytes()).await;
        }
    }

    fn prompt(&mut self, purpose: Purpose, prompt: Prompt) {
        // A newer request supersedes whatever was still open.
        self.clear_prompt();
        self.prompt_seq += 1;
        self.pending = Some((self.prompt_seq, purpose));
        self.mgr.show_prompt(&self.id, self.prompt_seq, prompt);
        if purpose != Purpose::WebAuth {
            self.set(TunnelState::Authenticating, "Waiting for you");
        }
    }

    fn clear_prompt(&mut self) {
        if self.pending.take().is_some() {
            self.mgr.clear_prompt(&self.id);
            // The clock was paused for the user; give the attempt a full budget.
            if self.give_up_at.is_some() {
                self.give_up_at = Some(Instant::now() + RETRY_BUDGET);
            }
        }
    }

    fn failure_reason(&self, code: Option<i32>) -> String {
        if let Some(f) = &self.fatal {
            return f.clone();
        }
        let tail = self.log_tail.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let interesting = tail.iter().rev().find(|l| {
            let l = l.to_ascii_lowercase();
            l.contains("error") || l.contains("fatal") || l.contains("cannot") || l.contains("failed")
        });
        match (interesting.or(tail.back()), code) {
            (Some(line), _) => line.clone(),
            (None, Some(c)) => format!("OpenVPN exited with code {c}"),
            (None, None) => "OpenVPN exited".into(),
        }
    }

    async fn run(&mut self, config: String, cmds: &mut UnboundedReceiver<TunnelCmd>) -> Result<()> {
        self.set(TunnelState::Connecting, "Starting OpenVPN");
        let exe = components::openvpn_exe().ok_or_else(|| anyhow!("OpenVPN is not installed. Install it from Components."))?;
        let config = ovpn::sanitize(&config).map_err(|p| anyhow!("{}", p.join("; ")))?;

        let run_dir = paths::service_dir().join("run");
        let cfg_path = run_dir.join(format!("{}.ovpn", self.id));
        let pw_path = run_dir.join(format!("{}.pw", self.id));
        let mgmt_password = uuid::Uuid::new_v4().simple().to_string();
        std::fs::write(&cfg_path, &config).context("writing config")?;
        self.config = config.clone();
        std::fs::write(&pw_path, &mgmt_password).context("writing management password")?;
        self.files = vec![cfg_path.clone(), pw_path.clone()];

        let busy = self.mgr.active_tunnels();
        let cfg_for_adapter = config.clone();
        let adapter = tokio::task::spawn_blocking(move || ensure_adapter(&cfg_for_adapter, busy));
        if tokio::time::timeout(ADAPTER_TIMEOUT, adapter).await.is_err() {
            warn!("{}: tapctl did not answer, starting OpenVPN anyway", self.name);
        }

        let port = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let mut child = Command::new(&exe)
            .arg("--config")
            .arg(&cfg_path)
            .args(["--management", "127.0.0.1", &port.to_string()])
            .arg(&pw_path)
            .args(["--management-hold", "--management-query-passwords", "--auth-retry", "interact"])
            // Reports the adapter once the tunnel is up, and when it goes down.
            .arg("--management-up-down")
            .args(["--script-security", "1", "--verb", "3", "--suppress-timestamps"])
            .args(["--setenv", "IV_GUI_VER", &format!("Molehill_{APP_VERSION}")])
            .args(["--setenv", "IV_SSO", "openurl,webauth,crtext"])
            .current_dir(&run_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("starting openvpn.exe")?;
        crate::job::adopt(&child);
        info!("{}: openvpn started (pid {:?}, management port {port})", self.name, child.id());

        let mut pumps = Vec::new();
        for pipe in [child.stdout.take().map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>),
                     child.stderr.take().map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>)]
            .into_iter()
            .flatten()
        {
            let (mgr, id, tail) = (self.mgr.clone(), self.id.clone(), self.log_tail.clone());
            pumps.push(tokio::spawn(async move {
                let mut lines = BufReader::new(pipe).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    {
                        let mut t = tail.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        if t.len() >= 40 {
                            t.pop_front();
                        }
                        t.push_back(line.clone());
                    }
                    mgr.emit(Event::Log { id: id.clone(), line });
                }
            }));
        }

        // Connect to the management interface and authenticate.
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut stream = loop {
            if let Some(code) = child.try_wait()? {
                bail!("{}", self.failure_reason(code.code()));
            }
            match TcpStream::connect(("127.0.0.1", port)).await {
                Ok(s) => break s,
                Err(_) if Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(100)).await,
                Err(e) => bail!("could not reach OpenVPN's management interface: {e}"),
            }
        };
        let mut greeting = Vec::new();
        let mut buf = [0u8; 256];
        while !String::from_utf8_lossy(&greeting).contains("ENTER PASSWORD:") {
            let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf)).await??;
            if n == 0 {
                bail!("{}", self.failure_reason(None));
            }
            greeting.extend_from_slice(&buf[..n]);
        }
        stream.write_all(format!("{mgmt_password}\n").as_bytes()).await?;
        let _ = std::fs::remove_file(&pw_path);

        let (read, write) = stream.into_split();
        self.writer = Some(write);
        let mut lines = BufReader::new(read).lines();
        self.send("state on").await;
        // The log comes over this connection too, in step with the state
        // changes: the pushed options must be known before the tunnel is up.
        self.send("log on").await;
        self.send("bytecount 2").await;
        self.send("hold release").await;
        self.give_up_at = Some(Instant::now() + RETRY_BUDGET);

        let mut mgmt_open = true;
        let mut cmds_open = true;
        let mut kill_at: Option<Instant> = None;
        let exit = loop {
            tokio::select! {
                line = lines.next_line(), if mgmt_open => match line {
                    Ok(Some(l)) => self.handle_line(&l).await,
                    _ => mgmt_open = false,
                },
                cmd = cmds.recv(), if cmds_open => match cmd {
                    Some(TunnelCmd::Answer { prompt_id, answer }) => {
                        self.answer(prompt_id, answer).await;
                        // Cancel asked openvpn to stop; don't trust it to.
                        if self.stopping && kill_at.is_none() {
                            kill_at = Some(Instant::now() + Duration::from_secs(8));
                        }
                    }
                    Some(TunnelCmd::SsoCallback { .. }) => {}
                    Some(TunnelCmd::Disconnect) | None => {
                        cmds_open = cmd.is_some();
                        if !self.stopping {
                            self.stopping = true;
                            self.clear_prompt();
                            self.set(TunnelState::Disconnecting, "Closing");
                            self.send("signal SIGTERM").await;
                            kill_at = Some(Instant::now() + Duration::from_secs(8));
                        }
                    }
                },
                status = child.wait() => break status?,
                // OpenVPN retries forever by default (a profile rarely sets
                // connect-retry-max), e.g. a DNS lookup that keeps failing after
                // the machine slept. Stop it and say why, rather than spin.
                _ = tokio::time::sleep_until(self.give_up_at.unwrap_or_else(|| Instant::now() + Duration::from_secs(86400))),
                    if self.give_up_at.is_some() && self.pending.is_none() && !self.stopping =>
                {
                    let why = self.retry_reason.clone().unwrap_or_else(|| self.failure_reason(None));
                    let message = format!("No connection after {} s, stopped trying: {why}", RETRY_BUDGET.as_secs());
                    warn!("{}: {message}", self.name);
                    self.gave_up = Some(message);
                    self.give_up_at = None;
                    self.stopping = true;
                    self.clear_prompt();
                    self.set(TunnelState::Disconnecting, "Giving up");
                    self.send("signal SIGTERM").await;
                    kill_at = Some(Instant::now() + Duration::from_secs(8));
                }
                _ = tokio::time::sleep_until(kill_at.unwrap_or_else(|| Instant::now() + Duration::from_secs(86400))), if kill_at.is_some() => {
                    warn!("{}: openvpn did not exit, killing it", self.name);
                    let _ = child.start_kill();
                    kill_at = None;
                }
            }
        };
        info!("{}: openvpn exited with {exit}", self.name);
        // The last lines (the actual reason) may still be in the pipes.
        for pump in pumps {
            let _ = tokio::time::timeout(Duration::from_millis(500), pump).await;
        }
        self.local_ip = None;
        self.since = None;
        match (self.gave_up.take(), self.stopping) {
            (Some(message), _) => Err(anyhow!("{message}")),
            (None, true) => Ok(()),
            (None, false) => Err(anyhow!("{}", self.failure_reason(exit.code()))),
        }
    }

    async fn handle_line(&mut self, line: &str) {
        if let Some(rest) = line.strip_prefix(">STATE:") {
            self.on_state(rest);
            match self.state {
                // The VPN's name servers are out of reach until it is back,
                // and the server's own name may have to be looked up first.
                TunnelState::Reconnecting => self.drop_dns().await,
                TunnelState::Connected if !self.dns_applied => {
                    if let Some(adapter) = self.dns.connected() {
                        self.apply_dns(adapter).await;
                    }
                }
                _ => {}
            }
        } else if let Some(rest) = line.strip_prefix(">PASSWORD:") {
            self.on_password(rest).await;
        } else if let Some(rest) = line.strip_prefix(">INFOMSG:") {
            self.on_infomsg(rest);
        } else if let Some(rest) = line.strip_prefix(">BYTECOUNT:") {
            let mut it = rest.split(',').map(|n| n.trim().parse::<u64>().unwrap_or(0));
            let (bytes_in, bytes_out) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
            self.mgr.emit(Event::Stats { id: self.id.clone(), bytes_in, bytes_out });
        } else if let Some(rest) = line.strip_prefix(">LOG:") {
            // <time>,<flags>,<message>
            self.dns.log(rest.splitn(3, ',').nth(2).unwrap_or(""));
        } else if let Some(rest) = line.strip_prefix(">UPDOWN:") {
            if self.dns.updown(rest) {
                self.drop_dns().await;
            }
        } else if line.starts_with(">HOLD:") {
            self.send("hold release").await;
        } else if let Some(rest) = line.strip_prefix(">FATAL:") {
            self.fatal = Some(rest.to_string());
        } else if line.starts_with("ERROR:") {
            warn!("{}: management: {line}", self.name);
        }
    }

    /// Sets the DNS servers, split-DNS domains and search domains the server
    /// (or the profile) asked for.
    async fn apply_dns(&mut self, adapter: Option<Adapter>) {
        let Some(settings) = molehill_core::dns::openvpn(&self.config, &self.dns.pushed) else { return };
        let line = match adapter {
            Some(adapter) => {
                let mut plan = crate::dns::Plan::openvpn(&adapter.name, &settings);
                plan.index = adapter.index;
                let id = self.id.clone();
                self.dns_applied = true;
                match tokio::task::spawn_blocking(move || crate::dns::apply(&id, &plan)).await {
                    Ok(Ok(Some(what))) => format!("Molehill set DNS: {what}"),
                    Ok(Ok(None)) => return,
                    Ok(Err(e)) => format!("Molehill could not set DNS: {e:#}"),
                    Err(e) => format!("Molehill could not set DNS: {e}"),
                }
            }
            None => "Molehill could not set DNS: OpenVPN did not name its adapter".to_string(),
        };
        info!("{}: {line}", self.name);
        self.mgr.emit(Event::Log { id: self.id.clone(), line });
    }

    /// Takes back what [`Self::apply_dns`] set.
    async fn drop_dns(&mut self) {
        if std::mem::take(&mut self.dns_applied) {
            let id = self.id.clone();
            let _ = tokio::task::spawn_blocking(move || crate::dns::remove(&id)).await;
        }
    }

    fn on_state(&mut self, rest: &str) {
        let f: Vec<&str> = rest.split(',').collect();
        let (name, desc) = (f.get(1).copied().unwrap_or(""), f.get(2).copied().unwrap_or(""));
        // Field 3 is the IPv4 tunnel address, field 8 the IPv6 one.
        let ip = [f.get(3), f.get(8)].into_iter().flatten().copied().find(|s| !s.is_empty()).unwrap_or("");
        // After Disconnect only the exit matters; late lines mustn't flip
        // the card back to Reconnecting or raise a new prompt.
        if self.stopping && name != "EXITING" {
            return;
        }
        let progress = |s: &Self| if s.state == TunnelState::Reconnecting { TunnelState::Reconnecting } else { TunnelState::Connecting };
        match name {
            "CONNECTING" | "RESOLVE" | "TCP_CONNECT" | "WAIT" => self.set(progress(self), "Reaching the server"),
            "AUTH" => self.set(TunnelState::Authenticating, "Signing in"),
            "AUTH_PENDING" => self.set(TunnelState::Authenticating, "Waiting for sign-in"),
            "GET_CONFIG" => self.set(progress(self), "Getting configuration"),
            "ASSIGN_IP" => self.set(progress(self), "Assigning address"),
            "ADD_ROUTES" => self.set(progress(self), "Adding routes"),
            "CONNECTED" => {
                self.give_up_at = None;
                self.retry_reason = None;
                self.clear_prompt();
                self.auth_failed = false;
                self.local_ip = (!ip.is_empty()).then(|| ip.to_string());
                self.since = Some(now_unix());
                let detail = if desc == "SUCCESS" { ip.to_string() } else { format!("{ip} (with errors, see log)") };
                self.set(TunnelState::Connected, detail);
            }
            "RECONNECTING" => {
                self.local_ip = None;
                self.since = None;
                let why = match desc {
                    "auth-failure" => "Sign-in rejected".to_string(),
                    "ping-restart" | "ping-exit" => "Connection lost".to_string(),
                    other => other.replace('-', " "),
                };
                // The budget runs from the first retry, not from each one.
                if self.give_up_at.is_none() {
                    self.give_up_at = Some(Instant::now() + RETRY_BUDGET);
                }
                self.retry_reason = Some(why.clone());
                self.set(TunnelState::Reconnecting, why);
            }
            "EXITING" => self.set(TunnelState::Disconnecting, "Closing"),
            _ => {}
        }
    }

    async fn on_password(&mut self, rest: &str) {
        if self.stopping {
            return;
        }
        if let Some(after) = rest.strip_prefix("Need 'Auth' username/password") {
            // A fresh request (after a reconnect, say) replaces any prompt
            // still waiting, like a stale browser sign-in.
            self.clear_prompt();
            let static_challenge = after.find("SC:").map(|i| {
                let sc = &after[i + 3..];
                let (flags, text) = sc.split_once(',').unwrap_or(("0", sc));
                let flags: u32 = flags.trim().parse().unwrap_or(0);
                (text.to_string(), flags & 1 != 0, flags & 2 != 0)
            });
            self.auth = Some(AuthRequest { static_challenge, ..Default::default() });
            self.advance_auth().await;
        } else if rest.starts_with("Need 'Private Key' password") {
            self.prompt(Purpose::PrivateKey, Prompt::Text { label: "Private key passphrase".into(), echo: false });
        } else if let Some(after) = rest.strip_prefix("Verification Failed: 'Auth'") {
            if let Some(start) = after.find("['CRV1:") {
                // ['CRV1:<flags>:<state_id>:<base64 username>:<challenge text>']
                let inner = after[start + 2..].trim_end_matches(['\'', ']']);
                let parts: Vec<&str> = inner.splitn(5, ':').collect();
                if parts.len() == 5 {
                    let username = B64.decode(parts[3]).ok().and_then(|b| String::from_utf8(b).ok()).unwrap_or_default();
                    self.crv1 = Some(DynamicChallenge { state_id: parts[2].into(), username, response: None });
                    let echo = parts[1].contains('E');
                    self.prompt(Purpose::DynamicChallenge, Prompt::Text { label: parts[4].into(), echo });
                    return;
                }
            }
            self.auth_failed = true;
            // Only a plain password rejection means the saved password is
            // wrong; a mistyped OTP must not throw it away.
            if self.last_plain {
                if self.saved.is_some() {
                    self.saved_rejected = true;
                }
                self.mgr.emit(Event::AuthFailed { id: self.id.clone() });
            }
        } else if rest.starts_with("Verification Failed: 'Private Key'") {
            self.mgr.emit(Event::Log { id: self.id.clone(), line: "Wrong private key passphrase".into() });
        } else if let Some(name) = rest.strip_prefix("Need '").and_then(|r| r.split_once('\'')).map(|(n, _)| n) {
            // HTTP Proxy, SOCKS Proxy, PKCS#11 Token … nothing answers these
            // yet; better to fail than to sit at "Reaching the server".
            self.fatal = Some(format!("OpenVPN asked for a {name} credential, which Molehill can't provide yet"));
            self.send("signal SIGTERM").await;
        }
    }

    fn on_infomsg(&mut self, rest: &str) {
        let url = if let Some(r) = rest.strip_prefix("WEB_AUTH:") {
            r.split_once(':').map(|(_, url)| url.to_string())
        } else {
            rest.strip_prefix("OPEN_URL:").map(str::to_string)
        };
        if let Some(url) = url.filter(|u| u.starts_with("https://") || u.starts_with("http://")) {
            self.clear_prompt();
            self.prompt(Purpose::WebAuth, Prompt::OpenUrl { url });
            self.set(TunnelState::Authenticating, "Finish signing in in your browser");
            return;
        }
        if let Some(r) = rest.strip_prefix("CR_TEXT:") {
            let (flags, text) = r.split_once(':').unwrap_or(("", r));
            self.prompt(Purpose::CrText, Prompt::Text { label: text.into(), echo: flags.contains('E') });
        }
    }

    /// Fills the outstanding `Need 'Auth'` request from whatever we have,
    /// prompting for what is missing, and answers once it is complete.
    async fn advance_auth(&mut self) {
        if self.auth.is_none() || self.pending.is_some() {
            return;
        }
        if let Some(c) = &self.crv1 {
            if let Some(resp) = &c.response {
                let (user, pass) = (c.username.clone(), format!("CRV1::{}::{}", c.state_id, resp));
                self.crv1 = None;
                self.last_plain = false;
                self.send_auth(&user, &pass).await;
            }
            return;
        }
        let saved = self.saved.clone().filter(|_| !self.saved_rejected);
        let req = self.auth.as_mut().unwrap();
        if req.username.is_none() || req.password.is_none() {
            match saved {
                Some((u, p)) => {
                    req.username = Some(u);
                    req.password = Some(p);
                }
                None => {
                    let message = self.auth_failed.then(|| "Sign-in failed. Check your username and password.".to_string());
                    let username = self.last_username.clone();
                    self.prompt(Purpose::Credentials, Prompt::Credentials { username, message });
                    return;
                }
            }
        }
        if let Some((text, echo, _)) = req.static_challenge.clone()
            && req.challenge_response.is_none() {
                self.prompt(Purpose::StaticChallenge, Prompt::Text { label: text, echo });
                return;
            }
        let req = self.auth.take().unwrap();
        self.last_plain = req.challenge_response.is_none();
        let (user, pass) = (req.username.unwrap(), req.password.unwrap());
        let pass = match (req.static_challenge, req.challenge_response) {
            (Some((_, _, true)), Some(r)) => format!("{pass}{r}"),
            (Some(_), Some(r)) => format!("SCRV1:{}:{}", B64.encode(&pass), B64.encode(&r)),
            _ => pass,
        };
        self.send_auth(&user, &pass).await;
    }

    async fn send_auth(&mut self, user: &str, pass: &str) {
        self.auth = None;
        self.send(&format!("username \"Auth\" {}", quote(user))).await;
        self.send(&format!("password \"Auth\" {}", quote(pass))).await;
        self.set(TunnelState::Authenticating, "Checking credentials");
    }

    async fn answer(&mut self, prompt_id: u64, answer: Answer) {
        let Some((pid, purpose)) = self.pending else { return };
        if pid != prompt_id {
            return;
        }
        if matches!(answer, Answer::Cancel) {
            self.clear_prompt();
            self.stopping = true;
            self.set(TunnelState::Disconnecting, "Cancelled");
            self.send("signal SIGTERM").await;
            return;
        }
        self.clear_prompt();
        match (purpose, answer) {
            (Purpose::Credentials, Answer::Credentials { username, password }) => {
                self.last_username = Some(username.clone());
                if let Some(req) = self.auth.as_mut() {
                    req.username = Some(username);
                    req.password = Some(password);
                }
                self.advance_auth().await;
            }
            (Purpose::StaticChallenge, Answer::Text { value }) => {
                if let Some(req) = self.auth.as_mut() {
                    req.challenge_response = Some(value);
                }
                self.advance_auth().await;
            }
            (Purpose::DynamicChallenge, Answer::Text { value }) => {
                if let Some(c) = self.crv1.as_mut() {
                    c.response = Some(value);
                }
                self.advance_auth().await;
            }
            (Purpose::PrivateKey, Answer::Text { value }) => {
                self.send(&format!("password \"Private Key\" {}", quote(&value))).await;
            }
            (Purpose::CrText, Answer::Text { value }) => {
                self.send(&format!("cr-response {}", B64.encode(value))).await;
            }
            _ => {}
        }
    }
}

/// Makes sure a free network adapter exists for one more tunnel. OpenVPN
/// needs one adapter per running tunnel and the MSI only creates one.
fn ensure_adapter(config: &str, active_tunnels: usize) {
    use std::os::windows::process::CommandExt;
    let Some(tapctl) = components::openvpn_bin_dir().map(|d| d.join("tapctl.exe")) else { return };
    let tap = config.lines().map(str::trim_start).any(|l| {
        l.starts_with("dev tap") || l.starts_with("dev-type tap") || l.starts_with("windows-driver tap-windows6") || l.starts_with("disable-dco")
    });
    let hwid = if tap { r"root\tap0901" } else { "ovpn-dco" };
    let Ok(out) = std::process::Command::new(&tapctl).args(["list", "--hwid", hwid]).creation_flags(CREATE_NO_WINDOW).output() else {
        return;
    };
    let count = String::from_utf8_lossy(&out.stdout).lines().filter(|l| !l.trim().is_empty()).count();
    if count < active_tunnels {
        let name = format!("Molehill {}", active_tunnels);
        info!("creating {hwid} adapter `{name}` ({count} available for {active_tunnels} tunnels)");
        let _ = std::process::Command::new(&tapctl)
            .args(["create", "--hwid", hwid, "--name", &name])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUSH: &str = "PUSH: Received control message: 'PUSH_REPLY,route-gateway 10.8.0.1,dns server 10 address 10.20.0.5,dns server 10 resolve-domains vpn.example.com,ifconfig 10.8.0.2 255.255.255.128'";
    const NO_SERVICE: &str = "DNS: could not talk to service: The handle is invalid.   [6]";

    fn up(w: &mut DnsWatch) {
        for line in ["UP", "ENV,dev_idx=6", "ENV,dev=OpenVPN Data Channel Offload", "ENV,tun_mtu=1420", "ENV,END"] {
            assert!(!w.updown(line));
        }
    }

    fn adapter() -> Option<Adapter> {
        Some(Adapter { name: "OpenVPN Data Channel Offload".into(), index: Some(6) })
    }

    #[test]
    fn dns_is_set_once_the_tunnel_is_up() {
        let mut w = DnsWatch::default();
        w.log("MANAGEMENT: CMD 'hold release'");
        w.log(PUSH);
        w.log(NO_SERVICE);
        up(&mut w);
        assert_eq!(w.connected(), Some(adapter()));
        assert_eq!(molehill_core::dns::openvpn("client\n", &w.pushed).unwrap().resolve_domains, vec!["vpn.example.com"]);
        // Only once per connection.
        assert_eq!(w.connected(), None);

        // Closing: OpenVPN logs the same line, then reports the adapter going.
        w.log(NO_SERVICE);
        assert!(!w.updown("DOWN"));
        assert!(!w.updown("ENV,dev=OpenVPN Data Channel Offload"));
        assert!(w.updown("ENV,END"));
        assert_eq!(w.connected(), None);
    }

    #[test]
    fn dns_comes_back_after_a_reconnect_that_keeps_the_adapter() {
        let mut w = DnsWatch::default();
        w.log(PUSH);
        w.log(NO_SERVICE);
        up(&mut w);
        assert_eq!(w.connected(), Some(adapter()));
        // persist-tun: DNS goes down and up again with no report at all.
        w.log(NO_SERVICE);
        w.log(PUSH);
        w.log(NO_SERVICE);
        assert_eq!(w.connected(), Some(adapter()));
    }

    #[test]
    fn nothing_to_do_when_openvpn_set_dns_itself() {
        let mut w = DnsWatch::default();
        w.log(PUSH);
        up(&mut w);
        assert_eq!(w.connected(), None);
    }

    #[test]
    fn a_long_reply_arrives_in_pieces_and_a_new_one_starts_over() {
        let mut w = DnsWatch::default();
        w.log("PUSH: Received control message: 'PUSH_REPLY,dns server 0 address 10.0.0.1,push-continuation 2'");
        w.log("PUSH: Received control message: 'PUSH_REPLY,dns search-domains corp.example,push-continuation 1'");
        assert_eq!(w.pushed, vec!["dns server 0 address 10.0.0.1", "dns search-domains corp.example"]);
        w.log("PUSH: Received control message: 'PUSH_REPLY,ping 10'");
        assert_eq!(w.pushed, vec!["ping 10"]);
    }
}
