//! Named-pipe server and the registry of running tunnels.
//!
//! Any interactive user can open the pipe, so the service records which user
//! opened each tunnel (their SID) and keeps one user's tunnels to themselves:
//! events for a tunnel reach only its owner, and commands for it are accepted
//! only from its owner.

use std::collections::{HashMap, VecDeque};
use std::os::windows::io::AsRawHandle;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use molehill_core::ipc::{self, Answer, ComponentInfo, Event, Prompt, Request, TunnelSpec, TunnelState, TunnelStatus};
use molehill_core::{APP_VERSION, paths};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{Notify, broadcast, mpsc};
use tracing::{info, warn};

use crate::{components, security, tunnel};

/// Caps that keep one interactive user from exhausting the SYSTEM service.
const MAX_TUNNELS_PER_OWNER: usize = 16;
const MAX_NAME: usize = 128;
/// A whole request line, generous enough for an inlined `.ovpn` with certs.
const MAX_LINE: usize = 1024 * 1024;
/// Per-client outbound queue. A client that stops reading (an app suspended
/// while the machine sleeps, say) is disconnected once it fills, and gets a
/// fresh snapshot when it reconnects instead of hours of stale events.
const OUT_QUEUE: usize = 1024;
/// How many ended tunnels' final statuses to keep, so the map can't grow for
/// the service's lifetime.
const MAX_ENDED: usize = 32;

pub enum TunnelCmd {
    Answer { prompt_id: u64, answer: Answer },
    SsoCallback { url: String },
    Disconnect,
}

/// A client's SID string (`S-1-5-…`); who owns a tunnel.
type Owner = String;

pub struct Manager {
    events: broadcast::Sender<Event>,
    inner: Mutex<Inner>,
}

struct Conn {
    tx: mpsc::UnboundedSender<TunnelCmd>,
    owner: Owner,
}

#[derive(Default)]
struct Inner {
    tunnels: HashMap<String, Conn>,
    /// Owner of every tunnel whose status we still hold; outlives `tunnels` so
    /// a final status still routes to its owner.
    owners: HashMap<String, Owner>,
    statuses: HashMap<String, TunnelStatus>,
    /// Ended tunnel ids, oldest first, for evicting old statuses.
    ended: VecDeque<String>,
    prompts: HashMap<String, (u64, Prompt)>,
    components: Option<(Instant, Vec<ComponentInfo>)>,
    installing: bool,
}

impl Manager {
    pub fn emit(&self, event: Event) {
        let _ = self.events.send(event);
    }

    pub fn set_status(&self, status: TunnelStatus) {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).statuses.insert(status.id.clone(), status.clone());
        self.emit(Event::Status(status));
    }

    pub fn show_prompt(&self, id: &str, prompt_id: u64, prompt: Prompt) {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).prompts.insert(id.to_string(), (prompt_id, prompt.clone()));
        self.emit(Event::Prompt { id: id.to_string(), prompt_id, prompt });
    }

    pub fn clear_prompt(&self, id: &str) {
        if let Some((prompt_id, _)) = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).prompts.remove(id) {
            self.emit(Event::PromptDone { id: id.to_string(), prompt_id });
        }
    }

    pub fn active_tunnels(&self) -> usize {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).tunnels.len()
    }

    /// Whether `owner` may see or command the tunnel `id`.
    fn owns(&self, id: &str, owner: &str) -> bool {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).owners.get(id).is_some_and(|o| o == owner)
    }

    fn tunnel_finished(&self, id: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.tunnels.remove(id);
        inner.prompts.remove(id);
        // Keep the owner and final status so the last Status routes, but bound
        // how many ended tunnels we remember.
        inner.ended.retain(|e| e != id);
        inner.ended.push_back(id.to_string());
        while inner.ended.len() > MAX_ENDED {
            if let Some(old) = inner.ended.pop_front() {
                inner.statuses.remove(&old);
                inner.owners.remove(&old);
            }
        }
    }

    /// Starts a tunnel for `owner`. A refusal is returned for the asking
    /// client alone, not broadcast to every user's app.
    fn connect(self: &Arc<Self>, owner: Owner, id: String, name: String, spec: TunnelSpec) -> Result<(), &'static str> {
        // The id names files under the service's run directory and the
        // network adapter: anyone on the machine can reach the pipe, so it
        // must not carry a path.
        if !valid_id(&id) {
            return Err("Rejected a connection with a malformed id.");
        }
        let name: String = name.chars().take(MAX_NAME).collect();
        let (tx, rx) = mpsc::unbounded_channel();
        {
            let mut inner = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.owners.get(&id).is_some_and(|o| o != &owner) {
                drop(inner);
                return Err("That connection belongs to another user.");
            }
            if inner.tunnels.contains_key(&id) {
                // Already running: tell the client where it stands, so a
                // resent Connect doesn't wait for a status that never comes.
                let st = inner.statuses.get(&id).cloned();
                drop(inner);
                if let Some(st) = st {
                    self.emit(Event::Status(st));
                }
                return Ok(());
            }
            if inner.installing {
                drop(inner);
                return Err("A component update is running, try again in a moment.");
            }
            if inner.tunnels.values().filter(|c| c.owner == owner).count() >= MAX_TUNNELS_PER_OWNER {
                drop(inner);
                return Err("Too many connections at once; disconnect one first.");
            }
            inner.ended.retain(|e| e != &id);
            inner.owners.insert(id.clone(), owner.clone());
            inner.tunnels.insert(id.clone(), Conn { tx, owner });
        }
        let mgr = self.clone();
        tokio::spawn(async move {
            // Runs even if the tunnel task panics, so the id is never stuck.
            let _guard = Finished { mgr: mgr.clone(), id: id.clone(), name: name.clone() };
            match spec {
                TunnelSpec::OpenVpn { config, username, password } => {
                    let creds = username.zip(password);
                    tunnel::openvpn::run(mgr.clone(), id.clone(), name, config, creds, rx).await;
                }
                TunnelSpec::OpenConnect { protocol, server, username, password, group, server_cert_pin, sso, auth } => {
                    let spec = tunnel::openconnect::Spec { protocol, server, username, password, group, pin: server_cert_pin, sso, auth };
                    tunnel::openconnect::run(mgr.clone(), id.clone(), name, spec, rx).await;
                }
            }
        });
        Ok(())
    }

    /// Sends a command to one tunnel, only if `owner` owns it.
    fn send(&self, owner: &str, id: &str, cmd: TunnelCmd) {
        let inner = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(conn) = inner.tunnels.get(id).filter(|c| c.owner == owner) {
            let _ = conn.tx.send(cmd);
        }
    }

    /// To the caller's own tunnels; the one waiting for the browser takes it.
    fn sso_callback(&self, owner: &str, url: String) {
        for conn in self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).tunnels.values().filter(|c| c.owner == owner) {
            let _ = conn.tx.send(TunnelCmd::SsoCallback { url: url.clone() });
        }
    }

    /// Disconnects the caller's own tunnels.
    fn disconnect_owned(&self, owner: &str) {
        for conn in self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).tunnels.values().filter(|c| c.owner == owner) {
            let _ = conn.tx.send(TunnelCmd::Disconnect);
        }
    }

    /// Disconnects every tunnel (service shutdown only).
    fn disconnect_all(&self) {
        for conn in self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).tunnels.values() {
            let _ = conn.tx.send(TunnelCmd::Disconnect);
        }
    }

    /// The caller's own tunnels and prompts, for the Welcome snapshot.
    fn snapshot(&self, owner: &str) -> (Vec<TunnelStatus>, Vec<(String, u64, Prompt)>) {
        let inner = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let owned = |id: &str| inner.owners.get(id).is_some_and(|o| o == owner);
        let statuses = inner.statuses.values().filter(|s| owned(&s.id)).cloned().collect();
        let prompts = inner.prompts.iter().filter(|(id, _)| owned(id)).map(|(id, (pid, p))| (id.clone(), *pid, p.clone())).collect();
        (statuses, prompts)
    }

    async fn components(self: &Arc<Self>, refresh: bool) -> Vec<ComponentInfo> {
        {
            let inner = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((at, items)) = &inner.components
                && !refresh && at.elapsed() < Duration::from_secs(6 * 3600) {
                    return items.clone();
                }
        }
        let items = tokio::task::spawn_blocking(components::query).await.unwrap_or_default();
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).components = Some((Instant::now(), items.clone()));
        items
    }

    fn install(self: &Arc<Self>, component: String) {
        {
            let mut inner = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.installing {
                return;
            }
            if !inner.tunnels.is_empty() {
                drop(inner);
                self.emit(Event::ComponentProgress {
                    component,
                    message: String::new(),
                    finished: true,
                    error: Some("Disconnect all VPNs first: the update replaces the network drivers.".into()),
                });
                return;
            }
            inner.installing = true;
        }
        let mgr = self.clone();
        tokio::spawn(async move {
            let progress_mgr = mgr.clone();
            let comp = component.clone();
            let result = tokio::task::spawn_blocking(move || {
                components::install(&comp, |message| {
                    progress_mgr.emit(Event::ComponentProgress {
                        component: comp.clone(),
                        message: message.to_string(),
                        finished: false,
                        error: None,
                    })
                })
            })
            .await
            .unwrap_or_else(|e| Err(anyhow::anyhow!("installer task crashed: {e}")));
            // Report what's installed now right away (local check, instant), so the
            // app never shows "not installed" after a successful install, then
            // refresh the latest versions online in the background.
            let previous = mgr.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).components.as_ref().map(|(_, c)| c.clone()).unwrap_or_default();
            let local = tokio::task::spawn_blocking(move || components::query_local(&previous)).await.unwrap_or_default();
            {
                let mut inner = mgr.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                inner.components = Some((Instant::now(), local.clone()));
                inner.installing = false;
            }
            mgr.emit(Event::Components { items: local });
            let (message, error) = match result {
                Ok(msg) => (msg, None),
                Err(e) => (String::new(), Some(format!("{e:#}"))),
            };
            mgr.emit(Event::ComponentProgress { component, message, finished: true, error });
            let items = mgr.components(true).await;
            mgr.emit(Event::Components { items });
        });
    }
}

/// The tunnel an event concerns, if any; `None` events (component state,
/// generic errors) go to every client.
fn event_tunnel_id(event: &Event) -> Option<&str> {
    match event {
        Event::Status(s) => Some(&s.id),
        Event::Prompt { id, .. } | Event::PromptDone { id, .. } | Event::AuthFailed { id } | Event::Stats { id, .. } | Event::Log { id, .. } => Some(id),
        Event::Welcome { .. } | Event::Components { .. } | Event::ComponentProgress { .. } | Event::Error { .. } => None,
    }
}

pub async fn run(shutdown: Arc<Notify>) -> Result<()> {
    info!("Molehill service {APP_VERSION} starting");
    let run_dir = paths::service_dir().join("run");
    security::private_dir(&run_dir)?;
    // Before the leftovers go: some of them say which DNS settings to undo.
    crate::dns::sweep();
    // Leftovers from a crash may contain management passwords.
    if let Ok(entries) = std::fs::read_dir(&run_dir) {
        for e in entries.flatten() {
            let _ = std::fs::remove_file(e.path());
        }
    }

    let (events, _) = broadcast::channel(256);
    let mgr = Arc::new(Manager { events, inner: Mutex::new(Inner::default()) });

    let mut server = create_pipe(true)?;
    loop {
        tokio::select! {
            res = server.connect() => {
                // A client that opens and drops the pipe at once (a probe,
                // an antivirus) fails this accept; it must not end the service.
                match res {
                    Ok(()) => {
                        let client = std::mem::replace(&mut server, create_pipe(false)?);
                        tokio::spawn(handle_client(client, mgr.clone()));
                    }
                    Err(e) => {
                        warn!("pipe accept failed: {e}");
                        server = create_pipe(false)?;
                    }
                }
            }
            _ = shutdown.notified() => break,
        }
    }

    // Long enough for openconnect's graceful stop (5 s Ctrl+C wait + 10 s
    // kill timer) to restore routes and DNS.
    info!("shutting down, closing {} tunnel(s)", mgr.active_tunnels());
    mgr.disconnect_all();
    for _ in 0..250 {
        if mgr.active_tunnels() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

fn create_pipe(first: bool) -> Result<NamedPipeServer> {
    let mut sa = security::pipe_attributes()?;
    let pipe = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(ipc::PIPE_NAME, &mut sa as *mut _ as *mut _)?
    };
    Ok(pipe)
}

async fn handle_client(pipe: NamedPipeServer, mgr: Arc<Manager>) {
    // Identify the user on the other end before anything else. Impersonation
    // touches the whole thread, so it runs on a blocking one.
    let raw = pipe.as_raw_handle() as isize;
    let owner = match tokio::task::spawn_blocking(move || security::pipe_client_sid(raw)).await {
        Ok(Ok(sid)) => sid,
        other => {
            warn!("could not identify a pipe client, closing it: {other:?}");
            return;
        }
    };

    let (read, mut write) = tokio::io::split(pipe);
    let (out_tx, mut out_rx) = mpsc::channel::<Event>(OUT_QUEUE);

    let mut events = mgr.events.subscribe();
    let fwd_tx = out_tx.clone();
    let fwd_owner = owner.clone();
    let fwd_mgr = mgr.clone();
    // Ends when this client can no longer be kept in sync; the connection is
    // then closed, so the app reconnects and starts again from a Welcome.
    let mut forward = tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(ev) => {
                    // A tunnel's events reach only its owner; ownerless events
                    // (component state, generic errors) reach everyone.
                    if let Some(id) = event_tunnel_id(&ev)
                        && !fwd_mgr.owns(id, &fwd_owner)
                    {
                        continue;
                    }
                    if fwd_tx.try_send(ev).is_err() {
                        warn!("a client stopped reading its events, closing it");
                        break;
                    }
                }
                // Missed events may include a status change; the app would
                // show a stale state from then on.
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    warn!("a client missed {n} events, closing it");
                    break;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    let writer = tokio::spawn(async move {
        while let Some(ev) = out_rx.recv().await {
            if write.write_all(ipc::encode(&ev).as_bytes()).await.is_err() {
                break;
            }
        }
    });

    let mut reader = BufReader::new(read);
    let mut line = Vec::new();
    loop {
        let read = tokio::select! {
            read = read_line_bounded(&mut reader, &mut line, MAX_LINE) => read,
            _ = &mut forward => break,
        };
        match read {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                warn!("dropping a client: {e}");
                break;
            }
        }
        let req: Request = match serde_json::from_slice(&line) {
            Ok(r) => r,
            Err(e) => {
                warn!("bad request: {e}");
                continue;
            }
        };
        match req {
            Request::Hello { version } => {
                info!("app {version} connected");
                let (tunnels, prompts) = mgr.snapshot(&owner);
                if out_tx.try_send(Event::Welcome { version: APP_VERSION.into(), tunnels }).is_err() {
                    break;
                }
                for (id, prompt_id, prompt) in prompts {
                    let _ = out_tx.try_send(Event::Prompt { id, prompt_id, prompt });
                }
            }
            Request::Connect { id, name, spec } => {
                info!("connect {name} ({id})");
                if let Err(message) = mgr.connect(owner.clone(), id, name, spec) {
                    let _ = out_tx.try_send(Event::Error { message: message.into() });
                }
            }
            Request::Disconnect { id } => mgr.send(&owner, &id, TunnelCmd::Disconnect),
            Request::DisconnectAll => mgr.disconnect_owned(&owner),
            Request::Answer { id, prompt_id, answer } => mgr.send(&owner, &id, TunnelCmd::Answer { prompt_id, answer }),
            Request::QueryComponents { refresh } => {
                let mgr = mgr.clone();
                let tx = out_tx.clone();
                tokio::spawn(async move {
                    let items = mgr.components(refresh).await;
                    let _ = tx.try_send(Event::Components { items });
                });
            }
            Request::InstallComponent { component } => mgr.install(component),
            Request::SsoCallback { url } => mgr.sso_callback(&owner, url),
        }
    }
    forward.abort();
    writer.abort();
}

/// Reads one `\n`-terminated line into `buf` (newline included), giving up if
/// it would exceed `max` bytes. `Ok(0)` is EOF.
async fn read_line_bounded<R: AsyncBufReadExt + Unpin>(reader: &mut R, buf: &mut Vec<u8>, max: usize) -> std::io::Result<usize> {
    buf.clear();
    loop {
        let (done, consumed) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                return Ok(buf.len());
            }
            match available.iter().position(|&b| b == b'\n') {
                Some(i) => {
                    buf.extend_from_slice(&available[..=i]);
                    (true, i + 1)
                }
                None => {
                    buf.extend_from_slice(available);
                    (false, available.len())
                }
            }
        };
        reader.consume(consumed);
        if buf.len() > max {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "request line too long"));
        }
        if done {
            return Ok(buf.len());
        }
    }
}

/// Helper for tunnel implementations.
pub fn status(id: &str, name: &str, state: TunnelState, detail: impl Into<String>) -> TunnelStatus {
    TunnelStatus { id: id.into(), name: name.into(), state, detail: detail.into(), local_ip: None, since_unix: None }
}

/// Profile ids are UUIDs (`profile::new_id`); nothing else is accepted.
fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Removes the tunnel from the registry when its task ends, however it ends.
struct Finished {
    mgr: Arc<Manager>,
    id: String,
    name: String,
}

impl Drop for Finished {
    fn drop(&mut self) {
        if std::thread::panicking() {
            warn!("{}: tunnel task panicked", self.name);
            self.mgr.set_status(status(&self.id, &self.name, TunnelState::Failed, "The tunnel stopped unexpectedly (see service.log)"));
        }
        self.mgr.tunnel_finished(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager() -> Arc<Manager> {
        let (events, _) = broadcast::channel(256);
        Arc::new(Manager { events, inner: Mutex::new(Inner::default()) })
    }

    fn register(mgr: &Arc<Manager>, id: &str, owner: &str) {
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut inner = mgr.inner.lock().unwrap();
        inner.owners.insert(id.into(), owner.into());
        inner.tunnels.insert(id.into(), Conn { tx, owner: owner.into() });
    }

    #[test]
    fn ids_cannot_carry_paths() {
        assert!(super::valid_id(&molehill_core::profile::new_id()));
        for bad in ["", r"..x", r"C:Windowsx", "a/b", "a b", "ß", &"a".repeat(65)] {
            assert!(!super::valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn a_tunnel_belongs_only_to_its_owner() {
        let mgr = manager();
        register(&mgr, "t1", "S-1-5-21-A");
        assert!(mgr.owns("t1", "S-1-5-21-A"));
        assert!(!mgr.owns("t1", "S-1-5-21-B"));
        assert!(!mgr.owns("unknown", "S-1-5-21-A"));
    }

    #[test]
    fn a_command_for_another_users_tunnel_is_dropped() {
        let mgr = manager();
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.inner.lock().unwrap();
            inner.owners.insert("t1".into(), "S-1-5-21-A".into());
            inner.tunnels.insert("t1".into(), Conn { tx, owner: "S-1-5-21-A".into() });
        }
        mgr.send("S-1-5-21-B", "t1", TunnelCmd::Disconnect);
        assert!(rx.try_recv().is_err(), "another user's Disconnect reached the tunnel");
        mgr.send("S-1-5-21-A", "t1", TunnelCmd::Disconnect);
        assert!(rx.try_recv().is_ok(), "the owner's Disconnect did not reach the tunnel");
    }

    #[test]
    fn another_users_connection_cannot_be_taken_over() {
        let mgr = manager();
        register(&mgr, "t1", "A");
        let mut events = mgr.events.subscribe();
        let spec = TunnelSpec::OpenVpn { config: String::new(), username: None, password: None };
        assert!(mgr.connect("B".into(), "t1".into(), "T".into(), spec).is_err());
        // The refusal is for B's app only, not broadcast to A's.
        assert!(events.try_recv().is_err());
        assert!(mgr.owns("t1", "A"));
    }

    #[test]
    fn disconnect_owned_leaves_other_users_alone() {
        let mgr = manager();
        let (txa, mut rxa) = mpsc::unbounded_channel();
        let (txb, mut rxb) = mpsc::unbounded_channel();
        {
            let mut inner = mgr.inner.lock().unwrap();
            inner.owners.insert("a".into(), "A".into());
            inner.tunnels.insert("a".into(), Conn { tx: txa, owner: "A".into() });
            inner.owners.insert("b".into(), "B".into());
            inner.tunnels.insert("b".into(), Conn { tx: txb, owner: "B".into() });
        }
        mgr.disconnect_owned("A");
        assert!(rxa.try_recv().is_ok());
        assert!(rxb.try_recv().is_err(), "DisconnectAll hit another user's tunnel");
    }

    #[test]
    fn snapshot_shows_only_your_own() {
        let mgr = manager();
        register(&mgr, "mine", "A");
        register(&mgr, "theirs", "B");
        mgr.set_status(status("mine", "Mine", TunnelState::Connected, ""));
        mgr.set_status(status("theirs", "Theirs", TunnelState::Connected, ""));
        let (statuses, _) = mgr.snapshot("A");
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].id, "mine");
    }

    #[test]
    fn ended_statuses_are_evicted_but_the_final_one_still_routes() {
        let mgr = manager();
        register(&mgr, "t", "A");
        mgr.set_status(status("t", "T", TunnelState::Failed, "done"));
        mgr.tunnel_finished("t");
        // The owner is kept right after finishing, so the final status routes.
        assert!(mgr.owns("t", "A"));
        // Many later tunnels push it out, bounding the map.
        for n in 0..MAX_ENDED + 5 {
            let id = format!("x{n}");
            register(&mgr, &id, "A");
            mgr.set_status(status(&id, "X", TunnelState::Failed, ""));
            mgr.tunnel_finished(&id);
        }
        let inner = mgr.inner.lock().unwrap();
        assert!(inner.statuses.len() <= MAX_ENDED);
        assert!(inner.owners.len() <= MAX_ENDED);
        assert!(!inner.owners.contains_key("t"), "the oldest ended tunnel was not evicted");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_client_that_stops_reading_is_disconnected() {
        // An app suspended while the machine sleeps: it said Hello, then
        // stopped reading. Once its queue is full the service must close the
        // pipe (the app then reconnects and resyncs), not keep it open with
        // nothing reaching it any more.
        use tokio::io::AsyncReadExt;
        use tokio::net::windows::named_pipe::ClientOptions;
        let name = format!(r"\\.\pipe\molehill-test-lag-{}", std::process::id());
        let server = ServerOptions::new().first_pipe_instance(true).create(&name).unwrap();
        let mut client = ClientOptions::new().security_qos_flags(0x0011_0000).open(&name).unwrap();
        server.connect().await.unwrap();
        let mgr = manager();
        let handler = tokio::spawn(handle_client(server, mgr.clone()));
        client.write_all(ipc::encode(&Request::Hello { version: APP_VERSION.into() }).as_bytes()).await.unwrap();
        // Ownerless events reach every client; paced so the per-client queue,
        // not the broadcast channel, is what overflows.
        let message = "x".repeat(1024);
        for _ in 0..40 {
            for _ in 0..100 {
                mgr.emit(Event::Error { message: message.clone() });
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
            if handler.is_finished() {
                break;
            }
        }
        tokio::time::timeout(Duration::from_secs(5), handler).await.expect("the service kept a client that stopped reading").unwrap();
        // Now the app wakes up: it drains what was buffered, then sees the end.
        let mut sink = Vec::new();
        // EOF or a broken pipe both mean closed; only hanging is wrong.
        let _ = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut sink)).await.expect("the pipe was left open");
        assert!(!sink.is_empty(), "nothing was delivered before the close");
    }

    #[tokio::test]
    async fn an_overlong_request_line_is_refused() {
        let mut data = vec![b'a'; 64];
        data.push(b'\n');
        let mut reader = BufReader::new(&data[..]);
        let mut buf = Vec::new();
        assert!(read_line_bounded(&mut reader, &mut buf, 16).await.is_err());

        let small = b"hello\n";
        let mut reader = BufReader::new(&small[..]);
        buf.clear();
        let n = read_line_bounded(&mut reader, &mut buf, 1024).await.unwrap();
        assert_eq!(n, 6);
        assert_eq!(&buf, b"hello\n");
    }
}
