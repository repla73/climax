//! Healthy-online observations are transport liveness, never new authority.
//! The original writer and its process clock outlive every idle connection.
use super::*;
use climax_host_channel::idle::PolicyHead;
#[path = "idle_exchange.rs"]
mod exchange;
pub(super) use exchange::Delivery;
use std::{os::unix::fs::FileTypeExt, sync::atomic::{AtomicBool, AtomicU64, Ordering}};

pub(super) const PROTOCOL: &str = "climax.online-idle/2";
pub(super) struct DiagnosticBudget(u8);
impl DiagnosticBudget {
    pub(super) fn new() -> Self { Self(2) }
    pub(super) fn available(&self) -> bool {self.0 > 0}
    pub(super) fn consume(&mut self) {self.0=self.0.saturating_sub(1);}
    pub(super) fn renew(&mut self) {self.0=2;}
}
pub(super) enum Progress<P, D> { Completed(P), Diagnostic(D) }
/// Always poll the retained work before consuming another diagnostic. The
/// surrounding owner loop still checks custody and maintenance first.
pub(super) async fn progress_before_diagnostic<P, D>(progress: P, diagnostic: D) -> Progress<P::Output, D::Output>
where P: std::future::Future, D: std::future::Future {
    tokio::select! { biased;
        result=progress=>Progress::Completed(result),
        message=diagnostic=>Progress::Diagnostic(message),
    }
}

pub(super) use crate::physical_client::maintenance_slice;

/// Always poll a due revocation first. Once a client is waiting, give the
/// attempt one bounded slice, not the entire physical reply deadline. An
/// idle owner can still finish a slow reply in the absence of contention.
pub(super) async fn cancellation_slice<D, A, T, R>(drain: D, queued: &mut Option<T>, accept: A) -> Option<R>
where D: std::future::Future<Output=R>, A: std::future::Future<Output=T> {
    tokio::pin!(drain);
    if queued.is_none() {
        tokio::select! { biased;
            result=&mut drain=>return Some(result),
            accepted=accept=>*queued=Some(accepted),
        }
    }
    maintenance_slice(drain).await
}

pub(super) fn selected(cfg: &Value) -> Result<bool> {
    let idle = match cfg.get("idle_protocol") {
        None => false,
        Some(value) if value == PROTOCOL => true,
        _ => return Err("unsupported_idle_protocol".into()),
    };
    match cfg.get("continuity_protocol") {
        None => Ok(idle),
        Some(value) if value == climax_host_channel::continuity::PROTOCOL => Ok(true),
        _ => Err("unsupported_continuity_protocol".into()),
    }
}

/// There is exactly one production native broker per process. This clock is
/// deliberately not held by Session: foreground v1 barriers close that session.
/// Tests use independent instances, never reset this process-owned floor.
pub(super) static CLOCK: LiveClock = LiveClock::new();
/// Called only after a validated candidate differs solely in its clock scalar.
pub(super) fn observed_time(now: u64) -> climax_contracts::Result<()> {
    if CLOCK.enabled.load(Ordering::SeqCst) && CLOCK.floor() >= now { Ok(()) }
    else { Err("untrusted_time") }
}
pub(super) struct LiveClock {
    enabled: AtomicBool,
    floor: AtomicU64,
}
impl LiveClock {
    pub(super) const fn new() -> Self {
        Self { enabled: AtomicBool::new(false), floor: AtomicU64::new(0) }
    }
    pub(super) fn enable(&self, floor: u64) {
        self.floor.fetch_max(floor, Ordering::SeqCst);
        self.enabled.store(true, Ordering::SeqCst);
    }
    pub(super) fn floor(&self) -> u64 {
        if self.enabled.load(Ordering::SeqCst) { self.floor.load(Ordering::SeqCst) } else { 0 }
    }
    pub(super) fn observe(&self, now: u64) -> Result<()> {
        if !self.enabled.load(Ordering::SeqCst) { return Ok(()); }
        self.floor.fetch_update(Ordering::SeqCst, Ordering::SeqCst,
            |floor| (now >= floor).then_some(now)).map_err(|_| "untrusted_time")?;
        Ok(())
    }
    /// A physical caller samples its time before IPC. Exposing a response-time
    /// sample as its required floor would reject an otherwise healthy request.
    pub(super) fn physical_view(&self, mut retained: Value, sampled_now: u64) -> Result<Value> {
        if !self.enabled.load(Ordering::SeqCst) { return Ok(retained); }
        let observed = self.floor();
        need(sampled_now >= observed, "untrusted_time")?;
        let durable = uint(&retained["last_now_ms"])?;
        need(sampled_now >= durable, "untrusted_time")?;
        retained["last_now_ms"] = json!(durable.max(observed));
        Ok(retained)
    }
}

#[derive(PartialEq, Eq)]
struct FilePin {
    path: String,
    inode: (u64, u64, u32, u32, u64),
    digest: String,
}
impl FilePin {
    fn capture(path: &Value) -> Result<Self> {
        let before = fs::symlink_metadata(text(path)?).map_err(err)?;
        let identity = |m: &fs::Metadata| (m.dev(), m.ino(), m.uid(), m.mode(), m.nlink());
        let mut bytes = private_bytes(path)?;
        let digest = raw_digest(&bytes);
        bytes.fill(0);
        let after = fs::symlink_metadata(text(path)?).map_err(err)?;
        need(identity(&before) == identity(&after), "credential_changed")?;
        Ok(Self { path: text(path)?.into(), inode: identity(&after), digest })
    }
    fn check(&self) -> Result<()> {
        need(*self == Self::capture(&json!(self.path))?, "credential_changed")
    }
}
struct CredentialsPin {
    files: Vec<FilePin>,
    socket: PathBuf,
    socket_inode: (u64, u64, u32, u32),
}
impl CredentialsPin {
    fn capture(cfg: &Value) -> Result<Self> {
        let c = &cfg["channel"];
        let mut paths = vec![&cfg["signing_key"], &c["private_key"]];
        for name in ["certificate_chain", "roots"] {
            let entries = c[name].as_array().ok_or("schema_invalid")?;
            need(!entries.is_empty() && entries.len() <= 8, "authentication")?;
            paths.extend(entries);
        }
        let files = paths.into_iter().map(FilePin::capture).collect::<Result<Vec<_>>>()?;
        let socket = PathBuf::from(text(&c["socket"])?);
        ipc::private_root(socket.parent().ok_or("unsafe_root")?)?;
        let m = fs::symlink_metadata(&socket).map_err(err)?;
        need(m.file_type().is_socket() && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o077 == 0, "unsafe_endpoint")?;
        Ok(Self { files, socket, socket_inode: (m.dev(), m.ino(), m.uid(), m.mode()) })
    }
    fn check(&self) -> Result<()> {
        for file in &self.files { file.check()?; }
        ipc::private_root(self.socket.parent().ok_or("unsafe_root")?)?;
        let m = fs::symlink_metadata(&self.socket).map_err(err)?;
        need(!m.file_type().is_symlink()
            && self.socket_inode == (m.dev(), m.ino(), m.uid(), m.mode()), "endpoint_changed")
    }
}
struct Session {
    channel: Channel<tokio::net::UnixStream>,
    credentials: CredentialsPin,
    head: Option<PolicyHead>,
}
impl Session {
    async fn connect(cfg: &Value) -> Result<Self> {
        let credentials = CredentialsPin::capture(cfg)?;
        let channel = connect(cfg, true).await?;
        credentials.check()?;
        Ok(Self { channel, credentials, head: None })
    }
}
#[derive(Default)]
pub(super) struct Background {
    session: Option<Session>,
    /// Set before the application call, since an echo failure cannot undo it.
    pub(super) may_have_written: bool,
}
impl Background {
    pub(super) fn close(&mut self) { self.session = None; }
    pub(super) async fn poll(&mut self, runtime: &disk::RuntimePin,
        broker: &mut Broker<Durable>, cfg: &Value, offline: bool, host: &Host, selected_policy: &Mutex<SelectedPolicy>) -> Result<Delivery>
    {
        self.may_have_written = false;
        if !selected(cfg)? || offline || runtime.recovery_only() {
            self.close();
            self.may_have_written = true;
            return refresh_background(runtime, broker, cfg, offline, selected_policy).await.map(Delivery::Applied);
        }
        // Enrollment is mutable protected input, distinct from package custody.
        // Revalidate it around the observation instead of caching old readiness.
        if !host.fresh().is_ok_and(|fresh| fresh == host.e) {
            self.close();
            return Err("stale_enrollment".into());
        }
        let result = self.poll_online(runtime, broker, cfg, selected_policy).await;
        if !host.fresh().is_ok_and(|fresh| fresh == host.e) {
            self.close();
            return Err("stale_enrollment".into());
        }
        if result.is_err() { self.close(); }
        result
    }
    async fn poll_online(&mut self, runtime: &disk::RuntimePin,
        broker: &mut Broker<Durable>, cfg: &Value, selected_policy: &Mutex<SelectedPolicy>) -> Result<Delivery>
    {
        if self.session.is_none() { self.session = Some(Session::connect(cfg).await?); }
        let Session { channel, credentials, head } = self.session.as_mut().ok_or("unready")?;
        let may_have_written = &mut self.may_have_written;
        if channel.protocol_version() == 3 { runtime.require_dispatch("session-continuity/3")?; }
        let broker = std::cell::RefCell::new(broker);
        let (delivery, close) = exchange::exchange_with_resolution(channel, head, |channel| {
            credentials.check()?;
            channel.check_session_identity().map_err(err)?;
            // The process clock outlives this connection; never serialize an
            // eligible idle observation or reset its highwater on stream close.
            time(uint(&cfg["clock_uncertainty_ms"])?)?;
            Ok(())
        }, |publication, peer| {
            runtime.require_dispatch("session-continuity/3")?;
            selected_policy.lock().map_err(|_| "unready")?.begin_application();
            let now = time(uint(&cfg["clock_uncertainty_ms"])?)?;
            broker.borrow().retained_session_query(publication, peer, now,
                now.now_ms.checked_add(5_000).ok_or("untrusted_time")?).map_err(err)
        }, |publication, lease, peer, resolution| {
            // Exposure draining retains the full protected application path.
            runtime.require_dispatch("broker.native-policy/1")?;
            let key = signing(&cfg["signing_key"])?;
            let now = time(uint(&cfg["clock_uncertainty_ms"])?)?;
            *may_have_written = true;
            selected_policy.lock().map_err(|_| "unready")?.begin_application();
            let mut broker = broker.borrow_mut();
            let revision = broker.store().snapshot()?.revision();
            let ack = broker.apply_native_policy_with_required_continuity(revision,
                publication, lease, peer, &key, now, resolution, required_continuity(cfg)?).map_err(err)?;
            Ok(ack)
        }).await?;
        // Negative lifecycle application/echo has completed; never advertise it
        // as positive indexed readiness during an explicit migration.
        if required_continuity(cfg)?.is_some() {
            let snapshot = broker.borrow().store().snapshot()?;
            let policy = snapshot.native_policy().ok_or("indexed_continuity_required")?;
            need(policy["session_continuity_version"] == 3
                && policy["selected"]["update"]["mode"] == "online"
                && policy["selected"]["update"]["maintenance"] == false, "indexed_continuity_required")?;
        }
        if close { self.close(); }
        Ok(delivery)
    }
}

#[cfg(test)]
#[path = "production_model1_v2_tests.rs"]
mod tests;
