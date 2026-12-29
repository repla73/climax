//! Event-driven transport around the one serialized canonical Authority.
//! Watchers are invalidation hints, never positive custody/admission caches.
use super::*;
use climax_coordinator::control::service::dispatch_frame_with_clock;
use climax_ipc::custody_watch::CustodyWatch;
use std::{collections::BTreeMap, future::poll_fn, sync::Arc, task::Poll};
use tokio::time::Instant;
mod realtime;
mod transport;

const FULL_COVERAGE: Duration = Duration::from_secs(5);

struct Listener {
    socket: Arc<OwnedSocket>,
    ready: tokio::net::UnixListener,
    route: Option<ApplicationListener>,
}
impl Listener {
    fn new(socket: OwnedSocket, route: Option<ApplicationListener>) -> Result<Self> {
        let ready = tokio::net::UnixListener::from_std(socket.listener.try_clone().map_err(|_| "transport")?)
            .map_err(|_| "transport")?;
        Ok(Self { socket: Arc::new(socket), ready, route })
    }
}
struct Accepted {
    stream: tokio::net::UnixStream,
    socket: Arc<OwnedSocket>,
    route: Option<ApplicationListener>,
}
async fn accept(listeners: &[&Listener], cursor: &mut usize) -> Result<Accepted> {
    poll_fn(|cx| {
        for offset in 0..listeners.len() {
            let index = (*cursor + offset) % listeners.len();
            let listener = listeners[index];
            match listener.ready.poll_accept(cx) {
                Poll::Ready(Ok((stream, _))) => {
                    *cursor = (index + 1) % listeners.len();
                    return Poll::Ready(Ok(Accepted { stream, socket: listener.socket.clone(), route: listener.route.clone() }));
                },
                Poll::Ready(Err(_)) => return Poll::Ready(Err("transport")),
                Poll::Pending => {},
            }
        }
        Poll::Pending
    }).await
}

/// Advance only a due absolute schedule. Activity/invalidation never restarts
/// the full-coverage interval, including when a queued event is always ready.
fn advance_sweep(next: &mut Instant, now: Instant) {
    while *next <= now { *next += FULL_COVERAGE; }
}

fn reconcile(core: &ControlAuthority, fixed: &[Listener], managed: &mut BTreeMap<String, Listener>) -> Result<bool> {
    let desired = core.configured_listeners();
    let before = managed.len();
    managed.retain(|_, listener| {
        let route = listener.route.as_ref().unwrap();
        desired.iter().any(|(path, uid, application)| path == &route.socket && uid == &route.uid && application == &route.application)
    });
    let mut changed = before != managed.len();
    for (path, uid, application) in desired {
        if fixed.iter().any(|listener| match &listener.route {
            Some(route) => route.socket == path || route.uid == uid || route.application == application,
            None => listener.socket.custody_paths()[0] == Path::new(&path),
        }) || managed.contains_key(&application) { continue; }
        // An unavailable provisioned parent is retried on the absolute sweep,
        // or after the next native request, never a fast background retry loop.
        if let Ok(socket) = OwnedSocket::bind(Path::new(&path), 0o660) {
            let route = ApplicationListener { socket: path, uid, application: application.clone() };
            managed.insert(application, Listener::new(socket, Some(route))?);
            changed = true;
        }
    }
    Ok(changed)
}

fn check_listeners(fixed: &[Listener], managed: &BTreeMap<String, Listener>) -> Result<()> {
    for listener in fixed.iter().chain(managed.values()) {
        listener.socket.check().map_err(|_| "protected_socket")?;
    }
    Ok(())
}
fn watch(core: &ControlAuthority, fixed: &[Listener], managed: &BTreeMap<String, Listener>, host: &Option<authority_model1::Endpoint>) -> Option<CustodyWatch> {
    let paths = fixed.iter().chain(managed.values()).flat_map(|listener| listener.socket.custody_paths())
        .chain(host.iter().flat_map(|host| host.custody_paths()))
        .chain(core.observation_custody_paths());
    CustodyWatch::open(paths).ok()
}
async fn changed(watch: &Option<CustodyWatch>) -> bool {
    match watch {
        Some(watch) => watch.changed().await.unwrap_or(true),
        None => std::future::pending().await,
    }
}
async fn host_event(host: &mut Option<authority_model1::Endpoint>) -> Result<authority_model1::Event> {
    match host {
        Some(host) => host.next().await,
        None => std::future::pending().await,
    }
}

fn dispatch(core: &mut ControlAuthority, mut request: transport::Request, active: bool, uncertainty: u64) {
    if request.reply.is_closed() { return; }
    let expected = request.route.as_ref().map_or(rustix::process::getuid().as_raw(), |route| route.uid);
    let result = (|| {
        require(active, "protected_socket")?;
        endpoint_peer(&request.socket, &request.peer, expected)?;
        let peer = LocalPeer::from_stream(&request.peer)?;
        let lane = match &request.route {
            None => Lane::Local,
            Some(route) => Lane::Application { uid: route.uid, application: &route.application },
        };
        let response = transport::Bytes(dispatch_frame_with_clock(core, &peer, lane, &mut request.bytes.0, || {
            endpoint_peer(&request.socket, &request.peer, expected)?;
            now(uncertainty)
        })?);
        endpoint_peer(&request.socket, &request.peer, expected)?;
        Ok(response)
    })();
    let _ = request.reply.send(result);
}

fn notify_ready(address: &Path) -> Result<()> {
    use std::os::unix::{ffi::OsStrExt, net::{SocketAddr, UnixDatagram}};
    let bytes = address.as_os_str().as_bytes();
    let target = if address.is_absolute() {
        SocketAddr::from_pathname(address)
    } else {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            let name = bytes.strip_prefix(b"@").filter(|name| !name.is_empty()).ok_or("notify_address")?;
            SocketAddr::from_abstract_name(name)
        }
        #[cfg(not(target_os = "linux"))]
        return Err("notify_address");
    }.map_err(|_| "notify_address")?;
    let channel = UnixDatagram::unbound().map_err(|_| "notify_failed")?;
    channel.set_write_timeout(Some(Duration::from_secs(1))).map_err(|_| "notify_failed")?;
    require(channel.send_to_addr(b"READY=1", &target).ok() == Some(7), "notify_failed")
}

#[cfg(test)]
#[test]
fn readiness_datagram_is_sent_only_to_a_supported_endpoint() {
    use std::os::unix::net::UnixDatagram;
    let path = std::env::temp_dir().join(format!("notify-{}", std::process::id()));
    let receiver = UnixDatagram::bind(&path).unwrap();
    receiver.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    assert!(notify_ready(Path::new("relative")).is_err());
    notify_ready(&path).unwrap();
    let mut data = [0; 16];
    let n = receiver.recv(&mut data).unwrap();
    assert_eq!(&data[..n], b"READY=1");
    std::fs::remove_file(path).unwrap();
}

pub(super) async fn serve(core: &mut ControlAuthority, sockets: Vec<(OwnedSocket, Option<ApplicationListener>)>,
    mut host: Option<authority_model1::Endpoint>, mut shutdown: authority_shutdown::Shutdown, uncertainty: u64) -> Result<()>
{
    let fixed = sockets.into_iter().map(|(socket, route)| Listener::new(socket, route)).collect::<Result<Vec<_>>>()?;
    let mut managed = BTreeMap::new();
    let mut transports = transport::Transports::new();
    let mut expiry = realtime::RealtimeExpiry::new()?;
    let mut next_sweep = Instant::now() + FULL_COVERAGE;
    let mut custody = None;
    let mut routes_dirty = true;
    let mut topology = String::new();
    let mut first = true;
    let mut cursor = 0;
    let result = async {
        loop {
            if shutdown.requested()? { return Ok(()); }
            // This gate precedes every dispatched event. Neither a saturated
            // mailbox nor a watcher/accept flood can postpone a due sweep.
            if Instant::now() >= next_sweep {
                core.check_observation_custody()?;
                check_listeners(&fixed, &managed)?;
                if let Some(host) = &mut host { host.check().await; }
                advance_sweep(&mut next_sweep, Instant::now());
                routes_dirty = true;
            }
            if host.as_ref().is_some_and(|host| host.idle_expiry_enabled()) {
                if let Some(deadline) = core.next_idle_expiry_ms() {
                    let time = now(0)?;
                    if deadline <= time.now_ms { core.process_idle_expiry(time)?; }
                }
                if expiry.arm(core.next_idle_expiry_ms())? {
                    // settime installs the requested timer even on ECANCELED.
                    // Observe that cancellation now, then revisit shutdown and
                    // sweep gates and rearm from the next canonical deadline.
                    core.process_idle_expiry(now(0)?)?;
                    continue;
                }
            } else { expiry.arm(None)?; }
            if topology != core.configured_listener_tag() {
                topology = core.configured_listener_tag().to_owned();
                routes_dirty = true;
            }
            if routes_dirty {
                let changed = reconcile(core, &fixed, &mut managed)?;
                if first || changed {
                    core.check_observation_custody()?;
                    check_listeners(&fixed, &managed)?;
                    custody = watch(core, &fixed, &managed, &host);
                    // Close the registration gap without trusting the watcher.
                    core.check_observation_custody()?;
                    check_listeners(&fixed, &managed)?;
                    if let Some(host) = &mut host { host.check().await; }
                }
                if first && !shutdown.requested()? && let Some(address) = std::env::var_os("NOTIFY_SOCKET") {
                    notify_ready(Path::new(&address))?;
                }
                first = false;
                routes_dirty = false;
            }
            let listeners = fixed.iter().chain(managed.values()).collect::<Vec<_>>();
            let accepting = transports.available();
            let active = transports.active();
            tokio::select! {
                result = shutdown.wait() => { result?; return Ok(()); },
                _ = tokio::time::sleep_until(next_sweep) => {},
                result = expiry.changed() => {
                    result?;
                    // A clock-set cancellation may leave the deadline in the
                    // future. Still enforce the live highwater on this wake;
                    // only an actual retained crossing may commit a new FLOOR.
                    if host.as_ref().is_some_and(|host| host.idle_expiry_enabled()) {
                        core.process_idle_expiry(now(0)?)?;
                    }
                },
                retire = changed(&custody) => {
                    core.check_observation_custody()?;
                    check_listeners(&fixed, &managed)?;
                    if let Some(host) = &mut host { host.check().await; }
                    if retire { custody = None; }
                },
                _ = transports.tasks.join_next(), if active => {},
                event = host_event(&mut host) => {
                    if shutdown.requested()? { return Ok(()); }
                    if let Some(host) = &mut host {
                        match event {
                            Ok(event) => { host.apply(core, event); },
                            Err(_) => host.check().await,
                        }
                    }
                },
                request = transports.receiver.recv() => {
                    if shutdown.requested()? { return Ok(()); }
                    if let Some(request) = request {
                        let active = listeners.iter().any(|listener| Arc::ptr_eq(&listener.socket, &request.socket));
                        dispatch(core, request, active, uncertainty);
                    }
                },
                accepted = accept(&listeners, &mut cursor), if accepting => {
                    if shutdown.requested()? { return Ok(()); }
                    transports.start(accepted?);
                },
            }
            // Cooperative handoff, not a guarantee of another task/IO poll.
            // Correctness rests on the owner gates and bounded work above;
            // this creates no idle wake and borrows no canonical state.
            tokio::task::yield_now().await;
        }
    }.await;
    // Terminal cleanup joins all owned I/O before socket guards can drop.
    transports.stop().await;
    if let Some(host) = &mut host { host.stop().await; }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn event_flood_never_moves_the_absolute_sweep_deadline() {
        let start = Instant::now();
        let mut next = start + FULL_COVERAGE;
        for _ in 0..10000 { advance_sweep(&mut next, start + Duration::from_secs(4)); }
        assert_eq!(next, start + FULL_COVERAGE);
        advance_sweep(&mut next, start + Duration::from_secs(5));
        assert_eq!(next, start + Duration::from_secs(10));
        advance_sweep(&mut next, start + Duration::from_secs(17));
        assert_eq!(next, start + Duration::from_secs(20));
    }
}
