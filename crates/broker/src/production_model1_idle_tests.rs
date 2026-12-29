//! Idle scheduling regressions. These assertions do not substitute for measured
//! installed-host CPU and request/revocation latency qualification.
use super::*;
use std::{
    future::Future,
    sync::{atomic::{AtomicU64, AtomicUsize, Ordering}, mpsc},
    task::{Context, Wake, Waker},
    time::Duration,
};

#[test]
fn observation_requires_the_exact_applied_acknowledgement_echo() {
    let ack = climax_host_channel::Signed { payload: vec![1, 2], signature: vec![3; 64] };
    applied_echo(&ack, Message::Applied(ack.clone())).unwrap();
    for changed in ["payload", "signature"] {
        let mut other = ack.clone();
        if changed == "payload" { other.payload.push(4); }
        else { other.signature[0] ^= 1; }
        assert_eq!(applied_echo(&ack, Message::Applied(other)).unwrap_err(), "acknowledgement_mismatch");
    }
    let publication = climax_host_channel::online::Publication {
        schema: "climax.online-policy-publication/1".into(), channel_binding: "current channel".into(),
        update: ack.clone(), policy: None,
    };
    // Receiving another identical publication never proves that the Authority
    // accepted the host's application acknowledgement on this connection.
    assert_eq!(applied_echo(&ack, Message::Policy(publication.clone())).unwrap_err(), "acknowledgement_mismatch");
    assert_eq!(applied_echo(&ack, Message::BoundedPolicy { publication, lease: Value::Null }).unwrap_err(),
        "acknowledgement_mismatch");
}

#[test]
fn recovery_work_is_selected_by_fresh_pending_original_owner_state() {
    let corpus: Value = serde_json::from_str(include_str!("../../../tests/conformance/climax/v1/corpus.json")).unwrap();
    let fixture = &corpus["fixtures"];
    let mut state = crate::store::MemoryStore::new(
        Record::from_value(fixture["plan"]["components"]["broker"].clone(), "component").unwrap(),
        vec![], true).unwrap().snapshot().unwrap();
    let supervisor = &fixture["plan"]["components"]["supervisor"];
    assert!(!pending_revocations(&state, supervisor, None, false));
    let plan = ResolvedPlan::restore(
        Record::from_value(fixture["plan"].clone(), "plan").unwrap(),
        Record::from_value(fixture["public-request"].clone(), "public-request").unwrap()).unwrap();
    state.operations.insert("retained-operation".into(), crate::store::Operation {
        plan, t0: Record::from_value(fixture["t0"].clone(), "t0").unwrap(),
        attempts: vec![], prestart: None, settlement: None, cancel_requested: false, retry_actor: None,
    });
    assert!(!pending_revocations(&state, supervisor, None, false));
    assert!(pending_revocations(&state, supervisor, None, true));
    state.operations.get_mut("retained-operation").unwrap().cancel_requested = true;
    assert!(pending_revocations(&state, supervisor, None, false));
    let mut other = supervisor.clone();
    other["store_uuid"] = json!("different-owner");
    assert!(!pending_revocations(&state, &other, None, false));
    state.operations.get_mut("retained-operation").unwrap().settlement =
        Some(Record::from_value(fixture["t2"].clone(), "t2").unwrap());
    assert!(!pending_revocations(&state, supervisor, None, false));
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let base = std::env::var_os("CLIMAX_TEST_ROOT").map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap());
        let root = base.join(format!("idle-policy-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        Self(root)
    }
    fn socket(&self) -> PathBuf { self.0.join("p.sock") }
}
impl Drop for Scratch {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}
fn peer(pid: u32) -> Value {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let ticks: u64 = stat.rsplit_once(')').unwrap().1.split_whitespace().nth(19).unwrap().parse().unwrap();
    json!({"pid":pid,"uid":rustix::process::geteuid().as_raw(),
        "gid":rustix::process::getegid().as_raw(),"start_ticks":ticks})
}
struct WakeCount(AtomicUsize);
impl Wake for WakeCount {
    fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
    fn wake_by_ref(self: &Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
}

#[test]
#[ignore = "requires non-root Linux and a socket-capable protected test root"]
fn idle_failure_wait_has_no_timer_wakes_and_survives_select_cancellation() {
    let root = Scratch::new();
    let mut server = PolicyServer::start(&root.socket(), &peer(std::process::id()),
        || Err("unexpected_policy_read".into())).unwrap();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let count = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut future = Box::pin(server.failure());
        assert!(future.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(count.0.load(Ordering::Relaxed), 0, "idle failure observer scheduled a timer wake");
        drop(future);
        for _ in 0..3 {
            assert!(tokio::time::timeout(Duration::from_millis(20), server.failure()).await.is_err());
            assert!(server.completion.is_some(), "cancelled wait discarded completion receiver");
        }
        server.cancel();
        assert_eq!(tokio::time::timeout(Duration::from_secs(1), server.failure()).await.unwrap(),
            "policy_server_stopped");
        assert!(server.worker.is_none(), "completion must retain guarded join before reporting");
    });
    server.stop().unwrap();
    assert!(!root.socket().exists());
}

#[test]
#[ignore = "requires non-root Linux and a socket-capable protected test root"]
fn completion_notification_reports_panics_without_periodic_polling() {
    use std::io::Write;
    let root = Scratch::new();
    let mut server = PolicyServer::start(&root.socket(), &peer(std::process::id()),
        || panic!("idle fixture callback panic")).unwrap();
    let mut client = UnixStream::connect(root.socket()).unwrap();
    let raw = canonical(&json!({"schema":"climax.current-policy-read/1","nonce":"11".repeat(32)})).unwrap();
    client.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
    client.write_all(&raw).unwrap();
    client.write_all(&0u32.to_be_bytes()).unwrap();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        assert_eq!(tokio::time::timeout(Duration::from_secs(1), server.failure()).await.unwrap(),
            "policy_server_panicked");
    });
    assert!(server.worker.is_none());
    assert_eq!(server.stop().unwrap_err(), "policy_server_panicked");
}

#[test]
#[ignore = "requires non-root Linux and a socket-capable test environment"]
fn policy_idle_poll_preserves_bounded_socket_custody_and_peer_death() {
    let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
    let pinned = Peer::pin(&peer(child.id())).unwrap();
    let (idle, _keep_idle) = UnixStream::pair().unwrap();
    let (cancelled, _keep_cancel) = UnixStream::pair().unwrap();
    let (done, completion) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = policy_poll(&idle, &cancelled, &pinned);
        done.send((result, pinned.alive())).unwrap();
        loop {
            let result = policy_poll(&idle, &cancelled, &pinned);
            let death = pinned.alive();
            if result.is_err() || death.is_err() {
                done.send((result, death)).unwrap();
                break;
            }
        }
    });
    let (result, alive) = completion.recv_timeout(Duration::from_secs(1)).unwrap();
    result.unwrap();
    alive.unwrap(); // idle timeout still permits a fresh socket custody check
    child.kill().unwrap();
    child.wait().unwrap();
    let (result, death) = completion.recv_timeout(Duration::from_secs(1)).unwrap();
    result.unwrap();
    assert_eq!(death.unwrap_err(), "peer_exited");
    worker.join().unwrap();
}
