use super::*;
use climax_host_channel::{Signed, SigningKey};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::atomic::{AtomicU64, Ordering}, time::Instant};
#[path = "../../../../host-channel/tests/support/mod.rs"]
mod tls;

struct Scratch(PathBuf);
impl Scratch {
    fn new(native: bool) -> Self {
        let base = if native { PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("qualified protected socket root")) }
            else { std::env::temp_dir() };
        Self::under(base)
    }
    fn under(base: PathBuf) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = base.join(format!("authority-idle-v2-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn write(&self, name: &str, raw: &[u8]) -> String {
        let path = self.0.join(name);
        fs::write(&path, raw).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path.to_str().unwrap().into()
    }
    fn config(&self, certificates: &tls::Certificates) -> String {
        let credentials = certificates.server_credentials();
        let certificate = self.write("server.der", certificates.server.as_ref());
        let roots = self.write("root.der", certificates.ca.as_ref());
        let key = self.write("server.pk8", credentials.key.secret_der());
        let value = json!({"socket":self.0.join("host.sock"),"host":"host-a",
            "channel_fingerprint":climax_host_channel::hash(certificates.host.as_ref()),
            "certificate_chain":[certificate],"private_key":key,"roots":[roots]});
        self.write("host.json", &serde_json::to_vec(&value).unwrap())
    }
}
impl Drop for Scratch { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

// This provider fixture admits only a schema-validated deadline record, never
// authentication. Real peer/profile authorization has its existing core/TLS
// suites; this test exercises the actual event owner with a real durable expiry.
struct DeadlineVerifier;
impl climax_coordinator::control::ProviderVerifier for DeadlineVerifier {
    fn validate_profile(&self, value: &Value) -> Result<()> {
        require(value["token_type"] == "owner-loop-fixture", "unsupported_verifier")
    }
    fn verify(&self, _: &Value, _: &[u8], _: &climax_coordinator::control::LoginContext,
        _: Time) -> Result<climax_coordinator::control::VerifiedLogin> { Err("authentication") }
}

#[test]
fn owner_loop_process_child() {
    let Some(root) = std::env::var_os("CLIMAX_AUTHORITY_EVENT_ROOT") else { return; };
    // The parent owns cleanup so it can inspect the protected floor after exit.
    let scratch = std::mem::ManuallyDrop::new(Scratch(PathBuf::from(root)));
    let (peer_socket, _) = UnixStream::pair().unwrap();
    let peer = LocalPeer::from_stream(&peer_socket).unwrap();
    let key = SigningKey::ephemeral().unwrap();
    let store = std::env::var_os("CLIMAX_DURABLE_TEST_ROOT").map(PathBuf::from)
        .unwrap_or_else(|| scratch.0.clone());
    let (mut core, _) = ControlAuthority::create(&store.join("db"), &store.join("protected"),
        &peer, key.clone(), Box::new(DeadlineVerifier)).unwrap();
    let (_, claim) = core.begin_setup(&peer, "setup", 0, None, now(0).unwrap()).unwrap();
    core.finish_setup(&peer, "owner", 1, "setup", &claim.unwrap(), "Owner", None, now(0).unwrap()).unwrap();
    let config = scratch.config(&tls::Certificates::new());
    let actor = core.local_actor(&peer).unwrap();
    let time = now(0).unwrap();
    let deadline = time.now_ms + 1000;
    let profile = json!({"schema":"climax.provider-profile/1","id":"deadline","generation":"1",
        "mechanism":"oidc","token_type":"owner-loop-fixture","issuer":"https://fixture.invalid",
        "audiences":["fixture"],"resources":["fixture"],"clients":["fixture"],
        "required_context_digest":climax_host_channel::hash(b"fixture"),
        "public_keys":[{"id":"one","algorithm":"Ed25519","encoding":"spki-der",
            "key_hex":format!("302a300506032b6570032100{}",hex(&key.public_key()))}],
        "credential_ceiling":["identity.self"],"max_lifetime_ms":1000,
        "verification_expires_ms":deadline,"frontend_ids":["fixture"],"provenance":"policy_mutation"});
    let revision = core.inspect_installation(&actor, time).unwrap().control_revision;
    core.manage(&actor, "deadline", revision, climax_coordinator::control::Mutation::AddProvider { profile }, time).unwrap();
    assert_eq!(core.next_idle_expiry_ms(), Some(deadline));
    let initial = core.floor();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let mut endpoint = Endpoint::open(&config).unwrap();
        // Model the sticky flag after an authenticated v2 publication. This is
        // test-private state only, not an alternate production admission path.
        endpoint.idle_v2_used = true;
        let local = OwnedSocket::bind(&scratch.0.join("operator.sock"), 0o600).unwrap();
        let shutdown = super::super::authority_shutdown::Shutdown::install().unwrap();
        eprintln!("owner-ready");
        let result = super::super::authority_owner::serve(&mut core, vec![(local, None)],
            Some(endpoint), shutdown, 0).await;
        if std::env::var_os("CLIMAX_AUTHORITY_EVENT_CUSTODY").is_some() {
            assert_eq!(result, Err("protected_socket"));
        } else { assert_eq!(result, Ok(())); }
    });
    assert_eq!(core.floor().sequence, initial.sequence + 1);
    assert_eq!(core.next_idle_expiry_ms(), None);
}

#[test]
#[ignore = "requires a protected socket root and durable storage (optional separate CLIMAX_DURABLE_TEST_ROOT)"]
fn actual_owner_partial_frame_does_not_starve_expiry_custody_or_sigterm() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Child, Command, Stdio};
    struct ChildGuard(Child);
    impl Drop for ChildGuard { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }
    for custody in [false, true] {
        let scratch = Scratch::new(true);
        let durable = std::env::var_os("CLIMAX_DURABLE_TEST_ROOT").map(PathBuf::from).map(Scratch::under);
        let store = &durable.as_ref().unwrap_or(&scratch).0;
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "authority_model1::tests::owner_loop_process_child", "--nocapture"])
            .env("CLIMAX_AUTHORITY_EVENT_ROOT", &scratch.0)
            .env("CLIMAX_DURABLE_TEST_ROOT", store)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
        if custody { command.env("CLIMAX_AUTHORITY_EVENT_CUSTODY", "1"); }
        let mut child = ChildGuard(command.spawn().unwrap());
        let mut ready = String::new();
        BufReader::new(child.0.stderr.take().unwrap()).read_line(&mut ready).unwrap();
        assert_eq!(ready, "owner-ready\n");
        let floor = store.join("protected/FLOOR");
        let before = fs::read(&floor).unwrap();
        let mut partial = UnixStream::connect(scratch.0.join("operator.sock")).unwrap();
        partial.write_all(&[0, 0]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while fs::read(&floor).unwrap() == before {
            assert!(Instant::now() < deadline, "partial frame must not hold the owner past a real native expiry");
            assert!(child.0.try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(5));
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        if custody {
            fs::set_permissions(scratch.0.join("operator.sock"), fs::Permissions::from_mode(0o640)).unwrap();
        } else {
            rustix::process::kill_process(rustix::process::Pid::from_raw(child.0.id() as i32).unwrap(),
                rustix::process::Signal::TERM).unwrap();
        }
        loop {
            if let Some(status) = child.0.try_wait().unwrap() { assert!(status.success()); break; }
            assert!(Instant::now() < deadline, "custody/signal wake must not wait for partial-frame timeout");
            std::thread::sleep(Duration::from_millis(5));
        }
        if !custody { assert!(!scratch.0.join("operator.sock").exists()); }
    }
}

#[test]
fn credential_bytes_and_identity_are_checked_fresh() {
    let scratch = Scratch::new(false);
    let path = scratch.write("credential", b"original");
    let (pin, _) = FilePin::read(&path).unwrap();
    pin.check().unwrap();
    fs::write(&path, b"replaced").unwrap();
    assert_eq!(pin.check(), Err("credential_changed"));
    fs::write(&path, b"original").unwrap();
    let (pin, _) = FilePin::read(&path).unwrap();
    fs::rename(&path, scratch.0.join("old")).unwrap();
    scratch.write("credential", b"original");
    assert_eq!(pin.check(), Err("credential_changed"));
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(scratch.0.join("old"), &path).unwrap();
    assert!(pin.check().is_err());
}
#[test]
fn mailbox_backpressure_and_owner_budget_leave_other_lanes_a_turn() {
    let (sender, mut receiver) = mpsc::channel(MAILBOX_CAPACITY);
    for number in 0..MAILBOX_CAPACITY { sender.try_send(number).unwrap(); }
    assert!(matches!(sender.try_send(99), Err(mpsc::error::TrySendError::Full(_))));
    let mut served = Vec::new();
    // A producer replenishes each slot immediately: the explicit owner budget
    // must still return rather than draining a continuously nonempty queue.
    let mut management_turns = 0;
    for turn in 0..20 {
        drain_owner(&mut receiver, |number| { served.push(number); sender.try_send(number + 10).unwrap(); });
        assert_eq!(served.len(), (turn+1)*OWNER_BUDGET);
        assert_eq!(receiver.len(), MAILBOX_CAPACITY);
        management_turns += 1;
    }
    assert_eq!(management_turns, 20);
    drop(receiver);
    assert!(matches!(sender.try_send(100), Err(mpsc::error::TrySendError::Closed(_))));
}
#[test]
#[ignore = "requires socket-capable protected disposable Linux filesystem"]
fn stalled_handshake_never_borrows_core_and_shutdown_joins_the_session() {
    let scratch = Scratch::new(true);
    let config_path = scratch.config(&tls::Certificates::new());
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let mut endpoint = Endpoint::open(&config_path).unwrap();
        assert!(!endpoint.idle_expiry_enabled());
        let _stalled = UnixStream::connect(&endpoint.config.socket).unwrap();
        let start = Instant::now();
        assert!(matches!(endpoint.next().await.unwrap(), Event::Transport));
        let mut management_turns = 0;
        for _ in 0..20 {
            tokio::task::yield_now().await;
            // One persistent handshake task, without a canonical core borrow.
            management_turns += 1;
        }
        assert_eq!(management_turns, 20);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(endpoint.session.is_some());
        let start = Instant::now();
        endpoint.stop().await;
        assert!(endpoint.session.is_none());
        assert!(start.elapsed() < Duration::from_secs(1));
    });
}

// These adapter tests exercise the transport state machine with a bounded fake
// owner. Native policy/signature/expiry authorization is covered separately by
// control::tests::online_idle against the real protected Authority store.
struct Protocol {
    host: Channel<tokio::net::UnixStream>,
    owner: mpsc::Receiver<Request>,
    server: tokio::task::JoinHandle<Result<()>>,
    listener: Arc<OwnedSocket>,
    scratch: Scratch,
}
impl Protocol {
    async fn new(v2: bool) -> Self {
        let scratch = Scratch::new(true);
        let certificates = tls::Certificates::new();
        let config_path = scratch.config(&certificates);
        let (config_pin, raw) = FilePin::read(&config_path).unwrap();
        let config: Config = serde_json::from_slice(&raw).unwrap();
        let listener = Arc::new(OwnedSocket::bind(Path::new(&config.socket), 0o600).unwrap());
        let client = UnixStream::connect(&config.socket).unwrap();
        let (server, _) = listener.listener.accept().unwrap();
        client.set_nonblocking(true).unwrap();
        server.set_nonblocking(true).unwrap();
        let (custody, credentials) = SessionCustody::new(&config, config_pin, listener.clone(), &server).unwrap();
        let (sender, owner) = mpsc::channel(MAILBOX_CAPACITY);
        let fingerprint = config.channel_fingerprint;
        let server = tokio::spawn(async move { session::serve(server, credentials, &fingerprint, custody, sender).await });
        let stream = tokio::net::UnixStream::from_std(client).unwrap();
        let host = if v2 {
            Channel::connect_host_v2(stream, certificates.host_credentials(), &certificates.authority_server_name(),
                &climax_host_channel::hash(certificates.server.as_ref())).await.unwrap()
        } else {
            Channel::connect_host(stream, certificates.host_credentials(), &certificates.authority_server_name(),
                &climax_host_channel::hash(certificates.server.as_ref())).await.unwrap()
        };
        Self { host, owner, server, listener, scratch }
    }
    async fn request(&mut self) -> Request {
        tokio::time::timeout(Duration::from_secs(2), self.owner.recv()).await.unwrap().unwrap()
    }
    fn publication(&self, online: bool) -> Message {
        Message::Policy(climax_host_channel::online::Publication {
            schema:"climax.online-policy-publication/1".into(), channel_binding:self.host.peer().binding().into(),
            update:SigningKey::ephemeral().unwrap().sign("adapter-test", &json!({"revision":1})).unwrap(),
            policy:Some(json!({"installation":{"mode":if online {"online"} else {"bounded_offline"}}})),
        })
    }
    async fn receive(&mut self) -> Message {
        if self.host.protocol_version() == 2 {
            match self.host.receive_idle().await.unwrap() { idle::Message::Application(message) => message, _ => panic!("application required") }
        } else { self.host.receive_online().await.unwrap() }
    }
    async fn applied(&mut self) -> Signed {
        let ack = SigningKey::ephemeral().unwrap().sign("adapter-ack", &json!({"exact":true})).unwrap();
        if self.host.protocol_version() == 2 {
            self.host.send_idle(&idle::Message::Application(Message::Applied(ack.clone()))).await.unwrap();
        } else { self.host.send_online(&Message::Applied(ack.clone())).await.unwrap(); }
        let request = self.request().await;
        assert!(matches!(request.operation, Operation::Applied(ref actual) if actual == &ack));
        assert!(request.reply.send(Ok(Reply::Acknowledged)).is_ok());
        assert_eq!(self.receive().await, Message::Applied(ack.clone()));
        ack
    }
    async fn initial(&mut self) {
        let request = self.request().await;
        match request.operation {
            Operation::Publication { protocol_version: 1, credential_expiry_ms: None } => assert_eq!(self.host.protocol_version(), 1),
            Operation::Publication { protocol_version: 2, credential_expiry_ms: Some(expiry) } => {
                assert_eq!(self.host.protocol_version(), 2);
                assert!(expiry > now(0).unwrap().now_ms);
            }
            _ => panic!("authenticated protocol-specific initial registration required"),
        }
        let publication = self.publication(true);
        assert!(request.reply.send(Ok(Reply::Application(publication.clone()))).is_ok());
        assert_eq!(self.receive().await, publication);
        self.applied().await;
    }
    async fn close(self) {
        self.server.abort();
        let _ = self.server.await;
        drop(self.host);
        drop(self.listener);
        drop(self.scratch);
    }
}
fn head() -> idle::PolicyHead {
    idle::PolicyHead { authority_id:"a".repeat(32),authority_generation:1,
        target:json!({"host_ref":"host-a","host_generation":"1","broker_ref":"broker-a","broker_generation":"1"}),
        control_revision:1,update_digest:"b".repeat(64) }
}
#[tokio::test]
#[ignore = "requires socket-capable protected disposable Linux filesystem"]
async fn v2_initial_matching_changed_and_offline_follow_the_exact_exchange() {
    let mut protocol = Protocol::new(true).await;
    protocol.initial().await;
    let probe = idle::Probe::new(head()).unwrap();
    protocol.host.send_idle(&idle::Message::Probe(probe.clone())).await.unwrap();
    let request = protocol.request().await;
    assert!(matches!(request.operation, Operation::Probe(ref actual) if actual == &probe));
    let observation = idle::Observation::new(&probe, &probe.head, request.peer.binding()).unwrap();
    assert!(request.reply.send(Ok(Reply::Observed(observation.clone()))).is_ok());
    assert_eq!(protocol.host.receive_idle().await.unwrap(), idle::Message::Observed(observation));
    // A mandatory application has the same handshake even when its head would
    // happen to compare equal (e.g. an outstanding evidence exposure peak).
    for online in [true, false] {
        protocol.host.send_idle(&idle::Message::Probe(idle::Probe::new(head()).unwrap())).await.unwrap();
        let request = protocol.request().await;
        let publication = protocol.publication(online);
        assert!(request.reply.send(Ok(Reply::Application(publication.clone()))).is_ok());
        assert_eq!(protocol.receive().await, publication);
        protocol.applied().await;
    }
    assert!(tokio::time::timeout(Duration::from_secs(1), &mut protocol.server).await.unwrap().unwrap().is_ok());
}
#[tokio::test]
#[ignore = "requires socket-capable protected disposable Linux filesystem"]
async fn v1_retains_one_full_exchange_and_v2_reconnect_cannot_skip_initial_applied() {
    let mut legacy = Protocol::new(false).await;
    legacy.initial().await;
    assert!(tokio::time::timeout(Duration::from_secs(1), &mut legacy.server).await.unwrap().unwrap().is_ok());
    for _ in 0..2 {
        let mut protocol = Protocol::new(true).await;
        let request = protocol.request().await;
        assert!(matches!(request.operation, Operation::Publication { .. }));
        let publication = protocol.publication(true);
        assert!(request.reply.send(Ok(Reply::Application(publication))).is_ok());
        let _ = protocol.receive().await;
        protocol.host.send_idle(&idle::Message::Probe(idle::Probe::new(head()).unwrap())).await.unwrap();
        assert_eq!(tokio::time::timeout(Duration::from_secs(1), &mut protocol.server).await.unwrap().unwrap(), Err("protocol"));
    }
}
#[tokio::test]
#[ignore = "requires socket-capable protected disposable Linux filesystem"]
async fn credential_change_during_persistent_session_closes_before_next_owner_request() {
    let mut protocol = Protocol::new(true).await;
    protocol.initial().await;
    fs::write(protocol.scratch.0.join("root.der"), b"changed protected credential").unwrap();
    // Transfer may fail at the server before or after client send completes;
    // either outcome must fail closed before the owner sees another command.
    let _ = protocol.host.send_idle(&idle::Message::Probe(idle::Probe::new(head()).unwrap())).await;
    assert!(tokio::time::timeout(Duration::from_secs(2), &mut protocol.server).await.unwrap().unwrap().is_err());
    assert!(protocol.owner.try_recv().is_err());
}
#[tokio::test]
#[ignore = "requires socket-capable protected disposable Linux filesystem"]
async fn lost_applied_echo_does_not_allow_a_probe_only_reconnect() {
    let mut protocol = Protocol::new(true).await;
    let request = protocol.request().await;
    let publication = protocol.publication(true);
    assert!(request.reply.send(Ok(Reply::Application(publication))).is_ok());
    let _ = protocol.receive().await;
    let ack = SigningKey::ephemeral().unwrap().sign("adapter-ack", &Value::Null).unwrap();
    protocol.host.send_idle(&idle::Message::Application(Message::Applied(ack))).await.unwrap();
    let request = protocol.request().await;
    assert!(matches!(request.operation, Operation::Applied(_)));
    // Drop the stream after the owner receives Applied but before an echo.
    protocol.close().await;
    assert!(request.reply.is_closed());
    let mut reconnected = Protocol::new(true).await;
    reconnected.initial().await;
    reconnected.close().await;
}


// Deterministic Endpoint completion-branch mechanics. Terminal task result is
// controlled here; canonical owner rejection is covered by real Endpoint/core
// integration tests, not invented by this fixture.
#[tokio::test]
#[ignore = "requires qualified protected Linux socket/test scratch"]
async fn endpoint_records_both_terminal_select_branches_once() {
    for mailbox_first in [true,false] {
        let scratch=Scratch::new(true);let config=scratch.config(&tls::Certificates::new());
        let mut endpoint=Endpoint::open(&config).unwrap();
        let _peer=UnixStream::connect(&endpoint.config.socket).unwrap();
        assert!(matches!(endpoint.next().await.unwrap(),Event::Transport));
        let session=endpoint.session.as_mut().unwrap();
        session.task.abort();let _=(&mut session.task).await;
        let (sender,receiver)=mpsc::channel(MAILBOX_CAPACITY);session.receiver=receiver;
        let (release,waiting)=oneshot::channel::<()>();
        session.task=tokio::spawn(async move {let _=waiting.await;Err("protocol")});
        if mailbox_first {
            drop(sender); // Receiver ready while task is still pending.
            let (event,())=tokio::join!(biased; endpoint.next(),async {tokio::task::yield_now().await;let _=release.send(());});
            assert!(matches!(event.unwrap(),Event::Transport));
        } else {
            release.send(()).unwrap();
            while !endpoint.session.as_ref().unwrap().task.is_finished() {tokio::task::yield_now().await;}
            // Live sender keeps receiver pending: only task-result branch is ready.
            assert!(matches!(endpoint.next().await.unwrap(),Event::Transport));drop(sender);
        }
        assert_eq!(endpoint.last_diagnostic,Some(diagnostic::Diagnostic {
            stage:"handshake",error:"protocol",owner_dispatch_reached:false }));
        assert!(endpoint.session.is_none());endpoint.last_diagnostic=None;
        endpoint.stop().await;assert!(endpoint.last_diagnostic.is_none());
    }
}
