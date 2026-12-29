#[path = "../../host-channel/tests/support/mod.rs"]
mod transport_support;
use climax_contracts::canonical::{canonical, committed, digest, hex, unhex};
use climax_coordinator::{store::Store, *};
use climax_host_channel::{transport::Channel, *};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use transport_support::Certificates;
fn fixture(name: &str) -> Value {
    serde_json::from_str::<Value>(include_str!(
        "../../../tests/conformance/climax/v1/corpus.json"
    ))
    .unwrap()["fixtures"][name]
        .clone()
}
fn path() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let root =
        PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("explicit synthetic root"));
    std::fs::create_dir_all(&root).unwrap();
    root.join(format!(
        "m12-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ))
}
fn clock(now: i64) -> Option<Clock> {
    Some(Clock {
        now_ms: now,
        skew_ms: 10,
        max_lifetime_ms: 10_000,
    })
}
struct Fixture {
    c: Coordinator,
    certs: Certificates,
    signing: SigningKey,
    host_key: SigningKey,
    hello: Hello,
    host: Channel<tokio::io::DuplexStream>,
    server: Channel<tokio::io::DuplexStream>,
    path: PathBuf,
}
impl Fixture {
    async fn new() -> Self {
        let certs = Certificates::new();
        let signing = SigningKey::ephemeral().unwrap();
        let host_key = SigningKey::ephemeral().unwrap();
        let path = path();
        let identity = Identity {
            id: "climax-coordinator-a".into(),
            generation: "1".into(),
        };
        let state = Snapshot::new(
            identity.clone(),
            "coordinator-key".into(),
            signing.public_key(),
            10_000,
            10,
        );
        let mut c = Coordinator::create_synthetic(&path, state, signing.clone()).unwrap();
        let enrollment = Enrollment {
            host: Identity {
                id: "host-a".into(),
                generation: "3".into(),
            },
            broker: Identity {
                id: "climax-broker-a".into(),
                generation: "7".into(),
            },
            key_ref: "host-key".into(),
            certificate_sha256: hash(certs.host.as_ref()),
            evidence_key: host_key.public_key(),
            membership_epoch: "2".into(),
            principal: fixture("identity")["principal"].clone(),
            ceiling: fixture("bounds"),
        };
        c.challenge("challenge-a".into(), 1000, clock(200)).unwrap();
        let proof = EnrollmentProof {
            coordinator: identity.clone(),
            enrollment: enrollment.clone(),
            challenge: "challenge-a".into(),
            expires_ms: 1000,
        };
        c.enroll(
            &proof,
            &host_key.sign(ENROLLMENT_DOMAIN, &proof).unwrap(),
            clock(200),
        )
        .unwrap();
        let (host, server) = certs.pair().await;
        let hello = Hello {
            versions: vec![VERSION],
            capabilities: CAPABILITIES.iter().map(|s| s.to_string()).collect(),
            coordinator: identity,
            host: enrollment.host,
            broker: enrollment.broker,
            membership_epoch: "2".into(),
            key_ref: "host-key".into(),
            nonce: "session-a".into(),
            channel_binding: host.peer().binding().into(),
            evidence_cursor: 0,
            outstanding: vec![],
        };
        c.connect(server.peer(), hello.clone()).unwrap();
        c.confirm_cursor("host-a", "session-a", 0).unwrap();
        c.inventory(
            "host-a",
            "session-a",
            Inventory {
                sequence: 1,
                observed_ms: 100,
                expires_ms: 9000,
                profiles: vec![fixture("bounds")["profile_digest"].as_str().unwrap().into()],
                capabilities: vec!["general.execute".into()],
            },
            clock(200),
        )
        .unwrap();
        Self {
            c,
            certs,
            signing,
            host_key,
            hello,
            host,
            server,
            path,
        }
    }
    fn route(&self, id: &str) -> Value {
        let mut route = fixture("coordinator-route");
        let mut delegation = fixture("delegation");
        route["child_operation"] = json!(id);
        delegation["child_operation"] = json!(id);
        delegation["nonce"] = json!(format!("nonce-{id}"));
        route["delegation_hex"] = json!(hex(&canonical(&delegation).unwrap()));
        route
    }
    fn signed_evidence(&self, id: &str, cursor: u64, unknown: bool) -> Signed {
        let child = &self.c.snapshot().children[id];
        let mut t2 = fixture(if unknown { "terminal-unknown-t2" } else { "t2" });
        t2["owner"]["operation_id"] = json!(id);
        t2["plan_digest"] = json!(child.plan_digest);
        let e = HostEvidence {
            host: self.hello.host.clone(),
            broker: self.hello.broker.clone(),
            key_ref: "host-key".into(),
            cursor,
            child: id.into(),
            plan_digest: child.plan_digest.clone(),
            t2: canonical(&t2).unwrap(),
        };
        self.host_key.sign(EVIDENCE_DOMAIN, &e).unwrap()
    }
    async fn reconnect(&mut self, nonce: &str, cursor: u64) -> Welcome {
        let (host, server) = self.certs.pair().await;
        let mut hello = self.hello.clone();
        hello.nonce = nonce.into();
        hello.channel_binding = host.peer().binding().into();
        hello.evidence_cursor = cursor;
        let welcome = self.c.connect(server.peer(), hello.clone()).unwrap();
        self.host = host;
        self.server = server;
        self.hello = hello;
        welcome
    }
}
#[tokio::test]
async fn membership_proof_approval_generation_version_and_capability_checks() {
    let mut f = Fixture::new().await;
    let before = f.c.floor();
    assert_eq!(
        f.c.challenge("challenge-a".into(), 1000, clock(200)),
        Err("replay")
    );
    let mut hello = f.hello.clone();
    hello.versions = vec![99];
    assert_eq!(
        f.c.connect(f.server.peer(), hello),
        Err("unsupported_version")
    );
    let mut hello = f.hello.clone();
    hello.capabilities.clear();
    assert_eq!(
        f.c.connect(f.server.peer(), hello),
        Err("unsupported_capability")
    );
    assert_eq!(f.c.floor(), before);
    f.c.partition("host-a", "session-a").unwrap();
    let mut hello = f.hello.clone();
    hello.host.generation = "2".into();
    hello.nonce = "other".into();
    assert_eq!(f.c.connect(f.server.peer(), hello), Err("stale_generation"));
    f.c.revoke_membership("host-a").unwrap();
    assert!(f.c.schedule(f.route("x"), clock(200)).is_err());
}
#[tokio::test]
async fn duplicate_broker_incarnation_quarantines_even_after_reopen() {
    let mut f = Fixture::new().await;
    let mut hello = f.hello.clone();
    hello.broker.generation = "8".into();
    hello.nonce = "clone".into();
    assert_eq!(
        f.c.connect(f.server.peer(), hello),
        Err("duplicate_incarnation")
    );
    assert!(f.c.snapshot().hosts["host-a"].quarantined);
    let floor = f.c.floor();
    drop(f.c);
    let c = Coordinator::open(&f.path, &f.hello.coordinator, &floor, f.signing).unwrap();
    assert!(c.snapshot().hosts["host-a"].quarantined);
}
#[tokio::test]
async fn duplicate_live_session_is_not_heartbeat_fencing() {
    let mut f = Fixture::new().await;
    let mut hello = f.hello.clone();
    hello.nonce = "concurrent".into();
    assert_eq!(
        f.c.connect(f.server.peer(), hello),
        Err("duplicate_incarnation")
    );
    assert_eq!(
        f.c.dispatch("host-a", "session-a", clock(200)),
        Err("disconnected")
    );
}
#[tokio::test]
async fn tls_exporter_and_enrollment_certificate_are_not_wire_assertions() {
    let mut f = Fixture::new().await;
    f.c.partition("host-a", "session-a").unwrap();
    let mut hello = f.hello.clone();
    hello.channel_binding = "0".repeat(64);
    assert_eq!(f.c.connect(f.server.peer(), hello), Err("authentication"));
    let other = Certificates::new();
    let (_h, s) = other.pair().await;
    let mut hello = f.hello.clone();
    hello.channel_binding = s.peer().binding().into();
    assert_eq!(f.c.connect(s.peer(), hello), Err("authentication"));
}
#[tokio::test]
async fn durable_nonce_and_child_ownership_prevent_cross_host_or_changed_replay() {
    let mut f = Fixture::new().await;
    let route = f.route("child");
    f.c.schedule(route.clone(), clock(200)).unwrap();
    assert_eq!(f.c.schedule(route.clone(), clock(200)), Err("owned_child"));
    let mut replay = f.route("other");
    let mut d = committed(&unhex(replay["delegation_hex"].as_str().unwrap()).unwrap()).unwrap();
    d["nonce"] = json!("nonce-child");
    replay["delegation_hex"] = json!(hex(&canonical(&d).unwrap()));
    assert_eq!(f.c.schedule(replay, clock(200)), Err("replay"));
    let first =
        f.c.dispatch("host-a", "session-a", clock(200))
            .unwrap()
            .unwrap();
    assert!(
        f.c.dispatch("host-a", "session-a", clock(200))
            .unwrap()
            .is_none()
    );
    let envelope: DelegatedRoute = first
        .verify(DELEGATION_DOMAIN, &f.signing.public_key())
        .unwrap();
    assert_eq!(envelope.route, route);
    assert_eq!(
        f.c.snapshot().children["child"].state,
        ChildState::Uncertain
    );
    let mut reassigned = route;
    reassigned["host_ref"] = json!("host-b");
    assert!(f.c.schedule(reassigned, clock(200)).is_err());
}
#[tokio::test]
async fn stale_inventory_expiry_revocation_and_untrusted_time_fail_closed() {
    let mut f = Fixture::new().await;
    let profile = fixture("bounds")["profile_digest"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(f.c.routes(&profile, clock(200)).unwrap().len(), 1);
    assert!(f.c.routes(&profile, clock(9000)).unwrap().is_empty());
    assert_eq!(f.c.schedule(f.route("a"), None), Err("untrusted_time"));
    assert_eq!(f.c.schedule(f.route("a"), clock(8000)), Err("expired"));
    let inv = f.c.snapshot().hosts["host-a"].inventory.clone().unwrap();
    assert_eq!(
        f.c.inventory("host-a", "session-a", inv, clock(200)),
        Err("stale_inventory")
    );
    f.c.schedule(f.route("a"), clock(200)).unwrap();
    f.c.control(ControlRequest {
        child: "a".into(),
        request_id: "r".into(),
        kind: ControlKind::Revoke,
    })
    .unwrap();
    assert!(
        f.c.dispatch("host-a", "session-a", clock(200))
            .unwrap()
            .is_none()
    );
    assert!(f.c.snapshot().children["a"].revocation_requested);
    assert!(!f.c.snapshot().children["a"].revocation_ack);
}
#[tokio::test]
async fn bounded_schedule_and_control_queues_have_independent_backpressure() {
    let mut f = Fixture::new().await;
    for n in 0..MAX_QUEUE {
        f.c.schedule(f.route(&format!("child-{n:02}")), clock(200))
            .unwrap();
    }
    assert_eq!(
        f.c.schedule(f.route("overflow"), clock(200)),
        Err("backpressure")
    );
    for n in 0..MAX_CONTROL {
        f.c.control(ControlRequest {
            child: "child-00".into(),
            request_id: format!("cancel-{n}"),
            kind: ControlKind::Cancel,
        })
        .unwrap();
    }
    assert_eq!(
        f.c.control(ControlRequest {
            child: "child-00".into(),
            request_id: "overflow".into(),
            kind: ControlKind::Cancel
        }),
        Err("backpressure")
    );
    let request = f.c.pending_controls("host-a")[0].clone();
    f.c.control_ack("host-a", "session-a", &request).unwrap();
    assert_eq!(f.c.parent("parent-a"), Ok("pending"));
    assert_eq!(
        f.c.snapshot().children["child-00"].state,
        ChildState::Queued
    );
}
#[tokio::test]
async fn lost_response_partition_reopen_queries_original_owner_without_redispatch() {
    let mut f = Fixture::new().await;
    f.c.schedule(f.route("child"), clock(200)).unwrap();
    let _lost = f.c.dispatch("host-a", "session-a", clock(200)).unwrap();
    let floor = f.c.floor();
    drop(f.c);
    f.c = Coordinator::open(&f.path, &f.hello.coordinator, &floor, f.signing.clone()).unwrap();
    assert_eq!(f.c.parent("parent-a"), Ok("outcome_unknown"));
    let welcome = f.reconnect("session-b", 0).await;
    assert_eq!(welcome.outstanding, vec!["child"]);
    assert_eq!(
        f.c.dispatch("host-a", "session-b", clock(200)),
        Err("cursor_gap")
    );
    f.c.confirm_cursor("host-a", "session-b", 0).unwrap();
    assert!(
        f.c.dispatch("host-a", "session-b", clock(200))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        f.c.schedule(f.route("child"), clock(200)),
        Err("owned_child")
    );
}
#[tokio::test]
async fn evidence_cursor_monotonicity_exact_replay_unknown_and_terminal_projection() {
    let mut f = Fixture::new().await;
    f.c.schedule(f.route("child"), clock(200)).unwrap();
    f.c.dispatch("host-a", "session-a", clock(200)).unwrap();
    let unknown = f.signed_evidence("child", 1, true);
    assert_eq!(f.c.evidence("host-a", "session-a", unknown.clone()), Ok(1));
    assert_eq!(f.c.parent("parent-a"), Ok("outcome_unknown"));
    assert_eq!(f.c.evidence("host-a", "session-a", unknown), Ok(1));
    let changed = f.signed_evidence("child", 1, false);
    assert_eq!(f.c.evidence("host-a", "session-a", changed), Err("replay"));
    let gap = f.signed_evidence("child", 3, false);
    assert_eq!(f.c.evidence("host-a", "session-a", gap), Err("cursor_gap"));
    f.c.seal_parent("parent-a").unwrap();
    let success = f.signed_evidence("child", 2, false);
    assert_eq!(f.c.evidence("host-a", "session-a", success.clone()), Ok(2));
    assert_eq!(f.c.parent("parent-a"), Ok("terminal_host_evidence"));
    assert_eq!(f.c.snapshot().children["child"].terminal, Some(success));
    f.c.partition("host-a", "session-a").unwrap();
    let welcome = f.reconnect("session-b", 1).await;
    assert_eq!(welcome.cursor, 2);
    assert_eq!(
        f.c.confirm_cursor("host-a", "session-b", 1),
        Err("cursor_gap")
    );
    f.c.confirm_cursor("host-a", "session-b", 2).unwrap();
}
#[tokio::test]
async fn coordinator_key_cannot_manufacture_host_terminal_truth() {
    let mut f = Fixture::new().await;
    f.c.schedule(f.route("child"), clock(200)).unwrap();
    f.c.dispatch("host-a", "session-a", clock(200)).unwrap();
    let e: HostEvidence = f
        .signed_evidence("child", 1, false)
        .verify(EVIDENCE_DOMAIN, &f.host_key.public_key())
        .unwrap();
    let fake = f.signing.sign(EVIDENCE_DOMAIN, &e).unwrap();
    assert_eq!(
        f.c.evidence("host-a", "session-a", fake),
        Err("authentication")
    );
    let mut e = e;
    e.host.generation = "4".into();
    let fake = f.host_key.sign(EVIDENCE_DOMAIN, &e).unwrap();
    assert_eq!(
        f.c.evidence("host-a", "session-a", fake),
        Err("authentication")
    );
    assert_eq!(f.c.parent("parent-a"), Ok("outcome_unknown"));
}
#[tokio::test]
async fn cancellation_ack_does_not_complete_an_uncertain_child() {
    let mut f = Fixture::new().await;
    f.c.schedule(f.route("child"), clock(200)).unwrap();
    f.c.dispatch("host-a", "session-a", clock(200)).unwrap();
    let r = ControlRequest {
        child: "child".into(),
        request_id: "cancel-1".into(),
        kind: ControlKind::Cancel,
    };
    f.c.control(r.clone()).unwrap();
    f.c.partition("host-a", "session-a").unwrap();
    assert_eq!(f.c.pending_controls("host-a"), vec![r.clone()]);
    f.reconnect("session-b", 0).await;
    f.c.control_ack("host-a", "session-b", &r).unwrap();
    assert_eq!(f.c.parent("parent-a"), Ok("outcome_unknown"));
    assert!(f.c.snapshot().children["child"].terminal.is_none());
}
#[tokio::test]
async fn dependency_requires_exact_authenticated_host_success() {
    let mut f = Fixture::new().await;
    f.c.schedule(f.route("first"), clock(200)).unwrap();
    f.c.dispatch("host-a", "session-a", clock(200)).unwrap();
    let signed = f.signed_evidence("first", 1, false);
    let e: HostEvidence = signed
        .verify(EVIDENCE_DOMAIN, &f.host_key.public_key())
        .unwrap();
    let t2 = committed(&e.t2).unwrap();
    let mut route = f.route("second");
    route["dependencies"] = json!([{"owner":t2["owner"],"required_settlement_digest":digest("settlement",&t2).unwrap()}]);
    let mut d = committed(&unhex(route["delegation_hex"].as_str().unwrap()).unwrap()).unwrap();
    d["dependencies_digest"] = json!(digest("dependencies", &route["dependencies"]).unwrap());
    route["delegation_hex"] = json!(hex(&canonical(&d).unwrap()));
    assert_eq!(
        f.c.schedule(route.clone(), clock(200)),
        Err("dependency_unsettled")
    );
    f.c.evidence("host-a", "session-a", signed).unwrap();
    f.c.schedule(route, clock(200)).unwrap();
}
#[tokio::test]
async fn store_single_writer_path_schema_and_restore_floor_are_enforced() {
    let f = Fixture::new().await;
    let floor = f.c.floor();
    assert!(
        Store::open(
            &f.path,
            &f.hello.coordinator,
            &floor,
            &f.signing.public_key()
        )
        .is_err()
    );
    let alias = path();
    std::os::unix::fs::symlink(&f.path, &alias).unwrap();
    assert!(
        Store::open(
            &alias,
            &f.hello.coordinator,
            &floor,
            &f.signing.public_key()
        )
        .is_err()
    );
    let host_dir = path();
    std::fs::create_dir(&host_dir).unwrap();
    std::fs::set_permissions(
        &host_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(host_dir.join("FORMAT"), b"climax.m04.synthetic/1\n").unwrap();
    let sentinel = host_dir.join("broker.sqlite3");
    std::fs::write(&sentinel, b"host-owned sentinel").unwrap();
    assert!(
        Store::open(
            &host_dir,
            &f.hello.coordinator,
            &floor,
            &f.signing.public_key()
        )
        .is_err()
    );
    assert_eq!(std::fs::read(sentinel).unwrap(), b"host-owned sentinel");
    drop(f.c);
    let invalid = store::Floor {
        revision: floor.revision + 100,
        digest: floor.digest.clone(),
    };
    assert!(
        Store::open(
            &f.path,
            &f.hello.coordinator,
            &invalid,
            &f.signing.public_key()
        )
        .is_err()
    );
    let conn = rusqlite::Connection::open(f.path.join("coordinator.sqlite3")).unwrap();
    conn.execute_batch("CREATE TABLE alien(value TEXT)")
        .unwrap();
    drop(conn);
    assert!(
        Store::open(
            &f.path,
            &f.hello.coordinator,
            &floor,
            &f.signing.public_key()
        )
        .is_err()
    );
}
#[tokio::test]
async fn worker_authenticates_handshake_and_preserves_db_thread_ownership() {
    let mut f = Fixture::new().await;
    f.c.partition("host-a", "session-a").unwrap();
    let worker = worker::Worker::start(f.c);
    let (mut host, server) = f.certs.pair().await;
    let mut hello = f.hello;
    hello.nonce = "worker-session".into();
    hello.channel_binding = host.peer().binding().into();
    let hello_message = Message::Hello(Box::new(hello));
    let (sent, established) = tokio::join!(
        host.send(&hello_message),
        worker::HostWorker::establish(server, worker.handle.clone())
    );
    sent.unwrap();
    let mut session = established.unwrap();
    let Message::Welcome(w) = host.receive().await.unwrap() else {
        panic!("welcome");
    };
    assert_eq!(w.version, VERSION);
    let (sent, step) = tokio::join!(host.send(&Message::CursorAck(0)), session.step(clock(200)));
    sent.unwrap();
    step.unwrap();
    session.close().await.unwrap();
    let c = worker.join().unwrap();
    assert!(
        !c.snapshot().hosts["host-a"]
            .session
            .as_ref()
            .unwrap()
            .connected
    );
}

// Adversarial offline writer: recompute a valid chain after an older retained
// floor, without going through Store::update or the live evidence endpoint.
// Recognize the seed's four-column history only to reproduce f01 on that subject.
fn append_forward(path: &std::path::Path, state: &Snapshot, key: Option<&SigningKey>) {
    let db = rusqlite::Connection::open(path.join("coordinator.sqlite3")).unwrap();
    let (revision, previous): (i64, String) = db
        .query_row(
            "SELECT revision,digest FROM history ORDER BY revision DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let bytes = canonical(&serde_json::to_value(state).unwrap()).unwrap();
    let mut chain = b"climax.m12.coordinator-history/1\0".to_vec();
    chain.extend(previous.as_bytes());
    chain.extend(&bytes);
    let digest = hash(&chain);
    let columns: i64 = db
        .query_row(
            "SELECT count(*) FROM pragma_table_info('history')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    if columns == 4 {
        db.execute(
            "INSERT INTO history VALUES(?1,?2,?3,?4)",
            rusqlite::params![revision + 1, previous, digest, bytes],
        )
        .unwrap();
    } else {
        assert_eq!(columns, 5);
        let binding: String = db
            .query_row("SELECT binding FROM identity", [], |r| r.get(0))
            .unwrap();
        let commitment = json!({"binding":binding,"owner":state.identity,"revision":revision+1,"previous":previous,"digest":digest});
        let signature = key
            .map(|k| {
                k.sign("climax.m12.coordinator-history-auth/1", &commitment)
                    .unwrap()
                    .signature
            })
            .unwrap_or_else(|| vec![0; 64]);
        db.execute(
            "INSERT INTO history VALUES(?1,?2,?3,?4,?5)",
            rusqlite::params![revision + 1, previous, digest, bytes, signature],
        )
        .unwrap();
    }
}

#[tokio::test]
async fn recovery_rejects_forged_forward_terminal_truth_even_with_coordinator_signature() {
    let mut f = Fixture::new().await;
    f.c.schedule(f.route("child"), clock(200)).unwrap();
    f.c.dispatch("host-a", "session-a", clock(200)).unwrap();
    f.c.seal_parent("parent-a").unwrap();
    let floor = f.c.floor();
    let mut candidate = f.c.snapshot().clone();
    let fake = Signed {
        payload: b"{}".to_vec(),
        signature: vec![0; 64],
    };
    let child = candidate.children.get_mut("child").unwrap();
    child.state = ChildState::Terminal;
    child.terminal = Some(fake.clone());
    let host = candidate.hosts.get_mut("host-a").unwrap();
    host.cursor = 1;
    host.evidence.insert(1, fake);
    drop(f.c);
    append_forward(&f.path, &candidate, Some(&f.signing));
    if let Ok(c) = Coordinator::open(&f.path, &f.hello.coordinator, &floor, f.signing) {
        panic!(
            "forged forward terminal accepted: {:?}",
            c.parent("parent-a")
        );
    }
}

#[tokio::test]
async fn recovery_rejects_forward_enrollment_evidence_authority_substitution() {
    let mut f = Fixture::new().await;
    f.c.schedule(f.route("child"), clock(200)).unwrap();
    f.c.dispatch("host-a", "session-a", clock(200)).unwrap();
    f.c.seal_parent("parent-a").unwrap();
    let floor = f.c.floor();
    let mut candidate = f.c.snapshot().clone();
    let e: HostEvidence = f
        .signed_evidence("child", 1, false)
        .verify(EVIDENCE_DOMAIN, &f.host_key.public_key())
        .unwrap();
    let substitute = SigningKey::ephemeral().unwrap();
    let fake = substitute.sign(EVIDENCE_DOMAIN, &e).unwrap();
    let host = candidate.hosts.get_mut("host-a").unwrap();
    host.enrollment.evidence_key = substitute.public_key();
    host.cursor = 1;
    host.evidence.insert(1, fake.clone());
    let child = candidate.children.get_mut("child").unwrap();
    child.state = ChildState::Terminal;
    child.terminal = Some(fake);
    drop(f.c);
    append_forward(&f.path, &candidate, Some(&f.signing));
    assert!(Coordinator::open(&f.path, &f.hello.coordinator, &floor, f.signing).is_err());
}

fn terminal_candidate(state: &mut Snapshot, signed: Signed, cursor: u64) {
    let host = state.hosts.get_mut("host-a").unwrap();
    host.cursor = cursor;
    host.evidence.insert(cursor, signed.clone());
    let child = state.children.get_mut("child").unwrap();
    child.state = ChildState::Terminal;
    child.terminal = Some(signed);
}

#[tokio::test]
async fn recovery_revalidates_original_host_t2_bindings_and_exact_cursor_projection() {
    for case in [
        "coordinator_signature",
        "wrong_domain",
        "altered_signature",
        "host",
        "host_generation",
        "broker",
        "broker_generation",
        "key_ref",
        "child",
        "plan",
        "t2_broker",
        "t2_generation",
        "t2_operation",
        "t2_plan",
        "t2_schema",
        "t2_noncanonical",
        "terminal_unknown",
        "cursor_zero",
        "cursor_gap",
        "orphan_terminal",
        "missing_terminal",
        "unprojected_terminal",
        "changed_terminal",
        "evidence_after_terminal",
    ] {
        let mut f = Fixture::new().await;
        f.c.schedule(f.route("child"), clock(200)).unwrap();
        f.c.dispatch("host-a", "session-a", clock(200)).unwrap();
        f.c.seal_parent("parent-a").unwrap();
        let floor = f.c.floor();
        let mut state = f.c.snapshot().clone();
        let mut e: HostEvidence = f
            .signed_evidence("child", 1, false)
            .verify(EVIDENCE_DOMAIN, &f.host_key.public_key())
            .unwrap();
        let mut t2 = committed(&e.t2).unwrap();
        match case {
            "host" => e.host.id = "other-host".into(),
            "host_generation" => e.host.generation = "4".into(),
            "broker" => e.broker.id = "other-broker".into(),
            "broker_generation" => e.broker.generation = "8".into(),
            "key_ref" => e.key_ref = "other-key".into(),
            "child" => e.child = "other-child".into(),
            "plan" => e.plan_digest = "f".repeat(64),
            "t2_broker" => t2["owner"]["broker_ref"] = json!("other-broker"),
            "t2_generation" => t2["owner"]["broker_generation"] = json!("8"),
            "t2_operation" => t2["owner"]["operation_id"] = json!("other-child"),
            "t2_plan" => t2["plan_digest"] = json!("f".repeat(64)),
            "t2_schema" => t2["alien"] = json!(true),
            "cursor_zero" => e.cursor = 0,
            "cursor_gap" => e.cursor = 2,
            _ => (),
        }
        e.t2 = canonical(&t2).unwrap();
        if case == "t2_noncanonical" {
            e.t2.insert(0, b' ');
        }
        let mut signed = match case {
            "coordinator_signature" => f.signing.sign(EVIDENCE_DOMAIN, &e).unwrap(),
            "wrong_domain" => f.host_key.sign(DELEGATION_DOMAIN, &e).unwrap(),
            "terminal_unknown" => f.signed_evidence("child", 1, true),
            _ => f.host_key.sign(EVIDENCE_DOMAIN, &e).unwrap(),
        };
        if case == "altered_signature" {
            signed.signature[0] ^= 1;
        }
        terminal_candidate(&mut state, signed, if case == "cursor_gap" { 2 } else { 1 });
        match case {
            "orphan_terminal" => {
                let h = state.hosts.get_mut("host-a").unwrap();
                h.evidence.clear();
                h.cursor = 0;
            }
            "missing_terminal" => state.children.get_mut("child").unwrap().terminal = None,
            "unprojected_terminal" => {
                let c = state.children.get_mut("child").unwrap();
                c.state = ChildState::Uncertain;
                c.terminal = None;
            }
            "changed_terminal" => {
                state.children.get_mut("child").unwrap().terminal =
                    Some(f.signed_evidence("child", 1, true))
            }
            "evidence_after_terminal" => {
                let h = state.hosts.get_mut("host-a").unwrap();
                h.cursor = 2;
                h.evidence.insert(2, f.signed_evidence("child", 2, true));
            }
            _ => (),
        }
        drop(f.c);
        // A valid coordinator signature deliberately bypasses the history-auth
        // defense to prove that host evidence remains independently mandatory.
        append_forward(&f.path, &state, Some(&f.signing));
        assert!(
            Coordinator::open(&f.path, &f.hello.coordinator, &floor, f.signing).is_err(),
            "{case}"
        );
    }
}

#[tokio::test]
async fn recovery_freezes_every_enrollment_authority_field() {
    for field in [
        "host_generation",
        "broker_generation",
        "key_ref",
        "certificate",
        "evidence_key",
        "epoch",
        "principal",
        "ceiling",
    ] {
        let f = Fixture::new().await;
        let floor = f.c.floor();
        let mut state = f.c.snapshot().clone();
        let enrollment = &mut state.hosts.get_mut("host-a").unwrap().enrollment;
        match field {
            "host_generation" => enrollment.host.generation = "4".into(),
            "broker_generation" => enrollment.broker.generation = "8".into(),
            "key_ref" => enrollment.key_ref = "other-key".into(),
            "certificate" => enrollment.certificate_sha256 = "f".repeat(64),
            "evidence_key" => {
                enrollment.evidence_key = SigningKey::ephemeral().unwrap().public_key()
            }
            "epoch" => enrollment.membership_epoch = "3".into(),
            "principal" => enrollment.principal["subject"] = json!("other-principal"),
            "ceiling" => enrollment.ceiling["limits"]["cpu_ms"] = json!(2000),
            _ => unreachable!(),
        }
        drop(f.c);
        append_forward(&f.path, &state, Some(&f.signing));
        assert!(
            matches!(
                Coordinator::open(&f.path, &f.hello.coordinator, &floor, f.signing),
                Err("quarantined")
            ),
            "{field}"
        );
    }
}

#[tokio::test]
async fn recovery_requires_authenticated_forward_history_and_independent_key_anchor() {
    for case in [
        "unsigned",
        "wrong_signer",
        "reused_signature",
        "wrong_reopen_key",
    ] {
        let f = Fixture::new().await;
        let floor = f.c.floor();
        let mut state = f.c.snapshot().clone();
        state.last_now_ms += 1; // Structurally valid monotonic coordinator-only truth.
        let other = SigningKey::ephemeral().unwrap();
        drop(f.c);
        let signing = match case {
            "unsigned" => None,
            "wrong_signer" => Some(&other),
            _ => Some(&f.signing),
        };
        append_forward(&f.path, &state, signing);
        if case == "reused_signature" {
            let db = rusqlite::Connection::open(f.path.join("coordinator.sqlite3")).unwrap();
            db.execute("UPDATE history SET signature=(SELECT signature FROM history WHERE revision=0) WHERE revision=(SELECT max(revision) FROM history)", []).unwrap();
        }
        let key = if case == "wrong_reopen_key" {
            other
        } else {
            f.signing
        };
        assert!(
            matches!(
                Coordinator::open(&f.path, &f.hello.coordinator, &floor, key),
                Err("authentication")
            ),
            "{case}"
        );
    }
}

#[tokio::test]
async fn recovery_rejects_legacy_unsigned_storage_instead_of_migrating_it() {
    for marker in [true, false] {
        let f = Fixture::new().await;
        let floor = f.c.floor();
        drop(f.c);
        if marker {
            std::fs::write(
                f.path.join("FORMAT"),
                b"climax.m12.coordinator.synthetic/1\n",
            )
            .unwrap();
        } else {
            let db = rusqlite::Connection::open(f.path.join("coordinator.sqlite3")).unwrap();
            db.pragma_update(None, "user_version", 1).unwrap();
        }
        assert!(Coordinator::open(&f.path, &f.hello.coordinator, &floor, f.signing).is_err());
    }
}

#[tokio::test]
async fn recovery_rejects_rewritten_retained_evidence_and_skipped_dispatch() {
    for rewrite in [false, true] {
        let mut f = Fixture::new().await;
        f.c.schedule(f.route("child"), clock(200)).unwrap();
        if rewrite {
            f.c.dispatch("host-a", "session-a", clock(200)).unwrap();
            f.c.evidence("host-a", "session-a", f.signed_evidence("child", 1, true))
                .unwrap();
        }
        let floor = f.c.floor();
        let mut state = f.c.snapshot().clone();
        terminal_candidate(&mut state, f.signed_evidence("child", 1, false), 1);
        drop(f.c);
        append_forward(&f.path, &state, Some(&f.signing));
        assert!(matches!(
            Coordinator::open(&f.path, &f.hello.coordinator, &floor, f.signing),
            Err("quarantined")
        ));
    }
}

#[tokio::test]
async fn recovery_adopts_authentic_unknown_and_terminal_commits_after_older_floor() {
    let mut f = Fixture::new().await;
    f.c.schedule(f.route("child"), clock(200)).unwrap();
    f.c.dispatch("host-a", "session-a", clock(200)).unwrap();
    f.c.seal_parent("parent-a").unwrap();
    let before_unknown = f.c.floor();
    let unknown = f.signed_evidence("child", 1, true);
    f.c.evidence("host-a", "session-a", unknown.clone())
        .unwrap();
    drop(f.c);
    f.c = Coordinator::open(
        &f.path,
        &f.hello.coordinator,
        &before_unknown,
        f.signing.clone(),
    )
    .unwrap();
    assert_eq!(f.c.parent("parent-a"), Ok("outcome_unknown"));
    assert_eq!(f.c.snapshot().hosts["host-a"].evidence[&1], unknown);
    let welcome = f.reconnect("session-b", 0).await;
    assert_eq!(welcome.cursor, 1);
    assert_eq!(welcome.outstanding, ["child"]);
    f.c.confirm_cursor("host-a", "session-b", 1).unwrap();
    assert!(
        f.c.dispatch("host-a", "session-b", clock(200))
            .unwrap()
            .is_none()
    );
    let before_terminal = f.c.floor();
    let terminal = f.signed_evidence("child", 2, false);
    f.c.evidence("host-a", "session-b", terminal.clone())
        .unwrap();
    drop(f.c);
    f.c = Coordinator::open(
        &f.path,
        &f.hello.coordinator,
        &before_terminal,
        f.signing.clone(),
    )
    .unwrap();
    assert_eq!(f.c.parent("parent-a"), Ok("terminal_host_evidence"));
    assert_eq!(f.c.snapshot().hosts["host-a"].cursor, 2);
    assert_eq!(f.c.snapshot().hosts["host-a"].evidence[&1], unknown);
    assert_eq!(f.c.snapshot().hosts["host-a"].evidence[&2], terminal);
    assert_eq!(f.c.snapshot().children["child"].terminal, Some(terminal));
    assert_eq!(
        f.c.schedule(f.route("child"), clock(200)),
        Err("owned_child")
    );
}
