//! Real durable owners and shared production v2 dispatch/exchange, using a small
//! fixture and simulated application time. TLS identity still uses real time;
//! this is not a 24-hour kernel, credential-lifetime or daemon CPU measurement.
use super::*;
use climax_host_channel::idle::{Message as IdleMessage, PolicyHead};
use std::{collections::BTreeMap, path::Path, time::Duration};

#[path = "../bin/authority_model1/dispatch.rs"]
mod authority_dispatch;
#[path = "../../../broker/src/idle_exchange.rs"]
mod broker_exchange;
use authority_dispatch::{Operation, Reply};

const START: u64 = 10_000;
const SETTLED: u64 = START + 60_000; // Existing fixture entitlement expiry.
const DAY: u64 = 24 * 60 * 60 * 1_000;
const PROBES: u64 = DAY / 500;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Evidence {
    broker_writes: (u64, u64, u64),
    authority_writes: (u64, u64, u64),
    broker_history: (u64, u64),
    authority_history: (u64, u64),
    broker_floor: climax_broker::sqlite::RecoveryFloor,
    authority_floor: crate::store::control::ControlFloor,
    files: BTreeMap<String, (u64, String)>,
}
fn delta(after: (u64, u64, u64), before: (u64, u64, u64)) -> (u64, u64, u64) {
    (after.0.checked_sub(before.0).unwrap(), after.1.checked_sub(before.1).unwrap(),
        after.2.checked_sub(before.2).unwrap())
}
fn file_evidence(root: &Path) -> BTreeMap<String, (u64, String)> {
    let mut files = BTreeMap::new();
    for name in ["broker/broker.sqlite3", "broker/broker.sqlite3-wal",
        "db/coordinator.sqlite3", "db/coordinator.sqlite3-wal",
        "broker-floor.json", "protected/FLOOR"] {
        match fs::read(root.join(name)) {
            Ok(raw) => { files.insert(name.into(), (raw.len() as u64, raw_digest(&raw))); },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && name.ends_with("-wal") => {},
            Err(error) => panic!("cannot observe {name}: {error}"),
        }
    }
    assert!(files.values().map(|(size, _)| *size).sum::<u64>() < 16 * 1024 * 1024,
        "the regression must keep a small real history, not manufacture a large fixture");
    files
}

struct IdleOwners {
    online: Online,
    certificates: tls::Certificates,
    head: Option<PolicyHead>,
}
impl IdleOwners {
    async fn new() -> Self {
        let (online, certificates) = Online::setup_with_certificates("restricted", START).await;
        let mut owners = Self { online, certificates, head: None };
        owners.reconnect(START).await;
        owners
    }
    fn evidence(&self) -> Evidence {
        Evidence {
            broker_writes: self.online.b.store().observations(),
            authority_writes: self.online.f.c.store.observations(),
            broker_history: self.online.b.store().history_totals().unwrap(),
            authority_history: self.online.f.c.store.history_totals().unwrap(),
            broker_floor: self.online.b.store().floor().unwrap(),
            authority_floor: self.online.f.c.floor(),
            files: file_evidence(&self.online.f.root),
        }
    }
    async fn reconnect(&mut self, now: u64) {
        let cert = &self.certificates;
        let (host, server) = tokio::net::UnixStream::pair().unwrap();
        let server_hash = hash(cert.server.as_ref());
        let host_hash = hash(cert.host.as_ref());
        let name = cert.authority_server_name();
        let (host, server) = tokio::join!(
            Channel::connect_host_v2(host, cert.host_credentials(), &name, &server_hash),
            Channel::accept_host_versioned(server, cert.server_credentials(), &host_hash),
        );
        self.online.host = host.unwrap();
        self.online.server = server.unwrap();
        assert_eq!(self.online.host.protocol_version(), 2);
        assert_eq!(self.online.server.protocol_version(), 2);
        self.head = None;
        assert!(self.tick(now).await, "each new connection must perform a full application");
    }
    async fn tick(&mut self, now_ms: u64) -> bool {
        self.online.material.now.set(now_ms);
        let initial = self.head.is_none();
        let Online { f, b, host_key, host, server, .. } = &mut self.online;
        let now = Time { now_ms, uncertainty_ms: 0 };
        // Exercise the canonical finite-expiry maintenance path as well as the
        // probe path. Neither is replaced with a mocked no-op decision.
        f.c.process_idle_expiry(now).unwrap();
        let owner = async {
            server.check_session_identity().unwrap();
            let operation = if initial {
                let expiry = server.session_expiry_ms().unwrap();
                assert!(expiry > SETTLED + DAY);
                Operation::Publication { protocol_version: 2, credential_expiry_ms: Some(expiry) }
            } else {
                let IdleMessage::Probe(probe) = server.receive_idle().await.unwrap() else {
                    panic!("v2 probe required");
                };
                Operation::Probe(probe)
            };
            // This is the exact canonical dispatch function called by the
            // production endpoint, not a fixture-supplied Observed/allow flag.
            match authority_dispatch::dispatch(&mut f.c, "host-a", server.peer(), operation, now).unwrap() {
                Reply::Observed(observed) => {
                    server.send_idle(&IdleMessage::Observed(observed)).await.unwrap();
                },
                Reply::Application(message) => {
                    server.send_idle(&IdleMessage::Application(message)).await.unwrap();
                    let IdleMessage::Application(Message::Applied(ack)) = server.receive_idle().await.unwrap() else {
                        panic!("protected Applied acknowledgement required");
                    };
                    assert!(matches!(authority_dispatch::dispatch(&mut f.c, "host-a", server.peer(),
                        Operation::Applied(ack.clone()), now).unwrap(), Reply::Acknowledged));
                    server.send_idle(&IdleMessage::Application(Message::Applied(ack))).await.unwrap();
                },
                Reply::Acknowledged | Reply::Resolved(_) => panic!("unexpected acknowledgement before application"),
            }
            server.check_session_identity().unwrap();
        };
        let mut applied = false;
        let broker = broker_exchange::exchange_with_resolution(host, &mut self.head, |channel| {
            channel.check_session_identity().map_err(str::to_owned)
        }, |_, _| panic!("v2 must not request a continuity resolution"), |publication, lease, peer, resolution| {
            assert!(resolution.is_none());
            applied = true;
            b.apply_native_policy(b.store().snapshot().unwrap().revision(), publication, lease,
                peer, host_key, az::Time { now_ms, skew_ms: 0 }).map_err(str::to_owned)
        });
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(broker, owner)
        }).await.expect("bounded local v2 exchange");
        let (delivery, close) = result.unwrap();
        assert!(!close, "these cases remain healthy online");
        match delivery {
            broker_exchange::Delivery::Observed => assert!(!applied),
            broker_exchange::Delivery::Applied(publication) => {
                assert!(applied);
                assert_eq!(self.head.as_ref().unwrap(), &PolicyHead::from_publication(&publication).unwrap());
            },
        }
        applied
    }
    fn finish(self) {
        let root = self.online.f.root.clone();
        drop(self);
        fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }
}

/// Exercise the actual asynchronous production exchange and canonical dispatch
/// against the already admitted durable owners; no fixture-provided allow fact.
pub(super) async fn continuity_application(online: &mut Online, certificates: &tls::Certificates, now_ms: u64) {
    use climax_host_channel::continuity::Message as V3;
    let (host, server) = tokio::net::UnixStream::pair().unwrap();
    let name = certificates.authority_server_name();
    let server_hash = hash(certificates.server.as_ref());
    let host_hash = hash(certificates.host.as_ref());
    let (host, server) = tokio::join!(
        Channel::connect_host_v3(host, certificates.host_credentials(), &name, &server_hash),
        Channel::accept_host_versioned(server, certificates.server_credentials(), &host_hash));
    let (mut host, mut server) = (host.unwrap(),server.unwrap());
    let Online { f, b, host_key, .. } = online;
    let now = Time { now_ms, uncertainty_ms: 0 };
    let owner = async {
        let Reply::Application(publication) = authority_dispatch::dispatch(&mut f.c, "host-a", server.peer(),
            Operation::Publication { protocol_version: 3, credential_expiry_ms: Some(server.session_expiry_ms().unwrap()) }, now).unwrap()
            else { panic!("full application required"); };
        server.send_continuity(&V3::Application(publication)).await.unwrap();
        let V3::Resolve(query) = server.receive_continuity().await.unwrap() else { panic!("bounded resolution required"); };
        let Reply::Resolved(answer) = authority_dispatch::dispatch(&mut f.c, "host-a", server.peer(),
            Operation::Resolve(query), now).unwrap() else { panic!("canonical resolution required"); };
        server.send_continuity(&V3::Resolved(answer)).await.unwrap();
        let V3::Application(Message::Applied(ack)) = server.receive_continuity().await.unwrap() else { panic!("application acknowledgement required"); };
        assert!(matches!(authority_dispatch::dispatch(&mut f.c, "host-a", server.peer(), Operation::Applied(ack.clone()), now), Ok(Reply::Acknowledged)));
        server.send_continuity(&V3::Application(Message::Applied(ack))).await.unwrap();
    };
    let broker = std::cell::RefCell::new(b);
    let mut head = None;
    let exchange = broker_exchange::exchange_with_resolution(&mut host, &mut head,
        |channel| channel.check_session_identity().map_err(str::to_owned),
        |publication,peer| broker.borrow().retained_session_query(publication,peer,az::Time{now_ms,skew_ms:0},now_ms+5_000).map_err(str::to_owned),
        |publication,lease,peer,resolution| {
            let mut broker = broker.borrow_mut();let revision = broker.store().snapshot().unwrap().revision();
            broker.apply_native_policy_with_resolution(revision,publication,lease,peer,host_key,
                az::Time{now_ms,skew_ms:0},resolution).map_err(str::to_owned)
        });
    let (result,()) = tokio::time::timeout(Duration::from_secs(5),async {tokio::join!(exchange,owner)}).await.unwrap();
    assert!(matches!(result.unwrap(),(broker_exchange::Delivery::Applied(_),false)));
}

#[tokio::test]
async fn actual_v2_24h_simulated_idle_has_zero_durable_writes_or_growth() {
    let mut owners = IdleOwners::new().await;
    assert!(!owners.tick(SETTLED).await);
    let until = SETTLED + DAY;
    assert!(owners.online.f.c.next_idle_expiry_ms().is_none_or(|deadline| deadline > until),
        "all pre-existing finite exposure must settle before the zero-write baseline");
    let before = owners.evidence();
    let policy_revision = owners.online.f.revision();
    for tick in 1..=PROBES {
        assert!(!owners.tick(SETTLED + tick * 500).await, "idle probe {tick} applied a policy");
    }
    let after = owners.evidence();
    assert_eq!(after, before, "24 simulated hours must not rewrite either durable owner or floor");
    assert_eq!(owners.online.f.revision(), policy_revision);
    println!("IDLE_GROWTH {}", json!({"case":"stable","simulated_ms":DAY,"probes":PROBES,
        "broker_write_delta":delta(after.broker_writes,before.broker_writes),
        "authority_write_delta":delta(after.authority_writes,before.authority_writes),
        "broker_history":after.broker_history,"authority_history":after.authority_history,
        "files":after.files}));
    owners.finish();
}

#[tokio::test]
async fn actual_v2_finite_expiry_commits_once_then_idle_is_silent() {
    let mut owners = IdleOwners::new().await;
    assert_eq!(owners.online.f.c.next_idle_expiry_ms(), Some(SETTLED));
    let before = owners.evidence();
    let revision = owners.online.f.revision();
    assert!(!owners.tick(SETTLED - 1).await);
    assert_eq!(owners.evidence(), before);
    assert!(!owners.tick(SETTLED).await);
    let crossed = owners.evidence();
    assert_eq!(delta(crossed.broker_writes,before.broker_writes), (0,0,0));
    let writes = delta(crossed.authority_writes,before.authority_writes);
    assert_eq!((writes.0,writes.1), (1,1));
    assert!(writes.2 > 0);
    assert_eq!(crossed.authority_floor.sequence, before.authority_floor.sequence + 1);
    assert_eq!(owners.online.f.revision(), revision);
    for now in [SETTLED + 1, SETTLED + 500, SETTLED + DAY] { assert!(!owners.tick(now).await); }
    assert_eq!(owners.evidence(), crossed);
    owners.finish();
}

#[tokio::test]
async fn actual_v2_exposure_drain_counts_full_commits_then_stops() {
    let mut owners = IdleOwners::new().await;
    let evidence = owners.online.evidence();
    let evidence = climax_host_channel::verify_native(&evidence, "online-authorization",
        &hash(&owners.online.f.key.public_key()), &owners.online.f.key.public_key()).unwrap();
    assert_eq!(evidence.value()["validity"]["expires_ms"], START + 30_000);
    let before = owners.evidence();
    for tick in 1..60 { assert!(owners.tick(START + tick * 500).await); }
    let draining = owners.evidence();
    let writes = delta(draining.broker_writes,before.broker_writes);
    assert_eq!((writes.0,writes.1), (59,59));
    assert!(writes.2 > 0);
    assert_eq!(draining.broker_history.0, before.broker_history.0 + 59);
    assert_eq!(draining.broker_history.1, before.broker_history.1 + writes.2);
    assert_eq!(delta(draining.authority_writes,before.authority_writes), (0,0,0));
    assert!(!owners.tick(START + 30_000).await);
    let crossed = owners.evidence();
    assert_eq!(crossed.broker_writes, draining.broker_writes);
    let writes = delta(crossed.authority_writes,draining.authority_writes);
    assert_eq!((writes.0,writes.1), (1,1));
    assert!(writes.2 > 0);
    for tick in 1..=20 { assert!(!owners.tick(START + 30_000 + tick * 500).await); }
    assert_eq!(owners.evidence(), crossed);
    owners.finish();
}

#[tokio::test]
async fn actual_v2_reconnect_counts_one_application_then_idle_is_silent() {
    let mut owners = IdleOwners::new().await;
    assert!(!owners.tick(SETTLED).await);
    let before = owners.evidence();
    owners.reconnect(SETTLED + 1_000).await;
    let reconnected = owners.evidence();
    let writes = delta(reconnected.broker_writes,before.broker_writes);
    assert_eq!((writes.0,writes.1), (1,1));
    assert!(writes.2 > 0);
    assert_eq!(reconnected.broker_history.0, before.broker_history.0 + 1);
    assert_eq!(reconnected.broker_history.1, before.broker_history.1 + writes.2);
    assert_eq!(delta(reconnected.authority_writes,before.authority_writes), (0,0,0));
    for now in [SETTLED + 1_500, SETTLED + 2_000, SETTLED + DAY] { assert!(!owners.tick(now).await); }
    assert_eq!(owners.evidence(), reconnected);
    owners.finish();
}

#[tokio::test]
async fn actual_v2_entitlement_revocation_is_applied_and_survives_reopen() {
    let mut owners = IdleOwners::new().await;
    assert!(!owners.tick(SETTLED).await);
    let before = owners.evidence();
    let revision = owners.online.f.revision();
    owners.online.f.act_at(Mutation::RevokeEntitlement {
        entitlement: "entitlement-a".into(),
    }, Time { now_ms: SETTLED + 1, uncertainty_ms: 0 }).unwrap();
    assert_eq!(owners.online.f.revision(), revision + 1);
    let mutated = owners.evidence();
    assert_eq!(mutated.authority_floor.sequence, before.authority_floor.sequence + 1);
    assert_eq!(delta(mutated.authority_writes, before.authority_writes).0, 1);
    assert_eq!(mutated.broker_floor, before.broker_floor);
    assert_eq!(owners.online.f.c.store.state.hosts["host-a"].applied_revision, Some(revision));
    assert!(owners.online.f.c.store.state.entitlements["entitlement-a"].revoked);
    assert!(owners.tick(SETTLED + 1).await, "revocation must deliver a changed signed policy");
    let revoked = owners.evidence();
    // Acknowledging the new signed application commits the host's applied revision.
    assert_eq!(revoked.authority_floor.sequence, mutated.authority_floor.sequence + 1);
    assert_eq!(delta(revoked.authority_writes, mutated.authority_writes).0, 1);
    assert_eq!(owners.online.f.c.store.state.hosts["host-a"].applied_revision, Some(revision + 1));
    assert_eq!(owners.head.as_ref().unwrap().control_revision, revision + 1);
    assert_eq!(revoked.broker_floor.revision, before.broker_floor.revision + 1);
    assert!(delta(revoked.authority_writes, before.authority_writes).0 > 0);
    assert!(delta(revoked.broker_writes, before.broker_writes).0 > 0);
    let state = owners.online.b.store().snapshot().unwrap();
    assert_eq!(state.native_policy().unwrap()["selected"]["update"]["control_revision"], json!(revision + 1));
    assert!(owners.online.f.c.store.state.entitlements["entitlement-a"].revoked);
    for now in [SETTLED + 501, SETTLED + 1001, SETTLED + DAY] {
        assert!(!owners.tick(now).await);
    }
    assert_eq!(owners.evidence(), revoked);
    let component = climax_contracts::schema::Record::from_value(
        owners.online.material.components["broker"].clone(), "component",
    ).unwrap();
    drop(owners.online.b);
    owners.online.f = owners.online.f.reopen();
    owners.online.b = Broker::new(climax_broker::production::Durable::open(
        &owners.online.f.root, &component, false,
    ).unwrap());
    assert_eq!(owners.online.f.revision(), revision + 1);
    assert_eq!(owners.online.f.c.floor(), revoked.authority_floor);
    assert!(owners.online.f.c.store.state.entitlements["entitlement-a"].revoked);
    assert_eq!(owners.online.b.store().floor().unwrap(), revoked.broker_floor);
    assert_eq!(owners.online.b.store().snapshot().unwrap(), state);
    owners.finish();
}
