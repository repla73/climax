#[path = "support/mirror.rs"]
mod mirror;
mod support;
use mirror::MirrorStore as MemoryStore;
include!("support/scenarios.rs");

#[test]
fn durable_receipts_and_possible_start_survive_backup_and_quarantined_restore() {
    use climax_broker::sqlite::SqliteStore;
    let root = std::path::PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap());
    let parent = root.join(format!("receipt-backup-{}", std::process::id()));
    std::fs::create_dir(&parent).unwrap();
    let h = Host::new();
    let broker_identity = record(h.p["components"]["broker"].clone(), "component");
    let path = parent.join("source");
    let store = SqliteStore::create_synthetic(
        &path,
        broker_identity.clone(),
        vec![record(fixture("claim"), "retry-claim")],
        true,
    )
    .unwrap();
    let mut b = Broker::new(store);
    let mut q = fixture("public-request");
    q["retry"]["key"] = json!("m04-receipt");
    let admitted = b
        .admit(
            0,
            &record(q["retry"].clone(), "retry_identity"),
            &request_bytes(&q).unwrap(),
            &h,
        )
        .unwrap();
    let Admission::Reserved { owner: o, .. } = admitted else {
        panic!("new synthetic owner")
    };
    let permit = b
        .issue(1, &o, "attempt-a", "nonce-a", 4000, None, &h)
        .unwrap();
    // Lost T1 response is possible-start even without endpoint consumption.
    let before_consumption = b.store().snapshot().unwrap();
    let pending = parent.join("possible-start");
    let copy = b.store().backup(&pending).unwrap();
    assert_eq!(copy.snapshot().unwrap(), before_consumption);
    assert_eq!(
        copy.snapshot()
            .unwrap()
            .operations()
            .values()
            .next()
            .unwrap()
            .outcome(),
        "outcome_unknown"
    );
    drop(copy);
    let mut endpoint =
        FakeConsumer::new(record(h.p["components"]["supervisor"].clone(), "component")).unwrap();
    h.now.set(320);
    let c = match endpoint.consume(&permit, &h).unwrap() {
        Consumption::First(c) | Consumption::Existing(c) => c,
    };
    b.observe_consumption(2, &o, c.clone(), &h).unwrap();
    let mut facts = started();
    facts["output"] = json!("unknown");
    b.settle(3, &o, physical_receipt(&permit, &c, facts, 2), &h)
        .unwrap();
    let state = b.store().snapshot().unwrap();
    let floor = b.store().floor().unwrap();
    let backup = parent.join("backup");
    drop(b.store().backup(&backup).unwrap());
    drop(b);
    let mut restarted = Broker::new(SqliteStore::open(&path, &broker_identity, &floor).unwrap());
    assert_eq!(restarted.store().snapshot().unwrap(), state);
    assert!(
        restarted
            .issue(floor.revision, &o, "attempt-a", "nonce-a", 4000, None, &h)
            .is_err()
    );
    let restore = parent.join("restored");
    let copy = SqliteStore::restore_quarantined(&backup, &restore, "receipt-quarantine").unwrap();
    assert_eq!(copy.snapshot().unwrap(), state);
    copy.meets_floor(&floor).unwrap();
    let op = copy
        .snapshot()
        .unwrap()
        .operations()
        .values()
        .next()
        .unwrap()
        .clone();
    assert!(op.possible_start());
    assert!(!op.terminal());
    assert_eq!(op.outcome(), "outcome_unknown");
    assert!(op.attempts()[0].consumption().is_some());
    assert!(op.attempts()[0].receipt().is_some());
    drop(copy);
    assert!(SqliteStore::open(&restore, &broker_identity, &floor).is_err());
    // Valid refinement keeps known start/exit, advances T2, and remains immutable after restart.
    restarted
        .settle(
            floor.revision,
            &o,
            physical_receipt(&permit, &c, started(), 3),
            &h,
        )
        .unwrap();
    let terminal = restarted.store().snapshot().unwrap();
    let final_floor = restarted.store().floor().unwrap();
    drop(restarted);
    let final_store = SqliteStore::open(&path, &broker_identity, &final_floor).unwrap();
    assert_eq!(final_store.snapshot().unwrap(), terminal);
    assert!(terminal.operations().values().next().unwrap().terminal());
    drop(final_store);
    std::fs::remove_dir_all(parent).unwrap();
}
