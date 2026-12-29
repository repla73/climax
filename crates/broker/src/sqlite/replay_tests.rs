//! Regression checks for invocation-local, fully validated retained-history reuse.
//! The counters are incremented at the real replay SELECT and row loop. None of
//! these assertions infer traversal work from wall-clock timing.
use super::*;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    os::unix::fs::DirBuilderExt,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

struct Fixture {
    root: PathBuf,
    path: PathBuf,
    broker: Record,
}

fn fixture(name: &str) -> Value {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../../tests/conformance/climax/v1/corpus.json"
    ))
    .unwrap();
    corpus["fixtures"][name].clone()
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = fs::canonicalize(std::env::temp_dir()).unwrap().join(format!(
            "broker-replay-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let broker = Record::from_value(
            fixture("plan")["components"]["broker"].clone(),
            "component",
        )
        .unwrap();
        Self { path: root.join("store"), root, broker }
    }

    fn create(&self) -> SqliteStore {
        SqliteStore::create_synthetic(&self.path, self.broker.clone(), vec![], true).unwrap()
    }

    fn retained(&self, successors: u64) -> (DomainState, RecoveryFloor) {
        let mut store = self.create();
        for revision in 0..successors {
            // This replay fixture needs genuine retained successors. Exact
            // no-change transactions deliberately retain the old revision.
            store.transaction(revision, |state| {
                state.sequence()?;
                Ok(())
            }).unwrap();
        }
        let state = store.snapshot().unwrap();
        let floor = store.floor().unwrap();
        store.checkpoint().unwrap();
        drop(store);
        (state, floor)
    }

    fn raw(&self) -> Connection {
        Connection::open(self.path.join("broker.sqlite3")).unwrap()
    }

    fn inspect(&self, floor: &RecoveryFloor) -> Result<StoreInspection> {
        SqliteStore::inspect_for_reader(&self.path, &self.broker, floor, READER_CAPABILITIES)
    }

    fn evidence(&self) -> BTreeMap<String, Value> {
        fn stamp(path: &Path, bytes: bool) -> Value {
            let m = fs::symlink_metadata(path).unwrap();
            json!({"dev":m.dev(),"ino":m.ino(),"mode":m.mode(),"uid":m.uid(),
                "gid":m.gid(),"links":m.nlink(),"len":m.len(),
                "modified":[m.mtime(),m.mtime_nsec()],"changed":[m.ctime(),m.ctime_nsec()],
                "bytes":if bytes { Some(climax_contracts::canonical::hex(&fs::read(path).unwrap())) } else { None }})
        }
        let mut out = BTreeMap::from([(".".to_owned(), stamp(&self.path, false))]);
        for entry in fs::read_dir(&self.path).unwrap() {
            let entry = entry.unwrap();
            out.insert(entry.file_name().into_string().unwrap(), stamp(&entry.path(), true));
        }
        out
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

type History = Vec<(i64, String, String, Vec<u8>)>;

fn history(conn: &Connection) -> History {
    let mut query = conn.prepare(
        "SELECT revision,predecessor,digest,image FROM history ORDER BY revision",
    ).unwrap();
    query.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))
        .unwrap().collect::<rusqlite::Result<_>>().unwrap()
}

fn water(conn: &Connection) -> (i64, i64, i64, i64) {
    conn.query_row(
        "SELECT revision,sequence,claims,attempts FROM high_water WHERE singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    ).unwrap()
}

#[test]
fn each_inspection_replays_every_retained_revision_once_without_cached_admission() {
    let f = Fixture::new();
    let (state, floor) = f.retained(12);
    let before = f.evidence();
    replay_counters_reset();
    for invocation in 1..=2 {
        let inspected = f.inspect(&floor).unwrap();
        assert_eq!(inspected.snapshot(), &state);
        assert_eq!(inspected.floor(), &floor);
        assert_eq!(inspected.report()["required_capabilities"], json!(["broker.history/1"]));
        inspected.check().unwrap();
        assert_eq!(replay_counters(), (invocation, invocation * 13));

        // A second shared lease is possible while inspection lives; an exclusive
        // lease is not. Inspection has not opened the source as a native writer.
        let shared = OpenOptions::new().read(true).open(f.path.join("writer.lock")).unwrap();
        shared.try_lock_shared().unwrap();
        let writer = OpenOptions::new().read(true).write(true)
            .open(f.path.join("writer.lock")).unwrap();
        assert!(writer.try_lock().is_err());
        drop(shared);
        drop(inspected);
        assert_eq!(f.evidence(), before);
        assert!(!f.path.join("QUARANTINE").exists());
    }
}

#[test]
fn each_writer_open_reuses_one_complete_replay_without_changing_history_or_floor() {
    let f = Fixture::new();
    let (state, floor) = f.retained(12);
    let conn = f.raw();
    let retained = history(&conn);
    let high_water = water(&conn);
    drop(conn);
    replay_counters_reset();
    for invocation in 1..=2 {
        let store = SqliteStore::open(&f.path, &f.broker, &floor).unwrap();
        assert_eq!(replay_counters(), (invocation, invocation * 13));
        assert_eq!(store.snapshot().unwrap(), state);
        assert_eq!(store.floor().unwrap(), floor);
        assert_eq!(history(&store.conn), retained);
        assert_eq!(water(&store.conn), high_water);
        assert!(!f.path.join("QUARANTINE").exists());
        drop(store);
    }
}

#[test]
fn earlier_row_tamper_is_detected_even_when_the_latest_stored_head_is_unchanged() {
    let f = Fixture::new();
    let (_, floor) = f.retained(8);
    // A successful prior invocation must not cache authority for this path/head.
    drop(f.inspect(&floor).unwrap());
    let conn = f.raw();
    let head = current(&conn).unwrap();
    let high_water = water(&conn);
    conn.execute("UPDATE history SET digest=?1 WHERE revision=3", ["0".repeat(64)]).unwrap();
    assert_eq!(current(&conn).unwrap(), head);
    assert_eq!(water(&conn), high_water);
    let damaged = history(&conn);
    drop(conn);
    let before = f.evidence();
    replay_counters_reset();
    assert_eq!(f.inspect(&floor).err().unwrap(), "quarantined");
    assert_eq!(replay_counters(), (1, 4));
    assert_eq!(f.evidence(), before);
    assert!(!f.path.join("QUARANTINE").exists());

    replay_counters_reset();
    assert_eq!(SqliteStore::open(&f.path, &f.broker, &floor).err().unwrap(), "quarantined");
    assert_eq!(replay_counters(), (1, 4));
    assert!(f.path.join("QUARANTINE").exists());
    let conn = f.raw();
    assert_eq!(history(&conn), damaged);
    assert_eq!(current(&conn).unwrap(), head);
    assert_eq!(water(&conn), high_water);
}

#[test]
fn callback_history_mutation_invalidates_the_source_proof_before_writer_open() {
    let f = Fixture::new();
    let (_, floor) = f.retained(8);
    let mut after_callback = None;
    let called = Cell::new(0);
    replay_counters_reset();
    let result = SqliteStore::open_checked(&f.path, &f.broker, &floor, || {
        called.set(called.get() + 1);
        let conn = f.raw();
        let head = current(&conn).unwrap();
        conn.execute("UPDATE history SET digest=?1 WHERE revision=2", ["0".repeat(64)]).unwrap();
        assert_eq!(current(&conn).unwrap(), head);
        drop(conn);
        after_callback = Some(f.evidence());
        Ok(())
    });
    assert_eq!(result.err().unwrap(), "snapshot_inconclusive");
    assert_eq!(called.get(), 1);
    assert_eq!(replay_counters(), (1, 9));
    assert_eq!(f.evidence(), after_callback.unwrap());
    assert!(!f.path.join("QUARANTINE").exists());
}

#[test]
fn callback_source_replacement_is_inconclusive_even_after_a_corruption_finding() {
    for corrupt in [false, true] {
        let f = Fixture::new();
        let (_, floor) = f.retained(4);
        if corrupt {
            let conn = f.raw();
            conn.execute("UPDATE history SET digest=?1 WHERE revision=1", ["0".repeat(64)]).unwrap();
        }
        let mut after_callback = None;
        replay_counters_reset();
        let result = SqliteStore::open_checked(&f.path, &f.broker, &floor, || {
            // Both markers are recognized formats. Replacing the pinned inode
            // still invalidates this inspection, including its corruption proof.
            let replacement = f.root.join("replacement-format");
            fs::write(&replacement, PRODUCTION).unwrap();
            fs::rename(&replacement, f.path.join("FORMAT")).unwrap();
            after_callback = Some(f.evidence());
            Ok(())
        });
        assert_eq!(result.err().unwrap(), "snapshot_inconclusive");
        assert_eq!(replay_counters(), (1, if corrupt { 2 } else { 5 }));
        assert_eq!(f.evidence(), after_callback.unwrap());
        assert!(!f.path.join("QUARANTINE").exists());
    }
}

#[test]
fn fresh_writer_callback_runs_only_after_exclusive_lease_promotion() {
    let f = Fixture::new();
    let (_, floor) = f.retained(4);
    let called = Cell::new(false);
    replay_counters_reset();
    let store = SqliteStore::open_checked(&f.path, &f.broker, &floor, || {
        called.set(true);
        assert_eq!(replay_counters(), (1, 5));
        let shared = OpenOptions::new().read(true).open(f.path.join("writer.lock")).unwrap();
        let writer = OpenOptions::new().read(true).write(true)
            .open(f.path.join("writer.lock")).unwrap();
        assert!(shared.try_lock_shared().is_err(), "admission callback requires an exclusive lease");
        assert!(writer.try_lock().is_err(), "another writer must not enter during admission");
        Ok(())
    }).unwrap();
    assert!(called.get());
    assert_eq!(replay_counters(), (1, 5));
    assert_eq!(store.floor().unwrap(), floor);
    assert!(!f.path.join("QUARANTINE").exists());
}

#[test]
fn callback_rejection_preserves_source_and_does_not_repeat_replay() {
    let f = Fixture::new();
    let (_, floor) = f.retained(4);
    let before = f.evidence();
    replay_counters_reset();
    assert_eq!(SqliteStore::open_checked(&f.path, &f.broker, &floor,
        || Err("runtime_binding_changed")).err().unwrap(), "runtime_binding_changed");
    assert_eq!(replay_counters(), (1, 5));
    assert_eq!(f.evidence(), before);
    assert!(!f.path.join("QUARANTINE").exists());
}

#[test]
fn a_valid_older_chain_cannot_satisfy_the_callers_newer_recovery_floor() {
    let f = Fixture::new();
    let (_, floor) = f.retained(8);
    let mut conn = f.raw();
    let bytes: Vec<u8> = conn.query_row("SELECT image FROM history WHERE revision=4", [],
        |row| row.get(0)).unwrap();
    let older = codec::decode(&bytes).unwrap();
    let tx = conn.transaction().unwrap();
    set_water(&tx, &older).unwrap();
    tx.execute("DELETE FROM history WHERE revision>4", []).unwrap();
    tx.commit().unwrap();
    let retained = history(&conn);
    let old_head = current(&conn).unwrap();
    drop(conn);
    let before = f.evidence();
    replay_counters_reset();
    assert_eq!(f.inspect(&floor).err().unwrap(), "quarantined");
    assert_eq!(replay_counters(), (1, 5));
    assert_eq!(f.evidence(), before);
    assert!(!f.path.join("QUARANTINE").exists());

    replay_counters_reset();
    assert_eq!(SqliteStore::open(&f.path, &f.broker, &floor).err().unwrap(), "quarantined");
    assert_eq!(replay_counters(), (1, 5));
    assert!(f.path.join("QUARANTINE").exists());
    let conn = f.raw();
    assert_eq!(history(&conn), retained);
    assert_eq!(current(&conn).unwrap(), old_head);
}

#[test]
fn schema_one_inspection_is_read_only_and_writer_migrates_after_one_replay() {
    let f = Fixture::new();
    let (state, floor) = f.retained(8);
    let conn = f.raw();
    let retained = history(&conn);
    conn.execute_batch("BEGIN; DROP VIEW operations; DROP VIEW retry_claims;
        DROP VIEW authority; DROP VIEW workspaces; DROP VIEW current_image;
        DROP TABLE high_water; DELETE FROM migrations WHERE version=2;
        PRAGMA user_version=1; COMMIT;").unwrap();
    drop(conn);
    let before = f.evidence();
    replay_counters_reset();
    let inspected = f.inspect(&floor).unwrap();
    assert!(inspected.migration_required);
    assert_eq!(inspected.snapshot(), &state);
    assert_eq!(inspected.floor(), &floor);
    assert_eq!(replay_counters(), (1, 9));
    drop(inspected);
    assert_eq!(f.evidence(), before);
    assert!(!f.path.join("QUARANTINE").exists());

    replay_counters_reset();
    let store = SqliteStore::open(&f.path, &f.broker, &floor).unwrap();
    assert_eq!(replay_counters(), (1, 9));
    assert_eq!(check_schema(&store.conn).unwrap(), 2);
    assert_eq!(store.snapshot().unwrap(), state);
    assert_eq!(store.floor().unwrap(), floor);
    assert_eq!(history(&store.conn), retained);
    assert_eq!(water(&store.conn), (8, state.sequence, 0, 0));
    let migrations: Vec<(i64, String)> = store.conn.prepare(
        "SELECT version,source_sha256 FROM migrations ORDER BY version",
    ).unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap().collect::<rusqlite::Result<_>>().unwrap();
    assert_eq!(migrations, vec![(1, hash(M1.as_bytes())), (2, hash(M2.as_bytes()))]);
}

// Rewrite a fixture image, then rebuild every dependent hash. This is confined
// to test data. It lets capability tests distinguish all-history aggregation
// from inspecting only the current codec while retaining valid domain states.
fn rewrite_image(f: &Fixture, revision: usize, change: impl FnOnce(&mut Value)) -> RecoveryFloor {
    let mut conn = f.raw();
    let mut retained = history(&conn);
    let mut value: Value = serde_json::from_slice(&retained[revision].3).unwrap();
    change(&mut value);
    retained[revision].3 = serde_json::to_vec(&value).unwrap();
    let tx = conn.transaction().unwrap();
    let mut previous = String::new();
    for (revision, _, _, bytes) in &retained {
        let digest = image_hash(&previous, bytes);
        tx.execute("UPDATE history SET predecessor=?1,digest=?2,image=?3 WHERE revision=?4",
            params![previous, digest, bytes, revision]).unwrap();
        previous = digest;
    }
    tx.commit().unwrap();
    let (state, digest) = current(&conn).unwrap();
    RecoveryFloor::of(&state, digest)
}

#[test]
fn required_capabilities_include_earlier_codecs_even_when_latest_is_legacy() {
    let f = Fixture::new();
    let (state, _) = f.retained(8);
    let floor = rewrite_image(&f, 3, |value| {
        value["codec"] = json!(2);
        value["policy_selection"] = Value::Null;
    });
    let conn = f.raw();
    let retained = history(&conn);
    assert_eq!(serde_json::from_slice::<Value>(&retained.last().unwrap().3).unwrap()["codec"], 1);
    for (_, _, _, bytes) in &retained {
        codec::decode(bytes).unwrap();
    }
    drop(conn);
    let before = f.evidence();
    replay_counters_reset();
    let inspected = f.inspect(&floor).unwrap();
    assert_eq!(replay_counters(), (1, 9));
    assert_eq!(inspected.snapshot(), &state);
    assert_eq!(inspected.report()["required_capabilities"],
        json!(["broker.history/1", "broker.policy-selection/1"]));
    drop(inspected);
    assert_eq!(f.evidence(), before);

    replay_counters_reset();
    assert_eq!(SqliteStore::inspect_for_reader(&f.path, &f.broker, &floor,
        &["broker.history/1"]).err().unwrap(), "incompatible_reader");
    assert_eq!(replay_counters(), (1, 9));
    assert_eq!(f.evidence(), before);
    assert!(!f.path.join("QUARANTINE").exists());
    replay_counters_reset();
    let store = SqliteStore::open(&f.path, &f.broker, &floor).unwrap();
    assert_eq!(replay_counters(), (1, 9));
    assert_eq!(history(&store.conn), retained);
    assert_eq!(store.floor().unwrap(), floor);
}

#[test]
fn unsupported_schema_does_not_invoke_writer_callback_or_quarantine() {
    let f = Fixture::new();
    let (_, floor) = f.retained(4);
    f.raw().execute_batch("PRAGMA user_version=3;").unwrap();
    let before = f.evidence();
    let called = Cell::new(false);
    replay_counters_reset();
    assert_eq!(f.inspect(&floor).err().unwrap(), "incompatible_reader");
    assert_eq!(SqliteStore::open_checked(&f.path, &f.broker, &floor, || {
        called.set(true);
        Ok(())
    }).err().unwrap(), "incompatible_reader");
    assert!(!called.get());
    assert_eq!(replay_counters(), (0, 0));
    assert_eq!(f.evidence(), before);
    assert!(!f.path.join("QUARANTINE").exists());
}

#[test]
fn missing_reader_capability_does_not_hide_later_history_corruption() {
    let f = Fixture::new();
    f.retained(8);
    let floor = rewrite_image(&f, 3, |value| {
        value["codec"] = json!(2);
        value["policy_selection"] = Value::Null;
    });
    let conn = f.raw();
    conn.execute("UPDATE history SET digest=?1 WHERE revision=6", ["0".repeat(64)]).unwrap();
    drop(conn);
    let before = f.evidence();
    replay_counters_reset();
    assert_eq!(SqliteStore::inspect_for_reader(&f.path, &f.broker, &floor,
        &["broker.history/1"]).err().unwrap(), "quarantined");
    assert_eq!(replay_counters(), (1, 7));
    assert_eq!(f.evidence(), before);
    assert!(!f.path.join("QUARANTINE").exists());
}

#[test]
fn future_codec_is_incompatible_and_never_admits_a_writer_or_quarantines() {
    let f = Fixture::new();
    let (_, floor) = f.retained(4);
    let conn = f.raw();
    let (predecessor, bytes): (String, Vec<u8>) = conn.query_row(
        "SELECT predecessor,image FROM history WHERE revision=4", [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    let mut value: Value = serde_json::from_slice(&bytes).unwrap();
    value["codec"] = json!(4);
    let bytes = serde_json::to_vec(&value).unwrap();
    conn.execute("UPDATE history SET image=?1,digest=?2 WHERE revision=4",
        params![bytes, image_hash(&predecessor, &bytes)]).unwrap();
    drop(conn);
    let before = f.evidence();
    let called = Cell::new(false);
    replay_counters_reset();
    assert_eq!(f.inspect(&floor).err().unwrap(), "incompatible_reader");
    assert_eq!(replay_counters(), (1, 5));
    replay_counters_reset();
    assert_eq!(SqliteStore::open_checked(&f.path, &f.broker, &floor, || {
        called.set(true);
        Ok(())
    }).err().unwrap(), "incompatible_reader");
    assert!(!called.get());
    assert_eq!(replay_counters(), (1, 5));
    assert_eq!(f.evidence(), before);
    assert!(!f.path.join("QUARANTINE").exists());
}

#[test]
fn capability_collector_preserves_native_policy_and_issued_cancel_conditions() {
    use std::collections::BTreeSet;
    // These are focused header-collector unit cases, not valid lifecycle or
    // full-history fixtures. Actual traversal counts are exercised above.
    let base = || BTreeSet::from(["broker.history/1".to_owned()]);
    let mut required = base();
    collect_capabilities(&json!({"codec":3,"operations":{}}), &mut required).unwrap();
    assert_eq!(required, BTreeSet::from([
        "broker.history/1".to_owned(),
        "broker.policy-selection/1".to_owned(),
        "broker.native-policy/1".to_owned(),
    ]));
    for (issued, start, cancel, needed) in [
        (true, "not_started", "confirmed", true),
        (false, "not_started", "confirmed", false),
        (true, "started", "confirmed", false),
        (true, "not_started", "none", false),
    ] {
        let receipt = serde_json::to_string(&json!({"facts":{"start":start,"cancel":cancel}})).unwrap();
        let header = json!({"codec":1,"operations":{"operation":{"attempts":[{
            "permit":if issued { json!(["t1", "fixture-only"]) } else { Value::Null },
            "receipt":["receipt",receipt]
        }]}}});
        let mut required = base();
        collect_capabilities(&header, &mut required).unwrap();
        assert_eq!(required.contains("broker.issued-cancel/1"), needed,
            "issued={issued}, start={start}, cancel={cancel}");
    }
    let mut required = base();
    assert_eq!(collect_capabilities(&json!({"codec":4}), &mut required), Err("incompatible_reader"));
    assert_eq!(collect_capabilities(&json!({"codec":1,"operations":{"operation":{"attempts":[{
        "permit":["t1", "fixture-only"],"receipt":["receipt", "malformed-json"]
    }]}}}), &mut required), Err("quarantined"));
}

#[test]
fn borrowed_row_image_accepts_the_exact_boundary_and_rejects_oversized_or_wrong_type() {
    // Direct SQL-value boundary checks, separate from valid history replay.
    // zeroblob is only an in-memory helper input; it is never retained history.
    let conn = Connection::open_in_memory().unwrap();
    for (size, expected) in [
        (codec::MAX_IMAGE, Ok(codec::MAX_IMAGE)),
        (codec::MAX_IMAGE + 1, Err("bounds_exceeded")),
    ] {
        let mut query = conn.prepare("SELECT zeroblob(?1)").unwrap();
        let mut rows = query.query([i64::try_from(size).unwrap()]).unwrap();
        let row = rows.next().unwrap().unwrap();
        assert_eq!(row_image(row, 0).map(|bytes| bytes.len()), expected);
    }
    for statement in ["SELECT 'not a blob'", "SELECT 7", "SELECT NULL"] {
        let mut query = conn.prepare(statement).unwrap();
        let mut rows = query.query([]).unwrap();
        let row = rows.next().unwrap().unwrap();
        assert_eq!(row_image(row, 0).err().unwrap(), "quarantined");
    }
}

fn benchmark_claims(count: usize) -> Vec<Record> {
    (0..count).map(|index| {
        let mut request = fixture("public-request");
        request["retry"]["key"] = json!(format!("retained-replay-{index}"));
        let request = Record::from_value(request, "public-request").unwrap();
        let mut claim = fixture("claim");
        claim["retry"] = request.value()["retry"].clone();
        claim["slot_digest"] = json!(crate::decisions::retry_slot(&claim["retry"]).unwrap());
        claim["request_fingerprint"] = json!(climax_contracts::canonical::digest("request", request.value()).unwrap());
        claim["original_request_hex"] = json!(climax_contracts::canonical::hex(request.original_bytes()));
        claim["owner"]["operation_id"] = json!(format!("retained-foreign-{index}"));
        Record::from_value(claim, "retry-claim").unwrap()
    }).collect()
}

#[test]
fn benchmark_claims_and_successors_pass_domain_and_codec_validation() {
    let broker = Record::from_value(
        fixture("plan")["components"]["broker"].clone(), "component",
    ).unwrap();
    let mut model = MemoryStore::new(broker, benchmark_claims(3), true).unwrap();
    let genesis = model.snapshot().unwrap();
    assert_eq!(genesis.claims().len(), 3);
    genesis.validate().unwrap();
    assert_eq!(codec::decode(&codec::encode(&genesis).unwrap()).unwrap(), genesis);
    model.transaction(0, |state| state.sequence().map(|_| ())).unwrap();
    let successor = model.snapshot().unwrap();
    successor.validate().unwrap();
    assert_eq!(successor.revision(), 1);
    assert_eq!(successor.claims(), genesis.claims());
    assert_eq!(codec::decode(&codec::encode(&successor).unwrap()).unwrap(), successor);
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name).map(|value| value.parse().expect("unsigned benchmark setting"))
        .unwrap_or(default)
}

fn process_memory_kib(field: &str) -> Option<u64> {
    // Linux process-wide measurements, not per-operation allocation counters.
    let status = fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| {
        line.strip_prefix(field)?.split_whitespace().next()?.parse().ok()
    })
}

#[test]
#[ignore = "opt-in real retained-history benchmark; creates and replays substantial synthetic data"]
fn retained_history_replay_benchmark() {
    // Run in an isolated test process with --ignored --exact and --nocapture.
    // CLIMAX_REPLAY_BENCH_TARGET_BYTES defaults to 144 MiB of actual image rows.
    // CLIMAX_REPLAY_BENCH_REVISIONS, when nonzero, instead selects the exact row
    // count including genesis. CLIMAX_REPLAY_BENCH_CLAIMS sets image richness.
    // No padding tables, freelist expansion, sparse files, or timer thresholds.
    let f = Fixture::new();
    let target = env_u64("CLIMAX_REPLAY_BENCH_TARGET_BYTES", 144 * 1024 * 1024);
    let rows_requested = env_u64("CLIMAX_REPLAY_BENCH_REVISIONS", 0);
    let claims = usize::try_from(env_u64("CLIMAX_REPLAY_BENCH_CLAIMS", 16)).unwrap();
    let mut store = SqliteStore::create_synthetic(&f.path, f.broker.clone(), benchmark_claims(claims), true).unwrap();
    let mut model = MemoryStore::preview(store.snapshot().unwrap()).unwrap();
    let mut previous = store.floor().unwrap().digest;
    let mut state = model.snapshot().unwrap();
    let mut image_bytes = codec::encode(&state).unwrap().len() as u64;
    let mut rows = 1u64;
    let setup = Instant::now();
    {
        // Setup only: MemoryStore's actual DomainStore transaction rules produce
        // each successor. Bulk persistence avoids an fsync for every benchmark
        // seed row; admission still validates the entire resulting hash chain.
        let tx = store.conn.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
        while if rows_requested == 0 { image_bytes < target } else { rows < rows_requested } {
            model.transaction(state.revision, |next| next.sequence().map(|_| ())).unwrap();
            state = model.snapshot().unwrap();
            let bytes = codec::encode(&state).unwrap();
            let digest = image_hash(&previous, &bytes);
            tx.execute("INSERT INTO history VALUES(?1,?2,?3,?4)",
                params![state.revision as i64, previous, digest, bytes]).unwrap();
            previous = digest;
            image_bytes += bytes.len() as u64;
            rows += 1;
        }
        set_water(&tx, &state).unwrap();
        tx.commit().unwrap();
    }
    let floor = store.floor().unwrap();
    assert_eq!(floor.revision + 1, rows);
    let actual_sql: (i64, i64) = store.conn.query_row(
        "SELECT count(*),sum(length(image)) FROM history", [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    let actual = (
        u64::try_from(actual_sql.0).expect("nonnegative SQLite history count"),
        u64::try_from(actual_sql.1).expect("nonnegative SQLite image byte total"),
    );
    assert_eq!(actual, (rows, image_bytes));
    let freelist: i64 = store.conn.query_row("PRAGMA freelist_count", [], |row| row.get(0)).unwrap();
    assert_eq!(freelist, 0, "benchmark bytes must not come from freelist padding");
    store.checkpoint().unwrap();
    drop(store);
    let setup_elapsed = setup.elapsed();
    let database_bytes = fs::metadata(f.path.join("broker.sqlite3")).unwrap().len();
    let expected_rows = usize::try_from(rows).unwrap();

    replay_counters_reset();
    let rss_before = process_memory_kib("VmRSS:");
    let started = Instant::now();
    let inspected = f.inspect(&floor).unwrap();
    let inspect_elapsed = started.elapsed();
    assert_eq!(inspected.snapshot(), &state);
    assert_eq!(inspected.floor(), &floor);
    assert_eq!(replay_counters(), (1, expected_rows));
    let scratch = inspected.source.database().parent().unwrap().to_path_buf();
    let scratch_bytes: u64 = fs::read_dir(&scratch).unwrap().map(|entry|
        entry.unwrap().metadata().unwrap().len()).sum();
    println!("RETAINED_REPLAY {}", json!({"operation":"inspect","database_bytes":database_bytes,
        "retained_image_bytes":image_bytes,"history_rows":rows,"latest_revision":floor.revision,
        "setup_elapsed_ms":setup_elapsed.as_secs_f64()*1000.0,
        "elapsed_ms":inspect_elapsed.as_secs_f64()*1000.0,"traversals":replay_counters().0,
        "visited_rows":replay_counters().1,"scratch_bytes_while_inspection_held":scratch_bytes,
        "rss_before_kib":rss_before,"rss_after_kib":process_memory_kib("VmRSS:"),
        "process_peak_rss_kib":process_memory_kib("VmHWM:")}));
    drop(inspected);
    assert!(!scratch.exists());

    replay_counters_reset();
    let rss_before = process_memory_kib("VmRSS:");
    let started = Instant::now();
    let reopened = SqliteStore::open(&f.path, &f.broker, &floor).unwrap();
    let open_elapsed = started.elapsed();
    assert_eq!(replay_counters(), (1, expected_rows));
    assert_eq!(reopened.snapshot().unwrap(), state);
    assert_eq!(reopened.floor().unwrap(), floor);
    let after_sql: (i64, i64) = reopened.conn.query_row(
        "SELECT count(*),sum(length(image)) FROM history", [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    let after = (
        u64::try_from(after_sql.0).expect("nonnegative SQLite history count"),
        u64::try_from(after_sql.1).expect("nonnegative SQLite image byte total"),
    );
    assert_eq!(after, actual);
    assert!(!f.path.join("QUARANTINE").exists());
    println!("RETAINED_REPLAY {}", json!({"operation":"writer_open","database_bytes":database_bytes,
        "retained_image_bytes":image_bytes,"history_rows":rows,"latest_revision":floor.revision,
        "elapsed_ms":open_elapsed.as_secs_f64()*1000.0,"traversals":replay_counters().0,
        "visited_rows":replay_counters().1,"rss_before_kib":rss_before,
        "rss_after_kib":process_memory_kib("VmRSS:"),
        "process_peak_rss_kib":process_memory_kib("VmHWM:")}));
}
