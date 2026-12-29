use super::*;
use crate::{
    decisions as d,
    plan::{Resolution, ResolvedPlan},
    store::Operation,
};
use climax_contracts::canonical::{digest, hex};
use serde_json::{Value, json};
use std::{
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
fn fixture(name: &str) -> Value {
    let c: Value = serde_json::from_str(include_str!(
        "../../../../tests/conformance/climax/v1/corpus.json"
    ))
    .unwrap();
    c["fixtures"][name].clone()
}
fn record(v: Value, def: &str) -> Record {
    Record::from_value(v, def).unwrap()
}
fn broker() -> Record {
    record(fixture("plan")["components"]["broker"].clone(), "component")
}
fn foreign() -> Record {
    record(fixture("claim"), "retry-claim")
}
fn genesis() -> DomainState {
    MemoryStore::new(broker(), vec![foreign()], true)
        .unwrap()
        .snapshot()
        .unwrap()
}
fn genesis_floor() -> RecoveryFloor {
    let s = genesis();
    RecoveryFloor::of(&s, image_hash("", &codec::encode(&s).unwrap()))
}
fn path(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let root = PathBuf::from(
        std::env::var_os("CLIMAX_TEST_ROOT").expect("explicit synthetic task root required"),
    );
    fs::create_dir_all(&root).unwrap();
    root.join(format!(
        "{label}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}
fn create(path: &Path) -> SqliteStore {
    SqliteStore::create_synthetic(path, broker(), vec![foreign()], true).unwrap()
}
// Construct a complete accepted M03 T0 candidate from immutable fixture records.
// This lets crash tests check atomic claim+operation+sequence+revision, not just a counter.
fn reserve(s: &mut DomainState) -> Result<()> {
    let p = fixture("plan");
    let mut q = fixture("public-request");
    q["retry"]["key"] = json!("m04-local");
    let plan = ResolvedPlan::resolve(
        record(q, "public-request"),
        &Resolution {
            operation_id: "m04-operation".into(),
            identity: p["identity"].clone(),
            authority: p["authority"].clone(),
            components: p["components"].clone(),
            material_inputs: p["material_inputs"].clone(),
            executable_digests: p["invocation"]["commands"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["executable_digest"].as_str().unwrap().into())
                .collect(),
            locks: json!([]),
            now_ms: 200,
        },
    )?;
    let p = plan.value();
    let slot = d::retry_slot(&p["retry"])?;
    let t0 = record(
        json!({"schema":"climax.t0/1","owner":p["owner"],"retry_slot":slot,
        "request_fingerprint":p["request_fingerprint"],"plan_digest":plan.digest(),
        "invocation_digest":p["invocation_digest"],"identity":p["identity"],"sequence":s.sequence()?,
        "status":"reserved","locks":[]}),
        "t0",
    );
    let claim = record(
        json!({"schema":"climax.retry-claim/1","kind":"local_owner","retry":p["retry"],
        "slot_digest":slot,"request_fingerprint":digest("request",plan.request().value())?,
        "original_request_hex":hex(plan.request().original_bytes()),"comparison":"exact_bytes",
        "legacy_digest_domain":null,"owner":p["owner"],"source_route_generation":p["identity"]["broker"]["generation"],
        "source":null,"terminal_projection":null,"runnable":false}),
        "retry-claim",
    );
    s.claims.insert(slot, claim);
    s.operations.insert(
        "m04-operation".into(),
        Operation {
            plan,
            t0,
            attempts: vec![],
            prestart: None,
            settlement: None,
            cancel_requested: false,
            retry_actor: None,
        },
    );
    Ok(())
}
fn successor() -> DomainState {
    let mut m = MemoryStore::new(broker(), vec![foreign()], true).unwrap();
    m.transaction(0, reserve).unwrap();
    m.snapshot().unwrap()
}
fn child_command(path: &Path) -> Command {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args(["--exact", "sqlite::tests::child", "--nocapture"])
        .env("CLIMAX_CHILD_PATH", path)
        .env("RUST_TEST_THREADS", "1");
    c
}
#[test]
fn child() {
    let Some(path) = std::env::var_os("CLIMAX_CHILD_PATH") else {
        return;
    };
    let path = PathBuf::from(path);
    if std::env::var_os("CLIMAX_EXPECT_BUSY").is_some() {
        assert_eq!(
            SqliteStore::open(&path, &broker(), &genesis_floor()).err(),
            Some("snapshot_inconclusive")
        );
        return;
    }
    let mut store = SqliteStore::open(&path, &broker(), &genesis_floor()).unwrap();
    if let Some(arm) = std::env::var_os("CLIMAX_FAULT_ARM") {
        fs::write(arm, b"armed").unwrap();
    }
    let result = store.transaction(0, reserve);
    if std::env::var("CLIMAX_IO_MODE").as_deref() == Ok("eio") {
        assert_eq!(result, Err("unready"));
        assert!(!path.join("QUARANTINE").exists());
        assert_eq!(store.snapshot(), Err("quarantined"));
    } else {
        result.unwrap();
    }
}
#[test]
fn settings_checkpoint_and_single_writer() {
    let p = path("writer");
    let mut store = create(&p);
    let settings = store.settings().unwrap();
    let pinned_bytes = include_bytes!("../../../../tools/climax/sqlite.json");
    let pinned: Value = serde_json::from_slice(pinned_bytes).unwrap();
    assert_eq!(settings["sqlite"], pinned["sqlite"]);
    assert_eq!(settings["source_id"], pinned["source_id"]);
    if let Some(path) = std::env::var_os("CLIMAX_SQLITE_TARGET_LOCK") {
        // Native target builds measure their compiler separately. Preserve the
        // historical source and feature pins and require the exact measured options.
        let bytes = fs::read(path).expect("read verified native target lock");
        let expected = std::env::var("CLIMAX_SQLITE_TARGET_LOCK_SHA256")
            .expect("native target lock SHA-256");
        assert_eq!(hash(&bytes), expected);
        let lock: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(lock["schema"], "climax.native-target-build-inputs/2");
        assert_eq!(
            lock["target"],
            format!("linux-{}-glibc", std::env::consts::ARCH)
        );
        let sqlite = &lock["sqlite"];
        assert_eq!(sqlite["schema"], "climax.sqlite-target-contract/1");
        assert_eq!(sqlite["source_contract_sha256"], hash(pinned_bytes));
        assert_eq!(sqlite["sqlite"], pinned["sqlite"]);
        assert_eq!(sqlite["source_id"], pinned["source_id"]);
        let options = sqlite["compile_options"].as_array().unwrap();
        let is_compiler = |option: &Value| option.as_str().unwrap().starts_with("COMPILER=");
        assert_eq!(options.iter().filter(|option| is_compiler(option)).count(), 1);
        assert_eq!(
            options.iter().filter(|option| !is_compiler(option)).collect::<Vec<_>>(),
            pinned["compile_options"].as_array().unwrap().iter()
                .filter(|option| !is_compiler(option)).collect::<Vec<_>>()
        );
        assert_eq!(settings["compile_options"], sqlite["compile_options"]);
    } else {
        assert_eq!(settings["compile_options"], pinned["compile_options"]);
    }
    println!("SQLITE_BUILD {}", settings);
    assert_eq!(settings["synchronous"], 2);
    assert_eq!(settings["journal_mode"], "wal");
    assert_eq!(settings["locking_mode"], "exclusive");
    assert_eq!(settings["wal_autocheckpoint"], 0);
    assert_eq!(settings["foreign_keys"], 1);
    assert_eq!(settings["trusted_schema"], 0);
    // The read-only capture must fail at the live writer lease, before replay
    // or writer admission. Contention is inconclusive, never corrupt evidence.
    assert_eq!(
        SqliteStore::open(&p, &broker(), &genesis_floor()).err(),
        Some("snapshot_inconclusive")
    );
    assert!(
        child_command(&p)
            .env("CLIMAX_EXPECT_BUSY", "1")
            .status()
            .unwrap()
            .success()
    );
    // This connection never becomes a writer or changes a byte. Exclusive SQLite
    // locking rejects even an unrelated process ignoring the broker's lease.
    let raw = Connection::open(p.join("broker.sqlite3")).unwrap();
    raw.busy_timeout(Duration::from_millis(30)).unwrap();
    let start = std::time::Instant::now();
    let err = raw.execute_batch("BEGIN IMMEDIATE").unwrap_err();
    assert_eq!(
        err.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy)
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    drop(raw);
    store.transaction(0, reserve).unwrap();
    assert!(fs::metadata(p.join("broker.sqlite3-wal")).unwrap().len() > 0);
    assert_eq!(store.checkpoint().unwrap(), (0, 0, 0));
    assert_eq!(fs::metadata(p.join("broker.sqlite3-wal")).unwrap().len(), 0);
    let floor = store.floor().unwrap();
    drop(store);
    assert_eq!(
        SqliteStore::open(&p, &broker(), &floor)
            .unwrap()
            .snapshot()
            .unwrap(),
        successor()
    );
}
#[test]
fn rejected_transactions_and_real_sqlite_full_are_atomic() {
    let p = path("full");
    let mut s = create(&p);
    let old = s.snapshot().unwrap();
    assert_eq!(s.transaction(1, reserve), Err("invalid_transition"));
    assert_eq!(
        s.transaction(0, |s| {
            reserve(s)?;
            Err::<(), _>("authority_denied")
        }),
        Err("authority_denied")
    );
    assert_eq!(s.snapshot().unwrap(), old);
    // max_page_count bounds this disposable DB only; no disk exhaustion/host config.
    s.checkpoint().unwrap();
    let pages: i64 = s
        .conn
        .query_row("PRAGMA page_count", [], |r| r.get(0))
        .unwrap();
    s.conn.pragma_update(None, "max_page_count", pages).unwrap();
    let tx = s.conn.transaction().unwrap();
    let error = tx
        .execute(
            "INSERT INTO history VALUES(1,'','full',zeroblob(1000000))",
            [],
        )
        .unwrap_err();
    assert_eq!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DiskFull)
    );
    drop(tx);
    assert_eq!(s.snapshot().unwrap(), old);
    assert_eq!(s.transaction(0, reserve), Err("unready"));
    assert!(!p.join("QUARANTINE").exists());
    assert!(s.poisoned.get());
    drop(s);
    assert_eq!(
        SqliteStore::open(&p, &broker(), &genesis_floor())
            .unwrap()
            .snapshot()
            .unwrap(),
        old
    );
}
#[test]
fn crash_boundaries_recover_complete_claim_t0_and_high_water() {
    for stage in [
        "after_begin",
        "after_candidate",
        "after_history",
        "after_water",
        "after_commit",
    ] {
        let p = path(stage);
        drop(create(&p));
        let status = child_command(&p)
            .env("CLIMAX_SQLITE_CRASH", stage)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(86), "{stage}");
        let s = SqliteStore::open(&p, &broker(), &genesis_floor())
            .unwrap()
            .snapshot()
            .unwrap();
        assert_eq!(
            s,
            if stage == "after_commit" {
                successor()
            } else {
                genesis()
            },
            "{stage}"
        );
    }
}
#[test]
fn actual_sync_crash_and_io_failure() {
    let library = PathBuf::from(
        std::env::var_os("CLIMAX_FAULT_LIBRARY")
            .expect("build the local fault shim via sqlite-qualify.py"),
    );
    for (mode, index) in [
        ("eio", 1),
        ("eio", 2),
        ("crash_before_sync", 1),
        ("crash_before_sync", 2),
        ("crash_after_sync", 1),
        ("crash_after_sync", 2),
    ] {
        let p = path(mode);
        drop(create(&p));
        let arm = p.join("fault-arm");
        let status = child_command(&p)
            .env("LD_PRELOAD", &library)
            .env("CLIMAX_IO_MODE", mode)
            .env("CLIMAX_SYNC_INDEX", index.to_string())
            .env("CLIMAX_FAULT_ARM", &arm)
            .env("CLIMAX_FAULT_DIRECTORY", &p)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(if mode == "eio" { 0 } else { 87 }));
        assert!(
            p.join("fault-hit").exists(),
            "actual database sync interception required"
        );
        let s = SqliteStore::open(&p, &broker(), &genesis_floor())
            .unwrap()
            .snapshot()
            .unwrap();
        assert!(
            s == genesis() || s == successor(),
            "{mode}: no partial T0/claim/high-water"
        );
        println!(
            "SYNC_FAULT {mode} sync={index} recovered revision {}",
            s.revision()
        );
    }
}
fn make_v1(p: &Path) {
    drop(create(p));
    strip_v2(p);
}
fn strip_v2(p: &Path) {
    let c = Connection::open(p.join("broker.sqlite3")).unwrap();
    c.execute_batch("BEGIN; DROP VIEW authority; DROP VIEW workspaces; DROP VIEW retry_claims; DROP VIEW operations; DROP VIEW current_image; DROP TABLE high_water; DELETE FROM migrations WHERE version=2; PRAGMA user_version=1; COMMIT;").unwrap();
}
#[test]
fn transactional_migration_and_crashes() {
    for stage in ["migration_ddl", "migration_water", "complete"] {
        let p = path(stage);
        make_v1(&p);
        if stage != "complete" {
            assert_eq!(
                child_command(&p)
                    .env("CLIMAX_SQLITE_CRASH", stage)
                    .status()
                    .unwrap()
                    .code(),
                Some(86)
            );
            let c = Connection::open(p.join("broker.sqlite3")).unwrap();
            assert_eq!(
                c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                1
            );
            assert_eq!(
                c.query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE name='high_water'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                0
            );
        }
        let s = SqliteStore::open(&p, &broker(), &genesis_floor()).unwrap();
        assert_eq!(s.snapshot().unwrap(), genesis());
        assert_eq!(
            s.conn
                .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
}
#[test]
fn future_downgrade_corrupt_truncated_and_identity_fail_closed() {
    for statement in [
        "PRAGMA user_version=3",
        "PRAGMA user_version=0",
        "PRAGMA user_version=1",
        "UPDATE migrations SET source_sha256='wrong' WHERE version=1",
        "UPDATE history SET digest='wrong'",
        "UPDATE high_water SET revision=10",
        "UPDATE identity SET container_id='wrong'",
        "CREATE TABLE alien(x)",
    ] {
        let p = path("invalid");
        drop(create(&p));
        let c = Connection::open(p.join("broker.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        c.execute_batch(statement).unwrap();
        drop(c);
        assert!(
            SqliteStore::open(&p, &broker(), &genesis_floor()).is_err(),
            "{statement}"
        );
    }
    for content in [b"not a database".as_slice(), &[0; 64], &[]] {
        let p = path("corrupt");
        drop(create(&p));
        fs::write(p.join("broker.sqlite3"), content).unwrap();
        assert!(SqliteStore::open(&p, &broker(), &genesis_floor()).is_err());
        assert_eq!(fs::read(p.join("broker.sqlite3")).unwrap(), content);
        assert!(p.join("QUARANTINE").exists());
    }
    let p = path("identity");
    let s = create(&p);
    let floor = s.floor().unwrap();
    drop(s);
    let mut other = broker().value().clone();
    other["store_generation"] = json!("99");
    assert!(matches!(
        SqliteStore::open(&p, &record(other, "component"), &floor),
        Err("stale_identity")
    ));
    assert_eq!(
        SqliteStore::open(&p, &broker(), &floor)
            .unwrap()
            .snapshot()
            .unwrap(),
        genesis()
    );
}
#[test]
fn backup_restore_freshness_tombstones_and_clone_quarantine() {
    let p = path("source");
    let mut s = create(&p);
    let backup = path("backup");
    let b = s.backup(&backup).unwrap();
    assert_eq!(b.snapshot().unwrap(), genesis());
    drop(b);
    s.transaction(0, reserve).unwrap();
    assert_eq!(
        s.conn
            .query_row("SELECT count(*) FROM operations", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        s.conn
            .query_row("SELECT count(*) FROM retry_claims", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        s.conn
            .query_row("SELECT count(*) FROM authority", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    let floor = s.floor().unwrap();
    let rpath = path("restore");
    let r = SqliteStore::restore_quarantined(&backup, &rpath, "new-quarantined-container").unwrap();
    assert_eq!(r.snapshot().unwrap(), genesis());
    assert_eq!(r.meets_floor(&floor), Err("quarantined"));
    drop(r);
    assert!(matches!(
        SqliteStore::open(&rpath, &broker(), &genesis_floor()),
        Err("quarantined")
    ));
    let latest = path("latest");
    let b = s.backup(&latest).unwrap();
    assert_eq!(b.snapshot().unwrap(), successor());
    b.meets_floor(&floor).unwrap();
    drop(b);
    let rpath2 = path("restore-latest");
    let r = SqliteStore::restore_quarantined(&latest, &rpath2, "new-container-two").unwrap();
    assert_eq!(r.snapshot().unwrap(), successor());
    r.meets_floor(&floor).unwrap();
    drop(r);
    assert!(SqliteStore::open(&rpath2, &broker(), &floor).is_err());
    assert_eq!(
        SqliteStore::open_quarantined(&rpath2)
            .unwrap()
            .snapshot()
            .unwrap(),
        successor()
    );
    s.checkpoint().unwrap();
    drop(s);
    // Only this synthetic, closed, checkpointed source is copied to simulate a clone.
    let cloned = path("clone");
    fs::create_dir(&cloned).unwrap();
    for name in ["FORMAT", "writer.lock", "broker.sqlite3"] {
        fs::copy(p.join(name), cloned.join(name)).unwrap();
    }
    assert!(SqliteStore::open(&cloned, &broker(), &floor).is_err());
    let mut stale = genesis_floor();
    stale.revision = 99;
    assert!(SqliteStore::open(&p, &broker(), &stale).is_err());
}
#[test]
fn no_implicit_open_create_or_aliases() {
    let p = path("new");
    assert!(SqliteStore::open(&p, &broker(), &genesis_floor()).is_err());
    assert!(!p.exists());
    let s = create(&p);
    assert!(SqliteStore::create_synthetic(&p, broker(), vec![], true).is_err());
    drop(s);
    #[cfg(unix)]
    {
        let link = path("symlink");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(SqliteStore::open(&link, &broker(), &genesis_floor()).is_err());
        let hard = path("hardlink");
        fs::hard_link(p.join("broker.sqlite3"), &hard).unwrap();
        assert!(SqliteStore::open(&p, &broker(), &genesis_floor()).is_err());
    }
}

#[test]
fn external_floor_detects_same_path_rewind_and_panic_rolls_back() {
    let p = path("rewind");
    let mut s = create(&p);
    s.checkpoint().unwrap();
    drop(s);
    let old = path("closed-synthetic-image");
    fs::copy(p.join("broker.sqlite3"), &old).unwrap();
    let mut s = SqliteStore::open(&p, &broker(), &genesis_floor()).unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _: Result<()> = s.transaction(0, |state| {
            reserve(state)?;
            panic!("synthetic callback failure");
        });
    }));
    assert!(panic.is_err());
    assert_eq!(s.snapshot().unwrap(), genesis());
    s.transaction(0, reserve).unwrap();
    let floor = s.floor().unwrap();
    s.checkpoint().unwrap();
    drop(s);
    fs::copy(old, p.join("broker.sqlite3")).unwrap();
    assert!(SqliteStore::open(&p, &broker(), &floor).is_err());
    assert!(p.join("QUARANTINE").exists());
    assert!(SqliteStore::open(&p, &broker(), &genesis_floor()).is_err());
}

#[test]
fn migration_preserves_nonempty_owner_history() {
    let p = path("migrate-nonempty");
    let mut s = create(&p);
    s.transaction(0, reserve).unwrap();
    let expected = s.snapshot().unwrap();
    let floor = s.floor().unwrap();
    drop(s);
    strip_v2(&p);
    let s = SqliteStore::open(&p, &broker(), &floor).unwrap();
    assert_eq!(s.snapshot().unwrap(), expected);
    assert_eq!(s.floor().unwrap(), floor);
}

// f01: LIKE 'sqlite_%' hid arbitrary sqliteX names because '_' is a wildcard.
// Every fixture is task-owned; schema edits use the sole connection after closing
// the broker, except the explicit owned-connection backup guard test below.
fn hidden_schema_objects() -> [&'static str; 5] {
    [
        "CREATE TABLE sqliteXtable(value INTEGER UNIQUE)",
        "CREATE VIEW sqliteXview AS SELECT revision FROM history",
        "CREATE INDEX sqliteXindex ON history(predecessor)",
        "CREATE TRIGGER sqliteXerase AFTER INSERT ON history BEGIN DELETE FROM history WHERE revision < NEW.revision; END",
        "CREATE TRIGGER SqLiTeXeraseIdentity AFTER UPDATE ON identity BEGIN DELETE FROM history; END",
    ]
}
fn durable_rows(conn: &Connection) -> Vec<(i64, String, String, Vec<u8>)> {
    conn.prepare("SELECT revision,predecessor,digest,image FROM history ORDER BY revision")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}
fn inspect_disk(path: &Path) -> Connection {
    Connection::open_with_flags(
        path.join("broker.sqlite3"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
}
fn inject_schema(path: &Path, statement: &str) {
    let conn = Connection::open(path.join("broker.sqlite3")).unwrap();
    conn.execute_batch(statement).unwrap();
}
#[test]
fn correction_f01_rejects_history_erasing_trigger_before_admission() {
    let p = path("f01-exact-trigger");
    drop(create(&p));
    inject_schema(
        &p,
        "CREATE TRIGGER sqliteXerase AFTER UPDATE ON high_water BEGIN DELETE FROM history WHERE revision < NEW.revision; END",
    );
    let before = durable_rows(&inspect_disk(&p));
    match SqliteStore::open(&p, &broker(), &genesis_floor()) {
        Err("quarantined") => {}
        Err(other) => panic!("unexpected rejection: {other}"),
        Ok(mut store) => {
            let result = store.transaction(0, |_| Ok("admitted-result"));
            let after = durable_rows(&store.conn);
            panic!(
                "unsupported trigger admitted: result={result:?}, history revisions before={:?}, after={:?}",
                before.iter().map(|r| r.0).collect::<Vec<_>>(),
                after.iter().map(|r| r.0).collect::<Vec<_>>()
            );
        }
    }
    assert_eq!(durable_rows(&inspect_disk(&p)), before);
    assert!(p.join("QUARANTINE").exists());
}
#[test]
fn correction_f01_rejects_extra_objects_before_reopen_or_migration() {
    for version in [1, 2] {
        for statement in hidden_schema_objects() {
            let p = path("f01-reopen");
            let mut store = create(&p);
            store.transaction(0, reserve).unwrap();
            let floor = store.floor().unwrap();
            drop(store);
            if version == 1 {
                strip_v2(&p);
            }
            inject_schema(&p, statement);
            let before = durable_rows(&inspect_disk(&p));
            assert!(
                matches!(SqliteStore::open(&p, &broker(), &floor), Err("quarantined")),
                "version {version}: {statement}"
            );
            let conn = inspect_disk(&p);
            assert_eq!(durable_rows(&conn), before, "{statement}");
            assert_eq!(
                conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                version
            );
            assert_eq!(
                conn.query_row("SELECT count(*) FROM migrations", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                version
            );
            if version == 1 {
                assert_eq!(
                    conn.query_row(
                        "SELECT count(*) FROM sqlite_schema WHERE name='high_water'",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                    0
                );
            }
            assert!(p.join("QUARANTINE").exists());
        }
    }
}
#[test]
fn correction_f01_quarantined_open_and_restore_reject_extra_objects() {
    for statement in hidden_schema_objects() {
        for restored in [false, true] {
            let source = path("f01-source");
            let backup = path("f01-backup");
            let mut store = create(&source);
            store.transaction(0, reserve).unwrap();
            drop(store.backup(&backup).unwrap());
            drop(store);
            let p = if restored {
                let destination = path("f01-restored");
                drop(
                    SqliteStore::restore_quarantined(&backup, &destination, "f01-container")
                        .unwrap(),
                );
                destination
            } else {
                backup
            };
            inject_schema(&p, statement);
            let before = durable_rows(&inspect_disk(&p));
            assert!(
                matches!(SqliteStore::open_quarantined(&p), Err("quarantined")),
                "{statement}"
            );
            if !restored {
                let destination = path("f01-rejected-restore");
                assert!(
                    matches!(
                        SqliteStore::restore_quarantined(&p, &destination, "f01-rejected"),
                        Err("quarantined")
                    ),
                    "{statement}"
                );
                assert!(
                    !destination.exists(),
                    "unsupported backup must not reach destination creation"
                );
            }
            assert_eq!(durable_rows(&inspect_disk(&p)), before);
        }
    }
}
#[test]
fn correction_f01_backup_rejects_extra_objects_before_copy() {
    for statement in hidden_schema_objects() {
        let p = path("f01-backup-source");
        let destination = path("f01-rejected-backup");
        let mut store = create(&p);
        store.transaction(0, reserve).unwrap();
        // Private test access changes the schema using this same sole writer;
        // no public API exposes SQL or permits a concurrent schema writer.
        store.conn.execute_batch(statement).unwrap();
        let before = durable_rows(&store.conn);
        assert!(
            matches!(store.backup(&destination), Err("quarantined")),
            "{statement}"
        );
        assert!(
            !destination.exists(),
            "unsupported source must not reach copy/rebinding"
        );
        assert_eq!(durable_rows(&store.conn), before);
    }
}

#[test]
fn identity_legacy_codec_and_policy_selection_are_monotonic() {
    let legacy = codec::encode_legacy(&genesis()).unwrap();
    assert_eq!(codec::decode(&legacy).unwrap(), genesis());

    let p = path("external-policy");
    let mut store = create(&p);
    let original = store.floor().unwrap();
    store.transaction(0, reserve).unwrap();
    let owned = store.snapshot().unwrap();
    let owner_before = owned.operations()["m04-operation"].clone();
    let after_reserve = store.floor().unwrap();
    store
        .transaction(after_reserve.revision, |state| state.select_policy(7, &"a".repeat(64)))
        .unwrap();
    let selected = store.floor().unwrap();
    assert_eq!(after_reserve.revision, original.revision + 1);
    assert_eq!(selected.revision, after_reserve.revision + 1);
    assert_ne!(selected.digest, after_reserve.digest);
    let selected_state = store.snapshot().unwrap();
    assert_eq!(
        selected_state.policy_selection().unwrap(),
        &json!({"schema":"climax.policy-selection/1","epoch":7,"digest":"a".repeat(64)})
    );
    assert_eq!(
        selected_state.operations()["m04-operation"],
        owner_before,
        "policy selection must not rewrite historical operation owner/plan truth"
    );
    let before = selected_state;
    assert_eq!(
        store.transaction(selected.revision, |state| state.select_policy(6, &"b".repeat(64))),
        Err("stale_policy")
    );
    assert_eq!(store.snapshot().unwrap(), before);
    drop(store);

    let reopened = SqliteStore::open(&p, &broker(), &selected).unwrap();
    assert_eq!(
        reopened.snapshot().unwrap().policy_selection().unwrap()["epoch"],
        7
    );
}

#[test]
fn unchanged_legacy_transaction_preserves_history_floor_and_validates_every_call() {
    let p = path("unchanged");
    let mut store = create(&p);
    store.transaction(0, reserve).unwrap();
    let revision = store.snapshot().unwrap().revision();
    store.transaction(revision, |state| {
        state.operations.get_mut("m04-operation").unwrap().cancel_requested = true;
        Ok(())
    }).unwrap();
    let state = store.snapshot().unwrap();
    let floor = store.floor().unwrap();
    let before = fs::read(p.join("broker.sqlite3-wal")).unwrap();
    for _ in 0..20 {
        assert_eq!(store.transaction(state.revision(), |state| {
            state.operations.get_mut("m04-operation").unwrap().cancel_requested = true;
            Ok("validated")
        }).unwrap(), "validated");
    }
    assert_eq!(store.snapshot().unwrap(), state);
    assert_eq!(store.floor().unwrap(), floor);
    assert_eq!(fs::read(p.join("broker.sqlite3-wal")).unwrap(), before);
    assert_eq!(store.transaction(state.revision() - 1, |_| Ok(())), Err("invalid_transition"));
    assert_eq!(store.transaction(state.revision(), |_| Err::<(), _>("permission_denied")), Err("permission_denied"));
    assert_eq!(store.transaction(state.revision(), |state| {
        state.operations.clear(); Ok(())
    }), Err("invalid_transition"));
    drop(store);
    let reopened = SqliteStore::open(&p, &broker(), &floor).unwrap();
    assert_eq!(reopened.snapshot().unwrap(), state);
    drop(reopened);
    fs::remove_dir_all(p).unwrap();
}

#[test]
fn unchanged_memory_transaction_keeps_pending_commit_failure() {
    let mut memory = MemoryStore::new(broker(), vec![foreign()], true).unwrap();
    memory.fail_next_commit();
    assert_eq!(memory.transaction(0, |_| Ok("checked")).unwrap(), "checked");
    assert_eq!(memory.snapshot().unwrap().revision(), 0);
    assert_eq!(memory.transaction(0, reserve), Err("quarantined"));
    assert_eq!(memory.snapshot().unwrap().revision(), 0);
}

#[test]
fn capacity_preparation_refusal_precedes_legacy_sql_and_evaluates_original_once() {
    let p=path("guarded-legacy");let mut store=create(&p);
    let old=store.snapshot().unwrap();let floor=store.floor().unwrap();
    let files=["broker.sqlite3","broker.sqlite3-wal"];
    let bytes:Vec<_>=files.iter().map(|n|fs::read(p.join(n)).unwrap()).collect();
    let calls=Cell::new(0);
    assert_eq!(store.transaction_guarded(0,|state|{calls.set(calls.get()+1);reserve(state)},|pending| {
        assert_eq!(pending.parent,&old);assert_eq!(pending.next.revision(),1);
        assert_eq!(pending.next.operations.len(),1);
        assert_eq!(pending.previous_digest,floor.digest);assert_ne!(pending.digest,floor.digest);
        assert_eq!(pending.previous_image_bytes,codec::encode(pending.parent)?.len());
        let bound=crate::production::capacity::describe(pending,&json!({"events":100,"attempts":100,"exchanges":100}),None)?;
        assert_eq!(bound.charge,"admit");
        assert_eq!(bound.before["head_bytes"],pending.previous_image_bytes);
        assert_eq!(bound.after["head_bytes"],pending.image_bytes);
        assert_eq!(pending.image_bytes,pending.payload_bytes);assert!(!pending.checkpoint);
        assert_eq!(pending.format,"climax.broker-store/1");
        Err("capacity_completion_exhausted")
    }),Err("capacity_completion_exhausted"));
    assert_eq!(calls.get(),1);assert_eq!(store.snapshot().unwrap(),old);assert_eq!(store.floor().unwrap(),floor);
    for (name,expected) in files.iter().zip(bytes) {assert_eq!(fs::read(p.join(name)).unwrap(),expected);}
    assert_eq!(store.transaction_guarded(0,|_|Ok("unchanged"),|_|panic!("no allocation for unchanged state")),Ok(("unchanged",false)));
    let (_,changed)=store.transaction_guarded(0,reserve,|pending| {
        assert_eq!(pending.next.operations.len(),1);Ok(())
    }).unwrap();
    assert!(changed);assert_eq!(store.snapshot().unwrap().revision(),1);
    drop(store);fs::remove_dir_all(p).unwrap();
}
