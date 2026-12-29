//! One protected native physical-owner genesis, resumed only by its original
//! activation intent. Unknown state is never cleaned up, quarantined or reset.
use super::*;
use climax_ipc::production::{GenesisJournal, InitializationAdmission};

fn connect_genesis(path: &Path) -> Result<Connection> {
    // The journal has checked and pinned every allowed file, including SQLite's
    // possible interrupted rollback journal. SQLite itself performs its recovery
    // while this constructor holds the original exclusive native lease.
    need(rusqlite::version() == "3.53.4", "unqualified_sqlite")?;
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(replay_error)?;
    let qualified = parse(include_bytes!("../../../tools/climax/sqlite.json"))?;
    need(
        c.query_row("SELECT sqlite_source_id()", [], |r| r.get::<_, String>(0))
            .map_err(replay_error)?
            == qualified["source_id"],
        "unqualified_sqlite",
    )?;
    c.busy_timeout(Duration::from_millis(100))
        .map_err(replay_error)?;
    c.execute_batch("PRAGMA locking_mode=EXCLUSIVE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;").map_err(replay_error)?;
    Ok(c)
}
fn activate_genesis(c: &Connection) -> Result<()> {
    c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=64; PRAGMA journal_size_limit=1048576; PRAGMA max_page_count=32768;").map_err(replay_error)?;
    for (query, wanted) in [
        ("PRAGMA synchronous", 2),
        ("PRAGMA foreign_keys", 1),
        ("PRAGMA trusted_schema", 0),
    ] {
        need(
            c.query_row(query, [], |r| r.get::<_, i64>(0))
                .map_err(replay_error)?
                == wanted,
            "unqualified_sqlite",
        )?;
    }
    need(
        c.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
            .map_err(replay_error)?
            == "wal",
        "unqualified_sqlite",
    )?;
    c.execute_batch("BEGIN EXCLUSIVE; COMMIT;")
        .map_err(replay_error)?;
    Ok(())
}
impl ReceiptStore {
    pub fn create_or_resume_production(
        admission: &InitializationAdmission,
        context: SyntheticContext,
    ) -> Result<Self> {
        Self::genesis_with(admission, context, &mut |_| Ok(()))
    }
    fn genesis_with(
        admission: &InitializationAdmission,
        context: SyntheticContext,
        hook: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<Self> {
        need(
            context.production()
                && context.value()["schema"] == "climax.supervisor-online-context/1",
            "native_context_required",
        )?;
        need(
            admission.domain() == "supervisor"
                && admission.owner() == context.writer()
                && admission.root() == Path::new(context.root()).join("receipts")
                && admission.context_sha256()
                    == Some(raw_digest(&canonical(context.value())?).as_str()),
            "genesis_binding",
        )?;
        admission.check()?;
        if context.durable_value().get("workload").is_some() {
            admission.require_capability("supervisor.separated-workload/2")?;
        }
        check_root(Path::new(context.root()))?;
        let mut journal = GenesisJournal::open(admission)?;
        hook("native_prepared")?;
        let id = identity(admission.root(), &context)?;
        let identity_bytes = canonical(&id)?;
        let initial = Floor {
            sequence: 0,
            digest: raw_digest(&identity_bytes),
        };
        let complete = journal.complete(&initial.value())?;
        let observed = if complete {
            Some(climax_ipc::production::load(admission.floor_path())?)
        } else {
            None
        };
        if let Some(observed) = &observed {
            need(observed == &initial.value(), "genesis_unexpected_history")?;
        }
        let minimum = observed
            .as_ref()
            .map(Floor::decode)
            .transpose()?
            .unwrap_or(initial.clone());
        journal.check()?;
        let mut c = connect_genesis(&admission.root().join("physical.sqlite3"))?;
        hook("database_opened")?;
        if schema(&c)?.is_empty() {
            need(!complete, "genesis_missing_database")?;
            need(
                c.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))
                    .map_err(replay_error)?
                    == 0
                    && c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                        .map_err(replay_error)?
                        == 0,
                "genesis_unknown_database",
            )?;
            journal.check()?;
            c.execute_batch("PRAGMA auto_vacuum=INCREMENTAL").map_err(replay_error)?;
            activate_genesis(&c)?;
            hook("database_activated")?;
            journal.check()?;
            let tx = c
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(replay_error)?;
            hook("transaction_started")?;
            tx.execute_batch(SQL).map_err(replay_error)?;
            hook("schema_created")?;
            tx.execute("INSERT INTO identity VALUES(1,?1)", [&identity_bytes])
                .map_err(replay_error)?;
            hook("identity_inserted")?;
            tx.execute("INSERT INTO high_water VALUES(1,0,?1)", [&initial.digest])
                .map_err(replay_error)?;
            hook("floor_inserted")?;
            journal.check()?;
            tx.commit().map_err(replay_error)?;
            hook("genesis_committed")?;
            File::open(admission.root())
                .map_err(source_error)?
                .sync_all()
                .map_err(source_error)?;
            hook("database_directory_synced")?;
        }
        journal.check()?;
        let (stored_id, state, floor, _) = replay(
            &c,
            admission.root(),
            &context,
            &minimum,
            crate::model::READER_CAPABILITIES,
        )?;
        need(stored_id == id, "genesis_identity_changed")?;
        need(floor == initial, "genesis_unexpected_history")?;
        journal.check()?;
        activate_genesis(&c)?;
        if let Some(observed) = observed {
            need(
                climax_ipc::production::load(admission.floor_path())? == observed,
                "genesis_floor_changed",
            )?;
        } else {
            hook("before_floor")?;
            journal.publish_floor(&initial.value())?;
            hook("floor_published")?;
        }
        journal.check()?;
        let lock = journal.into_lease()?;
        Ok(Self {
            connection: c,
            _lease: lock,
            root: admission.root().into(),
            identity: id,
            context,
            state,
            floor,
            poisoned: std::cell::Cell::new(false),
            capacity: None,
            production_floor: Some(admission.floor_path().into()),
            workload_binding: None,
        })
    }
}

#[cfg(test)]
#[path = "../../ipc/tests/support/genesis_fixture.rs"]
mod fixture;
#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    fn setup() -> fixture::ActivationFixture {
        let corpus: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/climax/v2/corpus.json"
        ))
        .unwrap();
        let p = &corpus["fixtures"]["plan"];
        let mut owner = p["components"]["supervisor"].clone();
        owner["build_digest"] = json!(fixture::image());
        let mut f = fixture::ActivationFixture::new(
            "supervisor",
            owner.clone(),
            Value::Null,
            crate::model::READER_CAPABILITIES,
            crate::model::READER_CAPABILITIES,
            &[],
        );
        fixture::mkdir(&f.root.join("state"));
        fixture::mkdir(&f.root.join("physical"));
        let mut identity = p["identity"].clone();
        let profile = raw_digest(climax_ipc::production::PROFILE);
        identity["profile"]["ref"] = json!("climax-host-user-verity-v1");
        identity["profile"]["policy_digest"] = json!(profile);
        let context = json!({"schema":"climax.supervisor-online-context/1","writer":owner,"peer":p["components"]["broker"],
            "identity":identity,"root":f.root.join("physical"),"run_as":p["bounds"]["run_as"],"profile_digest":profile});
        let root = f.root.join("physical/receipts");
        let floor = f.root.join("state/supervisor-floor.json");
        fixture::initialize(&mut f, "supervisor", &root, &floor, Some(&context));
        fixture::write(&f.root.join("config/context.json"), &context);
        f
    }
    fn admission(path: &Path) -> (InitializationAdmission, SyntheticContext) {
        let v = climax_ipc::production::load(path).unwrap();
        let d = &v["initialization"]["domains"]["supervisor"];
        let root = path.parent().unwrap().parent().unwrap();
        let context = climax_ipc::production::load(&root.join("config/context.json")).unwrap();
        let ctx =
            SyntheticContext::decode_production_online(&canonical(&context).unwrap()).unwrap();
        let a = InitializationAdmission::open(
            path,
            "supervisor",
            ctx.writer(),
            Path::new(d["root"].as_str().unwrap()),
            Path::new(d["floor"].as_str().unwrap()),
            Some(raw_digest(&canonical(ctx.value()).unwrap()).as_str()),
        )
        .unwrap();
        (a, ctx)
    }
    #[test]
    fn genesis_sqlite_crash_child() {
        let Some(path) = std::env::var_os("CLIMAX_SUPERVISOR_GENESIS_CHILD") else {
            return;
        };
        let stage = std::env::var("CLIMAX_SUPERVISOR_GENESIS_STAGE").unwrap();
        let (a, ctx) = admission(Path::new(&path));
        let _ = ReceiptStore::genesis_with(&a, ctx, &mut |name| {
            if name == stage {
                std::process::exit(87);
            }
            Ok(())
        })
        .unwrap();
        panic!("unreached {stage}");
    }
    #[test]
    fn genesis_sqlite_process_crashes_keep_original_physical_identity() {
        for stage in [
            "native_prepared",
            "database_opened",
            "database_activated",
            "transaction_started",
            "schema_created",
            "identity_inserted",
            "floor_inserted",
            "genesis_committed",
            "database_directory_synced",
            "before_floor",
            "floor_published",
        ] {
            let f = setup();
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "storage::genesis::tests::genesis_sqlite_crash_child",
                    "--nocapture",
                ])
                .env("CLIMAX_SUPERVISOR_GENESIS_CHILD", &f.path)
                .env("CLIMAX_SUPERVISOR_GENESIS_STAGE", stage)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(87), "{stage}");
            let (a, ctx) = admission(&f.path);
            let store = ReceiptStore::create_or_resume_production(&a, ctx.clone())
                .unwrap_or_else(|e| panic!("{stage}: {e}"));
            assert_eq!(store.floor.sequence, 0);
            assert!(store.state.attempts.is_empty());
            assert_eq!(store.identity["context"], ctx.durable_value());
            assert_eq!(
                climax_ipc::production::load(a.floor_path()).unwrap(),
                store.floor().value()
            );
            assert_eq!(
                store
                    .connection
                    .query_row("SELECT count(*) FROM journal", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                0
            );
            let id = store.identity.clone();
            let floor = store.floor();
            store.checkpoint().unwrap();
            drop(store);
            let store = ReceiptStore::create_or_resume_production(&a, ctx).unwrap();
            assert_eq!(store.identity, id);
            assert_eq!(store.floor(), floor);
            assert!(!a.root().join("QUARANTINE").exists());
        }
    }
    #[test]
    fn replacement_reopens_a_clean_supervisor_journal_without_the_old_database() {
        let f = setup();
        let (admitted, context) = admission(&f.path);
        let original = ReceiptStore::create_or_resume_production(&admitted, context.clone()).unwrap();
        let old_floor = original.floor();
        original.checkpoint().unwrap();
        drop(original);
        let context_sha256 = raw_digest(&canonical(context.value()).unwrap());
        assert!(ReceiptStore::stage_replacement("update-test", context.clone(),
            &"0".repeat(64)).is_err());
        let (stage, floor) = ReceiptStore::stage_replacement("update-test", context.clone(), &context_sha256).unwrap();
        assert_ne!(floor, old_floor);
        assert_eq!(ReceiptStore::stage_replacement("update-test", context.clone(), &context_sha256).unwrap(),
            (stage.clone(), floor.clone()));
        let old_path = admitted.root();
        let original_digest = raw_digest(&fs::read(old_path.join("physical.sqlite3")).unwrap());
        let inert = old_path.with_file_name(".old-receipts");
        fs::rename(old_path, &inert).unwrap();
        fs::rename(&stage, old_path).unwrap();
        let restored = ReceiptStore::open(old_path, context.clone(), &floor).unwrap();
        assert_eq!(restored.floor(), floor);
        assert_eq!(restored.context().durable_value(), context.durable_value());
        assert!(restored.state().attempts.is_empty());
        drop(restored);
        assert_eq!(raw_digest(&fs::read(inert.join("physical.sqlite3")).unwrap()), original_digest);
        assert!(ReceiptStore::inspect(old_path, &context, &old_floor).is_err());
    }

    #[test]
    fn genesis_resource_failure_retries_without_fabricating_floor_or_receipt() {
        let f = setup();
        let (a, ctx) = admission(&f.path);
        let result = ReceiptStore::genesis_with(&a, ctx.clone(), &mut |stage| {
            if stage == "before_floor" {
                Err("genesis_resource_exhausted".into())
            } else {
                Ok(())
            }
        });
        assert_eq!(result.err().unwrap(), "genesis_resource_exhausted");
        assert!(!a.floor_path().exists());
        assert!(!a.root().join("QUARANTINE").exists());
        let store = ReceiptStore::create_or_resume_production(&a, ctx).unwrap();
        assert_eq!(store.floor.sequence, 0);
        assert!(store.state.attempts.is_empty());
    }
    #[test]
    fn genesis_changed_context_and_unknown_store_preserve_all_existing_bytes() {
        let f = setup();
        let (a, ctx) = admission(&f.path);
        let mut changed = ctx.value().clone();
        changed["run_as"] = json!("other-user");
        let changed =
            SyntheticContext::decode_production_online(&canonical(&changed).unwrap()).unwrap();
        assert!(ReceiptStore::create_or_resume_production(&a, changed).is_err());
        assert!(!a.root().exists());
        let journal = GenesisJournal::open(&a).unwrap();
        drop(journal);
        {
            let c = Connection::open(a.root().join("physical.sqlite3")).unwrap();
            c.execute_batch("CREATE TABLE unknown_store(secret TEXT); INSERT INTO unknown_store VALUES('retained');").unwrap();
        }
        let before = fs::read(a.root().join("physical.sqlite3")).unwrap();
        assert!(ReceiptStore::create_or_resume_production(&a, ctx).is_err());
        assert_eq!(fs::read(a.root().join("physical.sqlite3")).unwrap(), before);
        assert!(!a.root().join("physical.sqlite3-wal").exists());
        let c = Connection::open_with_flags(
            a.root().join("physical.sqlite3"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        assert_eq!(
            c.query_row("SELECT secret FROM unknown_store", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "retained"
        );
        assert!(!a.root().join("QUARANTINE").exists());
        assert!(!a.floor_path().exists());
    }
    #[test]
    fn genesis_legacy_production_constructor_has_no_mutating_entrance() {
        let f = setup();
        let (a, ctx) = admission(&f.path);
        assert_eq!(
            ReceiptStore::create(a.root(), ctx).err().unwrap(),
            "initialization_admission_required"
        );
        assert!(!a.root().exists());
    }
    #[test]
    fn genesis_actual_sqlite_full_rolls_back_then_resumes_same_binding() {
        let f = setup();
        let (a, ctx) = admission(&f.path);
        let journal = GenesisJournal::open(&a).unwrap();
        let mut conn = connect_genesis(&a.root().join("physical.sqlite3")).unwrap();
        activate_genesis(&conn).unwrap();
        conn.pragma_update(None, "max_page_count", 1).unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        let error = tx.execute_batch(SQL).unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DiskFull)
        );
        assert_eq!(replay_error(error), "snapshot_resource_exhausted");
        drop(tx);
        drop(conn);
        drop(journal);
        assert!(!a.floor_path().exists());
        assert!(!a.root().join("QUARANTINE").exists());
        let store = ReceiptStore::create_or_resume_production(&a, ctx).unwrap();
        assert_eq!(store.floor().sequence, 0);
        assert!(store.state().attempts.is_empty());
    }
}
