//! Disposable non-effectful journal inputs for qualification, never packaged.
use super::*;

#[test]
fn repeated_executable_binds_each_command_position_without_changing_material_digest() {
    use std::os::unix::fs::PermissionsExt;
    // This resolver-only regression never executes the file or opens a native
    // owner store. Use the real test host, as native_only_tests does, while
    // preserving the production validator's rejection of a foreign hostname.
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    disk::hostname(&json!(hostname.trim())).unwrap();
    assert_eq!(disk::hostname(&json!(format!("{}-foreign", hostname.trim()))).unwrap_err(), "wrong_host");
    let base = std::env::var_os("CLIMAX_TEST_ROOT").map(PathBuf::from)
        .unwrap_or_else(||std::env::current_dir().unwrap());
    assert!(base.is_absolute());
    assert_eq!(std::fs::canonicalize(&base).unwrap(), base);
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let root = base.join(format!("sequence-material-{nonce}"));
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let exe = root.join("caller-selected");
    std::fs::write(&exe, b"not executed by this resolver test").unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
    let digest = raw_digest(b"not executed by this resolver test");
    let material = json!({"ref":"climax.execution-binding/1/0","digest":"a".repeat(64)});
    let e = json!({"workspace":root,"identity":{"workspace":{"root_identity":"b".repeat(64)}},
        "executables":[{"path":exe,"sha256":digest,"material":material}]});
    let h = Host {path:root.join("unused"), e:e.clone(), peer_scopes:vec![], external:None};
    let request = json!({"invocation":{"commands":[{"executable":exe},{"executable":exe}],
        "cwd":{"path":root,"root_identity":"b".repeat(64)},"stdin":{"kind":"none"}}});
    let (hashes, materials) = h.materials(&request, &e).unwrap();
    assert_eq!(hashes, vec![digest.clone(), digest]);
    assert_eq!(materials, json!([
        {"ref":"climax.execution-binding/1/0","digest":"a".repeat(64)},
        {"ref":"climax.execution-binding/1/1","digest":"a".repeat(64)}]));
    let mut stable=e.clone();stable["executables"][0]["material"]["ref"]=json!("climax.execution-binding/2/0");
    assert_eq!(h.materials(&request,&stable).unwrap().1,json!([
        {"ref":"climax.execution-binding/2/0","digest":"a".repeat(64)},
        {"ref":"climax.execution-binding/2/1","digest":"a".repeat(64)}]));
    for reference in ["foreign/0", "climax.execution-binding/1/+0", "climax.execution-binding/1/00", "climax.execution-binding/2/+0", "climax.execution-binding/2/00", "climax.execution-binding/3/0"] {
        let mut bad = e.clone(); bad["executables"][0]["material"]["ref"] = json!(reference);
        assert!(h.materials(&request, &bad).is_err());
    }
    std::fs::write(&exe, b"changed executable").unwrap();
    assert_eq!(h.materials(&request, &e).unwrap_err(), "unready");
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn legacy_restart_cannot_bypass_committed_policy_adoption() {
    use std::os::unix::fs::PermissionsExt;
    // This policy-journal fixture never dispatches or opens an installation.
    // Bind validation to the real host and an explicit private disposable root.
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    disk::hostname(&json!(hostname.trim())).unwrap();
    assert_eq!(disk::hostname(&json!(format!("{}-foreign", hostname.trim()))).unwrap_err(), "wrong_host");
    let task = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("explicit private disposable test root"));
    ipc::private_root(&task).unwrap();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = task.join(format!("policy-restart-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/climax/v1/corpus.json"
    ))
    .unwrap();
    let owner = Record::from_value(
        corpus["fixtures"]["plan"]["components"]["broker"].clone(),
        "component",
    )
    .unwrap();
    let mut legacy = json!({"schema":"climax.host-enrollment/1",
        "identity":corpus["fixtures"]["plan"]["identity"]});
    legacy["identity"]["policy_epoch"] = json!("1");
    let (epoch, digest) = external_identity::legacy_policy_binding(&legacy).unwrap();
    let inner = SqliteStore::create_historical_fixture(&root.join("broker"), owner.clone()).unwrap();
    let anchor = root.join("broker-floor.json");
    disk::save(&anchor, &floor(&inner).unwrap(), true).unwrap();
    let mut store = Durable { inner, anchor, migration:None, capacity:None, poisoned:false, generation:None,
        #[cfg(feature = "test-observation")]
        observations: (0, 0, 0),
    };
    assert_eq!(ensure_policy_selection(&mut store, &legacy).unwrap(), None);
    // Committing the unchanged legacy anchor alone is still restartable.
    store
        .transaction(0, |s| s.select_policy(epoch, &digest))
        .unwrap();
    assert_eq!(ensure_policy_selection(&mut store, &legacy).unwrap(), None);
    let revision = store.snapshot().unwrap().revision();
    store
        .transaction(revision, |s| s.select_policy(epoch + 1, &"a".repeat(64)))
        .unwrap();
    let before = store.snapshot().unwrap();
    assert_eq!(
        ensure_policy_selection(&mut store, &legacy).unwrap_err(),
        "stale_policy"
    );
    assert_eq!(store.snapshot().unwrap(), before);
    drop(store);
    let mut reopened = Durable::open(&root, &owner, false).unwrap();
    assert_eq!(
        ensure_policy_selection(&mut reopened, &legacy).unwrap_err(),
        "stale_policy"
    );
    assert_eq!(reopened.snapshot().unwrap(), before);
    drop(reopened);
    std::fs::remove_dir_all(root).unwrap();
}

struct Fixture(Value);
impl HostAuthority for Fixture {
    fn authenticate_retry(&self, r: &Record, _: &[u8]) -> climax_contracts::Result<()> {
        require(
            r.value()["principal"] == self.0["identity"]["principal"],
            "authority_denied",
        )
    }
    fn resolve(&self, _: &Record) -> climax_contracts::Result<Resolution> {
        Ok(Resolution {
            operation_id: "qualification-reserved".into(),
            identity: self.0["identity"].clone(),
            authority: self.0["authority"].clone(),
            components: self.0["components"].clone(),
            material_inputs: json!([]),
            executable_digests: vec![raw_digest(b"never executed")],
            locks: json!([]),
            now_ms: ipc::now_ms().unwrap(),
        })
    }
    fn current(
        &self,
        _: &ResolvedPlan,
        l: &Value,
        _: CheckStage,
    ) -> climax_contracts::Result<CurrentFacts> {
        Ok(CurrentFacts {
            identity: self.0["identity"].clone(),
            authority: self.0["authority"].clone(),
            components: self.0["components"].clone(),
            material_inputs: json!([]),
            locks: l.clone(),
            now_ms: ipc::now_ms().unwrap(),
            trusted_time: true,
            ready: true,
            approval_plan_digest: None,
            delegation: None,
            max_permit_lifetime_ms: 3000,
        })
    }
    fn authorize_control(&self, p: &ResolvedPlan, _: Control) -> climax_contracts::Result<()> {
        require(
            p.value()["identity"] == self.0["identity"],
            "authority_denied",
        )
    }
    fn verify_evidence(&self, _: &ResolvedPlan, _: &Record) -> climax_contracts::Result<()> {
        Err("authority_denied")
    }
    fn compare_legacy(&self, _: &Record, _: &[u8]) -> climax_contracts::Result<bool> {
        Err("authority_denied")
    }
    fn verify_absence(&self, _: &ResolvedPlan, _: &RecoveryProof) -> climax_contracts::Result<()> {
        Err("outcome_unknown")
    }
    fn authorize_retry_actor(&self, _: &ResolvedPlan, _: &str) -> climax_contracts::Result<()> {
        Err("authority_denied")
    }
}
#[test]
#[ignore = "requires freshly initialized disposable admission package root"]
fn seed_disposable_operation() {
    assert_eq!(
        std::fs::read_to_string("/proc/sys/kernel/hostname")
            .unwrap()
            .trim(),
        "climax-fixture"
    );
    let root = PathBuf::from(std::env::var_os("CLIMAX_PRODUCTION_ROOT").unwrap());
    let task = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap());
    assert!(
        (task.starts_with("/var/lib/climax-test/isolated/t041")
            || task.starts_with("/var/lib/climax-test/isolated/t042")
            || task.starts_with("/var/lib/climax-test/isolated/t047")
            || task.starts_with("/var/lib/climax-test/isolated/t062"))
            && root.starts_with(&task)
    );
    let e = enrollment(&root.join("config/enrollment.json")).unwrap();
    assert_eq!(e["admissions"], false);
    assert!(e["execution_store"].is_null());
    let identity = Record::from_value(e["components"]["broker"].clone(), "component").unwrap();
    let store = Durable::open(&root.join("state"), &identity, false).unwrap();
    assert!(
        Durable::open(&root.join("state"), &identity, false).is_err(),
        "one writer"
    );
    let mut b = Broker::new(store);
    let h = Fixture(e.clone());
    let q = json!({"schema":"climax.public-request/1","retry":{"schema":"climax.retry-identity/1","namespace":"admission-disposable","principal":e["identity"]["principal"],"scope":e["authority"]["local_ceiling"]["scope"],"key":"qualification-never-dispatch","request_contract":"climax.public-request/1"},
        "target_identity":e["identity"],"bounds":e["authority"]["local_ceiling"],
        "invocation":{"commands":[{"kind":"exec","executable":format!("{}/not-a-workload",e["workspace"].as_str().unwrap()),"executable_digest":raw_digest(b"never executed"),"argv":["never-executed"]}],"sequence":"stop_on_failure","cwd":{"path":e["workspace"],"root_identity":e["identity"]["workspace"]["root_identity"]},"environment":[],"ambient_environment":false,"stdin":{"kind":"none"}}});
    let raw = canonical(&q).unwrap();
    let admitted = b
        .admit(
            0,
            &Record::from_value(q["retry"].clone(), "retry_identity").unwrap(),
            &raw,
            &h,
        )
        .unwrap();
    let Admission::Reserved { owner, .. } = admitted else {
        panic!("new operation")
    };
    let op = b.status(&owner, &h).unwrap();
    assert_eq!(op.attempts().len(), 0);
    disk::save(&root.join("seed.json"),&json!({"owner":owner,"plan":op.plan().value(),"t0":op.t0().value(),"request_hex":climax_contracts::canonical::hex(&raw)}),true).unwrap();
    let anchor = disk::load(&root.join("state/broker-floor.json")).unwrap();
    assert_eq!(anchor["revision"], 1);
    let production = Host {
        path: root.join("config/enrollment.json"),
        e,
        peer_scopes: vec!["climax:read".into(), "climax:execute".into()],
        external: None,
    };
    assert!(
        production
            .resolve(&Record::from_value(q.clone(), "public-request").unwrap())
            .is_err(),
        "disabled admission"
    );
    assert!(production.authenticate_retry(&Record::from_value(json!({"schema":"climax.retry-identity/1","namespace":"admission-disposable","principal":{"issuer":"fake","subject":"fake","tenant":"fake","project":"fake"},"scope":q["retry"]["scope"],"key":"x","request_contract":"climax.public-request/1"}),"retry_identity").unwrap(),&raw).is_err());
    b.into_store().inner.checkpoint().unwrap();
}

#[test]
#[ignore = "requires disposable history root; creates a synthetic unconsumed T1 only"]
fn seed_unsettled_upgrade_fixture() {
    seed_disposable_operation();
    let root = PathBuf::from(std::env::var_os("CLIMAX_PRODUCTION_ROOT").unwrap());
    let task = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap());
    assert!(
        task.starts_with("/var/lib/climax-test/isolated/t042")
            && root.starts_with(&task)
    );
    let e = enrollment(&root.join("config/enrollment.json")).unwrap();
    let seed = disk::load(&root.join("seed.json")).unwrap();
    let owner = Record::from_value(e["components"]["broker"].clone(), "component").unwrap();
    let store = Durable::open(&root.join("state"), &owner, false).unwrap();
    let mut broker = Broker::new(store);
    let revision = broker.store().snapshot().unwrap().revision();
    broker
        .issue(
            revision,
            &seed["owner"],
            "unsettled-upgrade-attempt",
            "unsettled-upgrade-nonce",
            ipc::now_ms().unwrap() + 2000,
            None,
            &Fixture(e),
        )
        .unwrap();
    assert_eq!(
        broker.store().snapshot().unwrap().operations()["qualification-reserved"]
            .attempts()
            .len(),
        1
    );
    broker.into_store().inner.checkpoint().unwrap();
}

#[test]
fn migrated_inspection_requirement_is_idempotent() {
    let cap = crate::sqlite::migration_binding::CAPABILITY;
    for present in [false, true] {
        let mut required = std::collections::BTreeSet::from(["broker.history/1".to_string()]);
        if present { required.insert(cap.into()); }
        let mut report = json!({"required_capabilities": required});
        if present {
            let mut old = report.clone();
            old["required_capabilities"].as_array_mut().unwrap().push(json!(cap));
            assert_eq!(old["required_capabilities"].as_array().unwrap().iter()
                .filter(|v|v.as_str()==Some(cap)).count(), 2);
        }
        require_migrated_history(&mut report).unwrap();
        require_migrated_history(&mut report).unwrap();
        let values = report["required_capabilities"].as_array().unwrap();
        assert_eq!(values.iter().filter(|v| v.as_str()==Some(cap)).count(), 1);
        assert!(values.contains(&json!("broker.history/1")));
        println!("MIGRATED_INSPECTION_REPORT={}", report);
    }
    assert!(require_migrated_history(&mut json!({"required_capabilities": null})).is_err());
}


// One disposable /1 mechanism case, not a privileged capacity/helper acceptance test.
#[test]
fn legacy_recovery_live_wal_requires_explicit_checkpoint() {
    use std::os::unix::fs::{DirBuilderExt,MetadataExt};
    use crate::store::MemoryStore;
    const SELECTOR:&str="production::tests::legacy_recovery_live_wal_requires_explicit_checkpoint";
    assert!(!rustix::process::geteuid().is_root());
    let corpus:Value=serde_json::from_str(include_str!("../../../tests/conformance/climax/v1/corpus.json")).unwrap();
    let identity=Record::from_value(corpus["fixtures"]["plan"]["components"]["broker"].clone(),"component").unwrap();
    let change=|s:&mut DomainState|s.select_policy(1,&"a".repeat(64));
    if let Some(root)=std::env::var_os("CLIMAX_WAL_MECHANISM_CHILD") {
        let mut owner=Durable::open(Path::new(&root),&identity,false).unwrap();
        owner.transaction(0,change).unwrap();
        panic!("after_commit hook was not reached");
    }
    let base=PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("explicit disposable root"));
    ipc::private_root(&base).unwrap();
    let nonce=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let root=base.join(format!("live-wal-{}-{nonce}",std::process::id()));
    std::fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {fn drop(&mut self){std::fs::remove_dir_all(&self.0).unwrap();}}
    let cleanup=Cleanup(root.clone());
    let inner=SqliteStore::create_historical_fixture(&root.join("broker"),identity.clone()).unwrap();
    assert!(!inner.is_checkpoint());
    let initial_floor=floor(&inner).unwrap();
    disk::save(&root.join("broker-floor.json"),&initial_floor,true).unwrap();
    drop(inner);
    let format=std::fs::read(root.join("broker/FORMAT")).unwrap();
    assert_eq!(format,b"climax.broker-store/1\n");
    let mut expected=MemoryStore::new(identity.clone(),vec![],true).unwrap();
    expected.transaction(0,change).unwrap();
    let child=std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact",SELECTOR,"--nocapture"])
        .env_clear().env("CLIMAX_WAL_MECHANISM_CHILD",&root)
        .env("CLIMAX_SQLITE_CRASH","after_commit").env("RUST_TEST_THREADS","1")
        .status().unwrap();
    assert_eq!(child.code(),Some(86));
    assert_eq!(disk::load(&root.join("broker-floor.json")).unwrap(),initial_floor);
    let wal=root.join("broker/broker.sqlite3-wal");
    let interrupted=std::fs::metadata(&wal).unwrap();assert!(interrupted.len()>0);
    // Crucially retain this production owner until AFTER both measurements.
    let mut owner=Durable::open(&root,&identity,false).unwrap();
    assert_eq!(owner.snapshot().unwrap(),expected.snapshot().unwrap());
    let recovered_floor=owner.inner.floor().unwrap();
    let independent=disk::load(&root.join("broker-floor.json")).unwrap();
    assert_eq!(independent,floor(&owner.inner).unwrap());
    let history=owner.inner.legacy_history_proof(&recovered_floor).unwrap();
    assert_eq!(history["history"]["row_count"],2);
    let live_before=std::fs::metadata(&wal).unwrap().len();
    owner.inner.acknowledge_floor(&recovered_floor).unwrap();
    let live_after_ack=std::fs::metadata(&wal).unwrap().len();
    eprintln!("CLIMAX_TEST_LIVE_WAL interrupted_bytes={} interrupted_allocated={} live_before={} live_after_ack={}",interrupted.len(),interrupted.blocks()*512,live_before,live_after_ack);
    assert!(live_before>0);assert_eq!(live_after_ack,live_before);
    assert_eq!(owner.inner.legacy_history_proof(&recovered_floor).unwrap(),history);
    let checkpoint=owner.inner.checkpoint().unwrap();
    let after=match std::fs::metadata(&wal){Ok(m)=>m.len(),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>0,Err(e)=>panic!("{e}")};
    assert_eq!(after,0);assert_eq!(checkpoint.0,0);assert_eq!(checkpoint.1,checkpoint.2);
    assert_eq!(owner.snapshot().unwrap(),expected.snapshot().unwrap());
    assert_eq!(owner.inner.floor().unwrap(),recovered_floor);
    assert_eq!(disk::load(&root.join("broker-floor.json")).unwrap(),independent);
    assert_eq!(owner.inner.legacy_history_proof(&recovered_floor).unwrap(),history);
    assert_eq!(std::fs::read(root.join("broker/FORMAT")).unwrap(),format);
    eprintln!("CLIMAX_TEST_LIVE_WAL after_checkpoint={} history_sha256={} full_state_floor_history_unchanged=true",after,raw_digest(&canonical(&history).unwrap()));
    drop(owner);drop(cleanup);assert!(!root.exists());
}


#[test]
fn legacy_capacity_checkpoint_failure_preserves_reopen() {
    use std::os::unix::fs::DirBuilderExt;
    use crate::store::MemoryStore;
    const SELECTOR:&str="production::tests::legacy_capacity_checkpoint_failure_preserves_reopen";
    assert!(!rustix::process::geteuid().is_root());
    let corpus:Value=serde_json::from_str(include_str!("../../../tests/conformance/climax/v1/corpus.json")).unwrap();
    let identity=Record::from_value(corpus["fixtures"]["plan"]["components"]["broker"].clone(),"component").unwrap();
    let change=|s:&mut DomainState|s.select_policy(1,&"a".repeat(64));
    if let Some(root)=std::env::var_os("CLIMAX_CHECKPOINT_MECHANISM_CHILD") {
        let root=PathBuf::from(root);let mut owner=Durable::open(&root,&identity,false).unwrap();
        if std::env::var("CLIMAX_CHECKPOINT_MECHANISM_PHASE").as_deref()==Ok("commit") {
            owner.transaction(0,change).unwrap();panic!("missing after_commit cut");
        }
        assert_eq!(std::env::var("CLIMAX_CHECKPOINT_MECHANISM_PHASE").unwrap(),"eio");
        let native=owner.inner.floor().unwrap();let history=owner.inner.legacy_history_proof(&native).unwrap();
        let floor=disk::load(&root.join("broker-floor.json")).unwrap();
        let wal=root.join("broker/broker.sqlite3-wal");assert!(std::fs::metadata(&wal).unwrap().len()>0);
        // Existing development shim targets only this child's DB sync, and only now.
        let arm=root.join("broker/fault-arm");std::fs::write(&arm,b"armed").unwrap();
        let result=owner.checkpoint_legacy_before_capacity_settlement();
        assert_eq!(result.unwrap_err().to_string(),"unready");
        assert_eq!(owner.inner.snapshot().unwrap_err(),"quarantined");
        let hit=std::fs::read(root.join("broker/fault-hit")).unwrap();
        assert!(hit==b"fsync" || hit==b"fdatasync");
        assert_eq!(disk::load(&root.join("broker-floor.json")).unwrap(),floor);
        let proof=json!({"history":history,"floor":floor,"error":"unready","poisoned":true,"continued":false});
        std::fs::write(root.join("failure-proof.json"),canonical(&proof).unwrap()).unwrap();
        // Do not let SQLite Drop checkpoint hide the failed call's state.
        std::process::exit(0);
    }
    let base=PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("private disposable root"));ipc::private_root(&base).unwrap();
    let nonce=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let root=base.join(format!("checkpoint-eio-{}-{nonce}",std::process::id()));std::fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    struct Cleanup(PathBuf);impl Drop for Cleanup {fn drop(&mut self){std::fs::remove_dir_all(&self.0).unwrap();}}
    let cleanup=Cleanup(root.clone());
    let inner=SqliteStore::create_historical_fixture(&root.join("broker"),identity.clone()).unwrap();disk::save(&root.join("broker-floor.json"),&floor(&inner).unwrap(),true).unwrap();drop(inner);
    let command=||{let mut c=std::process::Command::new(std::env::current_exe().unwrap());c.args(["--exact",SELECTOR,"--nocapture"]).env_clear().env("RUST_TEST_THREADS","1").env("CLIMAX_CHECKPOINT_MECHANISM_CHILD",&root);c};
    assert_eq!(command().env("CLIMAX_CHECKPOINT_MECHANISM_PHASE","commit").env("CLIMAX_SQLITE_CRASH","after_commit").status().unwrap().code(),Some(86));
    let library=std::env::var_os("CLIMAX_FAULT_LIBRARY").expect("authenticated existing child-only shim");
    assert_eq!(command().env("CLIMAX_CHECKPOINT_MECHANISM_PHASE","eio").env("LD_PRELOAD",library).env("CLIMAX_IO_MODE","eio").env("CLIMAX_SYNC_INDEX","1").env("CLIMAX_FAULT_DIRECTORY",root.join("broker")).env("CLIMAX_FAULT_ARM",root.join("broker/fault-arm")).status().unwrap().code(),Some(0));
    let proof:Value=serde_json::from_slice(&std::fs::read(root.join("failure-proof.json")).unwrap()).unwrap();
    assert_eq!(proof["poisoned"],true);assert_eq!(proof["continued"],false);
    // This parent has no preload or arm environment; reopen the exact same original.
    assert!(std::env::var_os("LD_PRELOAD").is_none());
    let mut owner=Durable::open(&root,&identity,false).unwrap();
    let mut expected=MemoryStore::new(identity.clone(),vec![],true).unwrap();expected.transaction(0,change).unwrap();
    assert_eq!(owner.snapshot().unwrap(),expected.snapshot().unwrap());
    let native=owner.inner.floor().unwrap();assert_eq!(owner.inner.legacy_history_proof(&native).unwrap(),proof["history"]);
    assert_eq!(disk::load(&root.join("broker-floor.json")).unwrap(),proof["floor"]);
    owner.checkpoint_legacy_before_capacity_settlement().unwrap();
    assert_eq!(std::fs::metadata(root.join("broker/broker.sqlite3-wal")).unwrap().len(),0);
    assert_eq!(owner.inner.legacy_history_proof(&native).unwrap(),proof["history"]);
    // A fresh legacy write also leaves WAL: the same gate applies independent of pending status.
    owner.transaction(1,|s|s.select_policy(2,&"b".repeat(64))).unwrap();
    assert!(std::fs::metadata(root.join("broker/broker.sqlite3-wal")).unwrap().len()>0);
    let before=owner.snapshot().unwrap();let native=owner.inner.floor().unwrap();let history=owner.inner.legacy_history_proof(&native).unwrap();
    owner.checkpoint_legacy_before_capacity_settlement().unwrap();
    assert_eq!(std::fs::metadata(root.join("broker/broker.sqlite3-wal")).unwrap().len(),0);
    assert_eq!(owner.snapshot().unwrap(),before);assert_eq!(owner.inner.floor().unwrap(),native);assert_eq!(owner.inner.legacy_history_proof(&native).unwrap(),history);
    eprintln!("CLIMAX_TEST_CAPACITY_CHECKPOINT actual_sync_eio=true poisoned=true same_original_reopen=true legacy_fresh_and_recovered=true history_preserved=true");
    drop(owner);drop(cleanup);assert!(!root.exists());
}
