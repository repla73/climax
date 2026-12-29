//! Real SqliteStore + production Durable, in disposable caller-owned roots.
//! The maintained LD_PRELOAD fixture intercepts real SQL/floor syncs. Process
//! crashes and syscall faults are not a claim of physical power-loss testing.
use super::*;
use crate::{plan::ResolvedPlan, production::Durable, store::{Attempt, Operation}};
use climax_contracts::canonical::{canonical, digest as record_digest, hex, raw_digest};
use std::{os::unix::fs::DirBuilderExt, process::Command};

fn fixture(name: &str) -> Value {
    let corpus: Value=serde_json::from_str(include_str!("../../../../tests/conformance/climax/v1/corpus.json")).unwrap();
    corpus["fixtures"][name].clone()
}
fn record(name: &str, def: &str) -> Record { Record::from_value(fixture(name),def).unwrap() }
fn genesis() -> DomainState {
    let broker=Record::from_value(fixture("plan")["components"]["broker"].clone(),"component").unwrap();
    MemoryStore::new(broker,vec![],true).unwrap().snapshot().unwrap()
}
pub(crate) fn reserve(state: &mut DomainState) -> Result<()> {
    reserve_with_request(state, None)
}
fn reserve_with_request(state: &mut DomainState, key: Option<&str>) -> Result<()> {
    let mut request=fixture("public-request");
    let mut value=fixture("plan");
    let mut t0=fixture("t0");
    if let Some(key)=key {
        request["retry"]["key"]=json!(key);
        value["retry"]=request["retry"].clone();
        value["request_fingerprint"]=json!(record_digest("request",&request)?);
        t0["request_fingerprint"]=value["request_fingerprint"].clone();
        t0["retry_slot"]=json!(crate::decisions::retry_slot(&value["retry"])?);
        t0["plan_digest"]=json!(record_digest("plan",&value)?);
    }
    let plan=ResolvedPlan::restore(Record::from_value(value,"plan")?,Record::from_value(request,"public-request")?)?;
    let p=plan.value(); let slot=crate::decisions::retry_slot(&p["retry"])?;
    let claim=Record::from_value(json!({"schema":"climax.retry-claim/1","kind":"local_owner",
        "retry":p["retry"],"slot_digest":slot,"request_fingerprint":record_digest("request",plan.request().value())?,
        "original_request_hex":hex(plan.request().original_bytes()),"comparison":"exact_bytes",
        "legacy_digest_domain":null,"owner":p["owner"],"source_route_generation":p["identity"]["broker"]["generation"],
        "source":null,"terminal_projection":null,"runnable":false}),"retry-claim")?;
    state.claims.insert(slot,claim);state.sequence=10;
    state.operations.insert("operation-a".into(),Operation {plan,t0:Record::from_value(t0,"t0")?,attempts:vec![],
        prestart:None,settlement:None,cancel_requested:false,retry_actor:None}); Ok(())
}
pub(crate) fn issue(state: &mut DomainState) -> Result<()> {
    state.operations.get_mut("operation-a").unwrap().attempts.push(Attempt {
        permit:record("t1","t1"),consumption:Some(record("consumption","consumption")),
        receipt:None,settlement:None,recoveries:vec![]});
    state.nonces.insert("nonce-a".into());state.attempt_ids.insert("attempt-a".into());state.sequence=11;Ok(())
}
fn policy(state: &mut DomainState) -> Result<()> {
    let epoch=state.policy_selection().map_or(0,|p|p["epoch"].as_u64().unwrap()+1);
    state.select_policy(epoch,&format!("{epoch:064x}"))
}
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
        let parent=PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("explicit disposable test root"));
        assert!(parent.is_absolute());fs::create_dir_all(&parent).unwrap();
        let root=parent.join(format!("checkpoint-{}-{}",std::process::id(),NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
        fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();Self(root)
    }
    fn create(&self) -> Durable { self.from_inner(create(&self.0.join("broker"),genesis(),true).unwrap()) }
    fn from_inner(&self, inner: SqliteStore) -> Durable {
        crate::production::checkpoint_test_owner(inner,self.0.join("broker-floor.json")).unwrap()
    }
    fn open(&self) -> Durable { Durable::open(&self.0,&genesis().broker,false).unwrap() }
    fn sql(&self) -> Connection { Connection::open(self.0.join("broker/broker.sqlite3")).unwrap() }
    fn child(&self) -> Command {
        let mut command=Command::new(std::env::current_exe().unwrap());
        command.args(["--exact","sqlite::checkpoint::tests::child","--nocapture"])
            .env("CLIMAX_CHECKPOINT_CHILD",&self.0).env("CLIMAX_CHECKPOINT_ARM",self.0.join("crash-arm")).env("RUST_TEST_THREADS","1");command
    }
    fn cleanup_fault_files(&self) {
        let broker=self.0.join("broker");
        for directory in [&self.0,&broker] {
            for name in ["fault-arm","fault-hit"] { let _=fs::remove_file(directory.join(name)); }
        }
    }
}
impl Drop for Fixture {fn drop(&mut self){fs::remove_dir_all(&self.0).unwrap();}}
fn read_floor(root: &Path) -> RecoveryFloor {
    let v=climax_ipc::production::load(&root.join("broker-floor.json")).unwrap();
    assert_eq!(v["schema"],"climax.broker-floor/2");
    RecoveryFloor {revision:v["revision"].as_u64().unwrap(),sequence:v["sequence"].as_i64().unwrap(),
        claims:v["claims"].as_u64().unwrap(),attempts:v["attempts"].as_u64().unwrap(),digest:v["digest"].as_str().unwrap().into()}
}
fn totals(conn: &Connection) -> (i64,i64,i64) {
    conn.query_row("SELECT count(*),sum(length(payload)),sum(result_bytes) FROM journal",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap()
}
#[test]
fn child() {
    let Some(root)=std::env::var_os("CLIMAX_CHECKPOINT_CHILD") else {return;};
    let root=PathBuf::from(root);
    if std::env::var_os("CLIMAX_FIFO_CHILD").is_some() {
        assert_eq!(Durable::open(&root,&genesis().broker,false).err().as_deref(),Some("floor_publication_conflict"));
        return;
    }
    let mut owner=Durable::open(&root,&genesis().broker,false).unwrap();
    if let Some(arm)=std::env::var_os("CLIMAX_CHECKPOINT_ARM") {fs::write(arm,b"armed").unwrap();}
    if std::env::var_os("CLIMAX_RECLAIM_ARM").is_none()
        && std::env::var_os("CLIMAX_FINAL_CHECKPOINT_ARM").is_none() {
        if let Some(arm)=std::env::var_os("CLIMAX_FAULT_ARM") {fs::write(arm,b"armed").unwrap();}
    }
    let revision=owner.snapshot().unwrap().revision();
    let result=if let Ok(kind)=std::env::var("CLIMAX_COLLECTION_FAULT_KIND") {
        owner.transaction(revision,|state|collection_fault_transition(state,&kind))
    }else{owner.transaction(revision,policy)};
    if std::env::var("CLIMAX_IO_MODE").as_deref()==Ok("eio") {
        assert!(result.is_err());assert!(owner.snapshot().is_err());assert!(owner.floor().is_err());
    } else { result.unwrap(); }
}
#[test]
fn typed_deltas_preserve_exact_unfinished_evidence_and_codec_upgrade() {
    let mut old=genesis();
    for change in [reserve as fn(&mut DomainState)->Result<()>,issue,policy,policy] {
        let mut next=old.clone();change(&mut next).unwrap();old.validate_successor(&next).unwrap();next.revision+=1;
        let image = codec::encode(&next).unwrap();
        let raw = delta(&old, &image).unwrap();
        assert_eq!(apply(&old,&raw,image.len()).unwrap(),next);
        let mut bad=value(&raw).unwrap();bad["unknown"]=json!(true);
        assert!(apply(&old,&bytes(&bad).unwrap(),image.len()).is_err());
        old=next;
    }
    assert!(!old.update_quiescent());
    assert_eq!(old.operations["operation-a"].plan.request().original_bytes(),record("public-request","public-request").original_bytes());
}
#[test]
fn replacement_preserves_authority_without_copying_execution_history() {
    let original = Fixture::new();
    let mut owner = original.create();
    owner.transaction(0, reserve).unwrap();
    owner.transaction(1, issue).unwrap();
    owner.transaction(2, policy).unwrap();
    owner.transaction(3, |state| {
        state.native_policy = Some(initial_native_policy());
        for slot in state.claims.keys() {
            state.retry_aliases.insert(slot.clone(), slot.clone());
        }
        Ok(())
    }).unwrap();
    let old_state = owner.snapshot().unwrap();
    let old_floor = owner.floor().unwrap();
    let old = &old_state.operations["operation-a"];
    assert_eq!(old.outcome(), "outcome_unknown");
    assert!(old.attempts()[0].consumption().is_some());
    drop(owner);

    let source = original.0.join("broker");
    let saved = original.0.join("maintenance");
    fs::DirBuilder::new().mode(0o700).create(&saved).unwrap();
    let proof = {
        let held = SqliteStore::inspect_checkpoint_production(&source, old_state.broker(), &old_floor).unwrap();
        let proof = held.preserve_control(&saved, &old_floor).unwrap();
        assert_eq!(held.preserve_control(&saved, &old_floor).unwrap(), proof);
        let mut stale = old_floor.clone();
        stale.revision -= 1;
        assert_eq!(held.preserve_control(&saved, &stale), Err("control_floor_changed"));
        proof
    };
    let raw = fs::read(saved.join("broker-control.json")).unwrap();
    let old_database = source.join("broker.sqlite3");
    let database_digest = raw_digest(&fs::read(old_database).unwrap());
    let inert = original.0.join("inert-original");
    fs::rename(&source, &inert).unwrap();
    let candidate = original.0.join(".new-execution.staged");
    assert_eq!(SqliteStore::stage_replacement(&candidate, &source, &saved, &"0".repeat(64), old_state.broker(), &old_floor).err(),
        Some("control_publication_conflict"));
    let floor = SqliteStore::stage_replacement(&candidate, &source, &saved, &proof, old_state.broker(), &old_floor).unwrap();
    assert_eq!(SqliteStore::stage_replacement(&candidate, &source, &saved, &proof, old_state.broker(), &old_floor).unwrap(), floor);
    assert!(SqliteStore::inspect_checkpoint_production(&candidate, old_state.broker(), &floor).is_err());
    fs::rename(&candidate, &source).unwrap();
    let writer = SqliteStore::open_checkpoint_production_checked(&source, old_state.broker(), &floor, || Ok(())).unwrap();
    let state = writer.snapshot().unwrap();
    assert_eq!(state.policy_selection(), old_state.policy_selection());
    assert_eq!(state.native_policy(), old_state.native_policy());
    assert_eq!(state.broker(), old_state.broker());
    assert_eq!(state.sequence, old_state.sequence);
    assert!(state.operations().is_empty());
    assert!(state.claims().is_empty());
    let mut obsolete: Value = serde_json::from_slice(&codec::encode(&state).unwrap()).unwrap();
    assert!(obsolete.get("retired_requests").is_none());
    obsolete["retired_requests"] = json!({"slots":["0".repeat(64)],"owners":[]});
    assert_eq!(codec::decode(&serde_json::to_vec(&obsolete).unwrap()), Err("quarantined"));
    assert_eq!(fs::read(saved.join("broker-control.json")).unwrap(), raw);
    assert_eq!(raw_digest(&fs::read(inert.join("broker.sqlite3")).unwrap()), database_digest);
}

#[test]
fn durable_native_reservation_accepts_current_and_preserves_original_across_rotation() {
    let fixture = Fixture::new();
    let identity = genesis().broker().clone();
    let mut store = fixture.create();
    Durable::create_admission_generation(&fixture.0, &identity).unwrap();
    store.start_admission_generation(&identity).unwrap();
    assert_eq!(store.transaction(0, reserve), Err("history_unavailable"));
    assert_eq!(store.floor().unwrap().revision, 0);
    assert!(store.snapshot().unwrap().operations().is_empty());
    let generation=store.execution_generation().unwrap().unwrap().to_owned();
    let key=format!("g-{generation}.original");
    store.transaction(0, |state| reserve_with_request(state,Some(&key))).unwrap();
    let original=store.snapshot().unwrap();
    let claim=original.claims().values().next().unwrap();
    let request=original.operations()["operation-a"].plan().request();
    assert_eq!(claim.value()["retry"]["key"],key);
    assert_eq!(store.require_unspent_request(&claim.value()["retry"],request.original_bytes()),Err("history_unavailable"));
    drop(store);
    let mut reopened=fixture.open();
    reopened.start_admission_generation(&identity).unwrap();
    assert_ne!(reopened.execution_generation().unwrap().unwrap(),generation);
    assert_eq!(reopened.snapshot().unwrap(),original);
    assert_eq!(reopened.require_unspent_request(&claim.value()["retry"],request.original_bytes()),Err("history_unavailable"));
}

#[test]
fn published_control_recovers_when_the_execution_database_is_missing() {
    let original = Fixture::new();
    let identity = genesis().broker().clone();
    let mut owner = original.create();
    let native = initial_native_policy();
    owner.transaction(0, |s| {
        s.native_policy = Some(native.clone());
        s.select_policy(1, &"a".repeat(64))
    }).unwrap();
    let before = owner.floor().unwrap();
    let saved = original.0.join("maintenance");
    fs::DirBuilder::new().mode(0o700).create(&saved).unwrap();
    let source = original.0.join("broker");
    drop(owner);
    fs::remove_file(source.join("broker.sqlite3")).unwrap();
    assert!(SqliteStore::inspect_checkpoint_production(&source, &identity, &before).is_err());

    let proof = super::super::control::copy_selected(&original.0, &saved, &identity, &before)
        .unwrap().unwrap();
    let stage = original.0.join(".replacement.staged");
    let after = SqliteStore::stage_replacement(&stage, &source, &saved, &proof, &identity, &before)
        .unwrap();
    assert!(after.revision > before.revision);
    fs::rename(&source, original.0.join("original")).unwrap();
    fs::rename(&stage, &source).unwrap();
    let held = SqliteStore::inspect_checkpoint_production(&source, &identity, &after).unwrap();
    assert_eq!(held.snapshot().policy_selection(), Some(&json!({
        "schema":"climax.policy-selection/1","epoch":1,"digest":"a".repeat(64)
    })));
    assert!(held.snapshot().operations().is_empty());
    assert_eq!(held.snapshot().native_policy(), Some(&native));

    let selected = original.0.join(format!("broker-control-{}.json", after.revision % 2));
    let mut altered: Value = serde_json::from_slice(&fs::read(&selected).unwrap()).unwrap();
    altered["control_sha256"] = json!("0".repeat(64));
    fs::write(&selected, climax_contracts::canonical::canonical(&altered).unwrap()).unwrap();
    assert_eq!(super::super::control::copy_selected(&original.0, &saved, &identity, &after),
               Err("control_publication_conflict"));
}

fn initial_native_policy() -> Value {
    let corpus: Value=serde_json::from_str(include_str!("../../../../tests/conformance/climax/v2/corpus.json")).unwrap();
    let p=&corpus["fixtures"]["plan"];
    let i=&p["identity"];let a=&p["authority"];
    let profile=json!({"identity":{"host_ref":i["host_ref"],"host_generation":i["host_generation"],
        "workspace":i["workspace"],"run_as":i["run_as"],"profile":i["profile"],"broker":i["broker"]},
        "ceiling":a["local_ceiling"],"workspace_ceiling":a["workspace_ceiling"],"run_as_ceiling":a["run_as_ceiling"]});
    json!({"schema":"climax.host-policy/1","revision":1,
        "admin":{"uid":rustix::process::geteuid().as_raw(),"generation":1,"active":true},
        "recovery_verifier":"a".repeat(64),"recovery_generation":1,"quarantine":true,
        "maximum":[profile.clone()],"profiles":[profile],"trust":null,"delegation":null,"delegation_generation":0,
        "selected":null,"evidence_owners":{},"results":{},"last_now_ms":0})
}
#[test]
fn native_clock_only_change_does_not_repeat_the_policy_image() {
    let old=genesis();
    let mut initialized=old.clone();initialized.native_policy=Some(initial_native_policy());
    old.validate_successor(&initialized).unwrap();initialized.revision=1;
    let initial = codec::encode(&initialized).unwrap();
    let initial_delta = delta(&old, &initial).unwrap();
    assert_eq!(apply(&old,&initial_delta,initial.len()).unwrap(),initialized);
    let mut next=initialized.clone();next.native_policy.as_mut().unwrap()["last_now_ms"]=json!(1);
    initialized.validate_successor(&next).unwrap();next.revision=2;
    let image = codec::encode(&next).unwrap();
    let raw = delta(&initialized, &image).unwrap();assert!(raw.len()<512);
    assert_eq!(value(&raw).unwrap()["maps"]["native_policy"],json!({"last_now_ms":1}));
    assert_eq!(apply(&initialized,&raw,image.len()).unwrap(),next);
}
#[test]
fn bounded_rotation_keeps_unfinished_state_and_one_verified_replay() {
    let fixture=Fixture::new();let mut owner=fixture.create();
    owner.transaction(0,reserve).unwrap();owner.transaction(1,issue).unwrap();
    let unfinished=owner.snapshot().unwrap().operations["operation-a"].clone();
    let mut peak=0u64;
    for _ in 0..150 {
        let revision=owner.snapshot().unwrap().revision();owner.transaction(revision,policy).unwrap();
        assert_eq!(owner.snapshot().unwrap().operations["operation-a"],unfinished);
        peak=peak.max(fs::metadata(fixture.0.join("broker/broker.sqlite3")).unwrap().len());
    }
    let expected=owner.snapshot().unwrap();let floor=owner.floor().unwrap();drop(owner);
    let connection=fixture.sql();let (rows,payload,work)=totals(&connection);
    assert!(rows<=65 && payload<=(codec::MAX_IMAGE+TAIL_BYTES) as i64 && work<=STEADY_WORK as i64);drop(connection);
    replay_counters_reset();let owner=fixture.open();
    assert_eq!(owner.snapshot().unwrap(),expected);assert_eq!(owner.floor().unwrap(),floor);
    assert_eq!(replay_counters(),(1,rows as usize));drop(owner);
    assert!(peak<8*1_048_576,"small maintained fixture, not the production maximum profile");
    println!("CHECKPOINT_ROTATION rows={rows} payload_bytes={payload} reconstructed_bytes={work} observed_db_peak={peak}");
}
#[test]
fn idle_current_reads_do_not_write_or_advance_any_floor() {
    let fixture=Fixture::new();let owner=fixture.create();
    let floor=fs::read(fixture.0.join("broker-floor.json")).unwrap();
    let db=fs::read(fixture.0.join("broker/broker.sqlite3")).unwrap();
    let wal=fs::read(fixture.0.join("broker/broker.sqlite3-wal")).unwrap();
    for _ in 0..1000 {assert_eq!(owner.snapshot().unwrap().revision(),0);assert_eq!(owner.floor().unwrap().revision,0);}
    assert_eq!(fs::read(fixture.0.join("broker-floor.json")).unwrap(),floor);
    assert_eq!(fs::read(fixture.0.join("broker/broker.sqlite3")).unwrap(),db);
    assert_eq!(fs::read(fixture.0.join("broker/broker.sqlite3-wal")).unwrap(),wal);
}
#[test]
fn explicit_format_floor_and_reader_capability_cannot_be_downgraded() {
    assert_eq!(READER_CAPABILITIES, &["broker.history/1", "broker.policy-selection/1",
        "broker.native-policy/1", "managed-files/1", "broker.issued-cancel/1", climax_helper::admin::RESERVATION_CAPABILITY, crate::output_collection::CAPABILITY, climax_helper::capacity::BROKER_CAPABILITY], "current broker advertises admission semantics in both formats");
    let fixture=Fixture::new();drop(fixture.create());let floor=read_floor(&fixture.0);
    let path=fixture.0.join("broker");let broker=genesis().broker;
    assert_eq!(SqliteStore::open_production(&path,&broker,&floor).err(),Some("incompatible_reader"));
    assert_eq!(SqliteStore::inspect_inner(&path,&broker,&floor,&["broker.history/1"],true).err(),Some("incompatible_reader"));
    let report=SqliteStore::inspect_checkpoint_production(&path,&broker,&floor).unwrap().report();
    assert_eq!(report["floor"]["schema"],"climax.broker-floor/2");
    let anchor=fixture.0.join("broker-floor.json");let mut old=climax_ipc::production::load(&anchor).unwrap();
    old.as_object_mut().unwrap().remove("schema");old.as_object_mut().unwrap().remove("format");
    climax_ipc::production::save(&anchor,&old,false).unwrap();
    assert_eq!(Durable::open(&fixture.0,&broker,false).err().unwrap(),"incompatible_reader");
    assert!(!path.join("QUARANTINE").exists());
}
#[test]
fn old_floor_survives_rotation_until_exact_publication_and_reclaim() {
    let fixture=Fixture::new();let mut store=create(&fixture.0.join("broker"),genesis(),true).unwrap();
    let old=store.floor().unwrap();
    // Force the row-count boundary using valid committed policy transitions.
    for _ in 0..TAIL_ROWS {let revision=store.snapshot().unwrap().revision();store.transaction(revision,policy).unwrap();let floor=store.floor().unwrap();store.acknowledge_floor(&floor).unwrap();}
    let protected=store.floor().unwrap();let expected=store.snapshot().unwrap();
    store.transaction(expected.revision(),policy).unwrap();let head=store.floor().unwrap();
    assert_eq!(store.transaction(head.revision,policy),Err("floor_publication_required"));
    let total=totals(&store.conn);assert!(total.0<=66 && total.2<=RECOVERY_WORK as i64);
    assert_eq!(replay(&store.conn,&genesis().broker,&protected).unwrap().digest,head.digest);
    assert!(replay(&store.conn,&genesis().broker,&old).is_ok());
    store.acknowledge_floor(&head).unwrap();
    assert_eq!(totals(&store.conn).0,1);
    assert!(replay(&store.conn,&genesis().broker,&protected).is_err());
    assert_eq!(replay(&store.conn,&genesis().broker,&head).unwrap().digest,head.digest);
    let observation=store.storage_observation().unwrap();
    assert_eq!(observation["work"]["checkpoint_rotation_predicates"]["tail_rows"],1);
    println!("CHECKPOINT_ROW_BOUNDARY {}",observation);
}
#[test]
fn every_process_crash_cut_recovers_complete_state_and_floor() {
    for stage in ["checkpoint_after_begin","checkpoint_after_journal","checkpoint_after_water",
        "checkpoint_after_commit","checkpoint_before_reclaim","checkpoint_during_reclaim","checkpoint_after_reclaim"] {
        let fixture=Fixture::new();let mut owner=fixture.create();
        for _ in 0..TAIL_ROWS {let revision=owner.snapshot().unwrap().revision();owner.transaction(revision,policy).unwrap();}drop(owner);
        let status=fixture.child().env("CLIMAX_SQLITE_CRASH",stage).status().unwrap();assert_eq!(status.code(),Some(86),"{stage}");
        let mut owner=fixture.open();let state=owner.snapshot().unwrap();
        let committed=!matches!(stage,"checkpoint_after_begin" | "checkpoint_after_journal" | "checkpoint_after_water");
        assert_eq!(state.revision(),TAIL_ROWS as u64+if committed {1}else{0},"{stage}");
        assert_eq!(owner.floor().unwrap(),read_floor(&fixture.0));assert_eq!(owner.floor().unwrap().revision,state.revision());
        owner.transaction(state.revision(),policy).unwrap();
    }
}
#[test]
fn actual_database_and_protected_floor_sync_faults_poison_without_partial_success() {
    let library=std::env::var_os("CLIMAX_FAULT_LIBRARY").expect("maintained sqlite-qualify.py fixture required");
    for target in ["database","floor","reclaim"] {for mode in ["eio","crash_before_sync","crash_after_sync"] {for index in [1,2] {
        let fixture=Fixture::new();let mut owner=fixture.create();
        if target=="reclaim" {for _ in 0..TAIL_ROWS {let revision=owner.snapshot().unwrap().revision();owner.transaction(revision,policy).unwrap();}}drop(owner);
        let directory=if target=="floor" {fixture.0.clone()}else{fixture.0.join("broker")};
        let arm=directory.join("fault-arm");
        let mut command=fixture.child();
        command.env("LD_PRELOAD",&library).env("CLIMAX_IO_MODE",mode)
            .env("CLIMAX_SYNC_INDEX",index.to_string()).env("CLIMAX_SYNC_TARGET",if target=="floor" {"floor"}else{"database"})
            .env("CLIMAX_FAULT_DIRECTORY",&directory).env("CLIMAX_FAULT_ARM",&arm);
        if target=="reclaim" {command.env("CLIMAX_RECLAIM_ARM",&arm);}
        let status=command.status().unwrap();
        assert_eq!(status.code(),Some(if mode=="eio" {0}else{87}),"{target}/{mode}/{index}");
        assert!(directory.join("fault-hit").exists(),"real {target} sync interception required");
        fixture.cleanup_fault_files();
        let owner=fixture.open();let revision=owner.snapshot().unwrap().revision();
        assert!(if target=="reclaim" {revision==TAIL_ROWS as u64+1}else{revision<=1});
        assert_eq!(owner.floor().unwrap(),read_floor(&fixture.0));
        println!("CHECKPOINT_SYNC_FAULT target={target} mode={mode} index={index}");
    }}}
}
#[test]
fn interrupted_exact_prefix_floor_publication_is_resumed_from_verified_head() {
    for prefix in [0,1,30] {
        let fixture=Fixture::new();drop(fixture.create());
        assert_eq!(fixture.child().env("CLIMAX_SQLITE_CRASH","checkpoint_after_commit").status().unwrap().code(),Some(86));
        let old=read_floor(&fixture.0);
        let store=SqliteStore::open_checkpoint_production_checked(&fixture.0.join("broker"),&genesis().broker,&old,||Ok(())).unwrap();
        let f=store.floor().unwrap();drop(store);
        let value=json!({"schema":"climax.broker-floor/2","format":"climax.broker-store/2",
            "revision":f.revision,"sequence":f.sequence,"claims":f.claims,"attempts":f.attempts,"digest":f.digest});
        let raw=climax_contracts::canonical::canonical(&value).unwrap();
        let pending=fixture.0.join("broker-floor.pending");fs::write(&pending,&raw[..prefix]).unwrap();
        fs::set_permissions(&pending,fs::Permissions::from_mode(0o600)).unwrap();
        let owner=fixture.open();assert_eq!(owner.floor().unwrap(),f);assert!(!pending.exists());
    }
}
#[test]
fn real_sqlite_full_cannot_release_a_partial_request() {
    let fixture=Fixture::new();let mut inner=create(&fixture.0.join("broker"),genesis(),true).unwrap();
    inner.checkpoint().unwrap();
    let pages: i64=inner.conn.query_row("PRAGMA page_count",[],|r|r.get(0)).unwrap();
    inner.conn.pragma_update(None,"max_page_count",pages).unwrap();
    let mut owner=fixture.from_inner(inner);
    assert_eq!(owner.transaction(0,reserve),Err("unready"));assert!(owner.snapshot().is_err());drop(owner);
    let owner=fixture.open();assert_eq!(owner.snapshot().unwrap(),genesis());
}
#[test]
fn checkpoint_backup_requires_external_floor_and_never_becomes_an_active_owner() {
    let fixture=Fixture::new();let mut store=create(&fixture.0.join("broker"),genesis(),true).unwrap();
    store.transaction(0,reserve).unwrap();let floor=store.floor().unwrap();store.acknowledge_floor(&floor).unwrap();
    let expected=store.snapshot().unwrap();let backup=fixture.0.join("copy");
    let copy=store.backup(&backup).unwrap();assert_eq!(copy.snapshot().unwrap(),expected);copy.meets_floor(&floor).unwrap();drop(copy);drop(store);
    let before = fs::read(backup.join("broker.sqlite3")).unwrap();
    // The legacy opener rejects the checkpoint format before interpreting it.
    assert_eq!(SqliteStore::open_quarantined(&backup).err(),Some("incompatible_reader"));
    // The checkpoint replay path independently requires an external floor.
    {
        let mut conn = connect(&backup, false).unwrap();
        assert_eq!(recover_replay(&mut conn, None, true).err(),Some("checkpoint_floor_required"));
    }
    assert_eq!(fs::read(backup.join("broker.sqlite3")).unwrap(), before);
    assert!(!backup.join("QUARANTINE").exists());
    let copy=SqliteStore::open_quarantined_checkpoint(&backup,&genesis().broker,&floor).unwrap();assert_eq!(copy.snapshot().unwrap(),expected);drop(copy);
    let restored=fixture.0.join("restore");let copy=SqliteStore::restore_quarantined_checkpoint(&backup,&restored,"separate-container",&genesis().broker,&floor).unwrap();
    assert_eq!(copy.snapshot().unwrap(),expected);drop(copy);
    assert!(SqliteStore::open_checkpoint_production_checked(&restored,&genesis().broker,&floor,||Ok(())).is_err());
}
#[test]
fn partial_or_conflicting_floor_publication_never_reclaims_evidence() {
    let fixture=Fixture::new();let mut owner=fixture.create();
    let pending=fixture.0.join("broker-floor.pending");
    fs::write(&pending,b"not an exact authenticated floor").unwrap();fs::set_permissions(&pending,fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(owner.transaction(0,policy),Err("quarantined"));assert!(owner.snapshot().is_err());drop(owner);
    let before=fs::read(fixture.0.join("broker/broker.sqlite3")).unwrap();
    assert!(Durable::open(&fixture.0,&genesis().broker,false).is_err());
    assert_eq!(fs::read(&pending).unwrap(),b"not an exact authenticated floor");
    assert_eq!(fs::read(fixture.0.join("broker/broker.sqlite3")).unwrap(),before);
}
#[test]
fn failed_postcommit_floor_computation_poison_is_not_skipped() {
    let fixture=Fixture::new();let inner=create(&fixture.0.join("broker"),genesis(),true).unwrap();
    // Test-only out-of-protocol injection makes the committed high-water point
    // read fail. The production wrapper must poison even before floor save.
    inner.conn.execute_batch("CREATE TRIGGER corrupt_water AFTER UPDATE ON high_water BEGIN UPDATE high_water SET digest='broken' WHERE singleton=1; END;").unwrap();
    let mut owner=fixture.from_inner(inner);
    assert_eq!(owner.transaction(0,policy),Err("quarantined"));
    assert!(owner.snapshot().is_err());assert!(owner.floor().is_err());
}
#[test]
fn unknown_file_and_journal_metadata_limits_reject_before_payload_replay() {
    let fixture=Fixture::new();drop(fixture.create());let floor=read_floor(&fixture.0);
    let path=fixture.0.join("broker");
    let unknown=OpenOptions::new().write(true).create_new(true).mode(0o600).open(path.join("unexpected-file")).unwrap();unknown.set_len(1).unwrap();
    replay_counters_reset();assert_eq!(SqliteStore::inspect_checkpoint_production(&path,&genesis().broker,&floor).err(),Some("snapshot_limit"));
    assert_eq!(replay_counters(),(0,0));fs::remove_file(path.join("unexpected-file")).unwrap();
    let conn=fixture.sql();
    for revision in 1..=(TAIL_ROWS+2) {conn.execute("INSERT INTO journal VALUES(?1,'delta','x',?2,1,x'00')",params![revision as i64,format!("invalid-{revision}")]).unwrap();}
    drop(conn);replay_counters_reset();
    assert_eq!(SqliteStore::inspect_checkpoint_production(&path,&genesis().broker,&floor).err(),Some("bounds_exceeded"));assert_eq!(replay_counters(),(0,0));
}
#[test]
fn corrupted_chain_or_missing_exact_floor_cannot_authenticate_current_state() {
    for alteration in ["payload", "predecessor", "missing_floor", "foreign_floor"] {
        let fixture=Fixture::new();let mut owner=fixture.create();
        owner.transaction(0,policy).unwrap();let mut floor=owner.floor().unwrap();drop(owner);
        let conn=fixture.sql();
        match alteration {
            "payload" => {conn.execute("UPDATE journal SET payload=x'00' WHERE revision=1",[]).unwrap();},
            "predecessor" => {conn.execute("UPDATE journal SET predecessor='foreign' WHERE revision=1",[]).unwrap();},
            "missing_floor" => {floor.revision=2;},
            "foreign_floor" => {floor.digest="f".repeat(64);},
            _ => unreachable!(),
        }
        drop(conn);
        assert!(SqliteStore::inspect_checkpoint_production(&fixture.0.join("broker"),&genesis().broker,&floor).is_err(),"{alteration}");
        assert!(!fixture.0.join("broker/QUARANTINE").exists(),"inspection has no writer authority");
    }
}

pub(crate) fn profile_claim(index: usize) -> Record {
    profile_claim_with_payload(index,0)
}
fn profile_claim_with_payload(index:usize,payload:usize)->Record {
    let mut request=fixture("public-request");
    request["retry"]["key"]=json!(format!("checkpoint-profile-{index:08}"));
    if payload>0 {
        request["invocation"]["environment"]=json!([{"name":"RETAINED_FIXTURE","kind":"literal","value":"x".repeat(payload)}]);
    }
    let request=Record::from_value(request,"public-request").unwrap();
    let mut claim=fixture("claim");claim["retry"]=request.value()["retry"].clone();
    claim["slot_digest"]=json!(crate::decisions::retry_slot(&claim["retry"]).unwrap());
    claim["request_fingerprint"]=json!(record_digest("request",request.value()).unwrap());
    claim["original_request_hex"]=json!(hex(request.original_bytes()));
    claim["owner"]["operation_id"]=json!(format!("checkpoint-foreign-{index:08}"));
    Record::from_value(claim,"retry-claim").unwrap()
}
#[test]
fn retry_lookup_is_bounded_by_the_requested_slots() {
    let claim=profile_claim_with_payload(0,45_000);
    let retry=&claim.value()["retry"];
    let request=climax_contracts::canonical::unhex(claim.value()["original_request_hex"].as_str().unwrap()).unwrap();
    let claims=(0..12).map(|index|profile_claim_with_payload(index,45_000)).collect::<Vec<_>>();
    let expanded=claims.iter().map(Record::value).collect::<Vec<_>>();
    assert_eq!(climax_contracts::native::digest_v2("retry-claims",&json!(expanded)),Err("bounds_exceeded"));
    let store=MemoryStore::new(genesis().broker,claims,true).unwrap();
    let state=store.snapshot().unwrap();
    let result=crate::online::lookup(&state,retry,&request).unwrap();
    assert_eq!(result["owner"],claim.value()["owner"]);
    assert_eq!(result["disposition"],"route_foreign_owner");
    assert_eq!(result["runnable"],false);
    let mut changed=climax_contracts::canonical::parse(&request).unwrap();
    changed["invocation"]["environment"][0]["value"]=json!("different");
    assert_eq!(crate::online::lookup(&state,retry,&canonical(&changed).unwrap()),Err("retry_conflict"));
    let vacant=profile_claim_with_payload(12,45_000);
    let fresh=climax_contracts::canonical::unhex(vacant.value()["original_request_hex"].as_str().unwrap()).unwrap();
    assert_eq!(crate::online::lookup(&state,&vacant.value()["retry"],&fresh).unwrap()["result"],"vacant");
}

#[test]
#[ignore = "isolated near-limit real checkpoint profile; explicit measured resource gate required"]
fn near_limit_checkpoint_profile() {
    use std::time::Instant;
    let fixture=Fixture::new();let broker=genesis().broker;
    let empty=codec::encode(&genesis()).unwrap().len();
    let sample=MemoryStore::new(broker.clone(),vec![profile_claim(0)],true).unwrap().snapshot().unwrap();
    // Equal-width IDs make the increment exact. Build once, rather than create
    // an O(n^2) seeding loop or pad the database with unrelated bytes.
    let unit=codec::encode(&sample).unwrap().len()-empty+1;
    let count=(15*1_048_576-empty)/unit;
    let claims=(0..count).map(profile_claim).collect();
    let state=MemoryStore::new(broker,claims,true).unwrap().snapshot().unwrap();
    let image=codec::encode(&state).unwrap().len();
    assert!(image>14*1_048_576 && image<16*1_048_576);
    FILE_PEAK.with(|v|v.set((0,0)));
    let setup=Instant::now();let inner=create(&fixture.0.join("broker"),state,true).unwrap();
    let mut owner=fixture.from_inner(inner);
    for _ in 0..3 {let revision=owner.snapshot().unwrap().revision();owner.transaction(revision,policy).unwrap();}
    let floor=owner.floor().unwrap();drop(owner);let setup_ms=setup.elapsed().as_secs_f64()*1000.0;
    let conn=fixture.sql();let (rows,payload,work)=totals(&conn);drop(conn);
    assert_eq!(rows,1);assert_eq!(payload,work);assert!(work<=STEADY_WORK as i64);
    replay_counters_reset();let timer=Instant::now();
    let inspected=SqliteStore::inspect_checkpoint_production(&fixture.0.join("broker"),&genesis().broker,&floor).unwrap();
    let inspect_ms=timer.elapsed().as_secs_f64()*1000.0;
    assert_eq!(inspected.snapshot().claims().len(),count);assert_eq!(replay_counters(),(1,1));drop(inspected);
    replay_counters_reset();let timer=Instant::now();let owner=fixture.open();
    let open_ms=timer.elapsed().as_secs_f64()*1000.0;
    assert_eq!(owner.snapshot().unwrap().claims().len(),count);assert_eq!(replay_counters(),(1,1));drop(owner);
    let (db_peak,wal_peak)=FILE_PEAK.with(Cell::get);
    assert!(db_peak<=DB_BYTES && wal_peak<=WAL_BYTES);
    println!("CHECKPOINT_NEAR_LIMIT {}",json!({"claims":count,"image_bytes":image,"retained_rows":rows,
        "retained_payload_bytes":payload,"reconstructed_bytes":work,"setup_ms":setup_ms,
        "inspect_ms":inspect_ms,"open_ms":open_ms,"observed_db_peak_bytes":db_peak,"observed_wal_peak_bytes":wal_peak}));
}

#[test]
fn final_reclaim_checkpoint_sync_faults_preserve_exact_committed_head_and_floor() {
    let library=std::env::var_os("CLIMAX_FAULT_LIBRARY").expect("maintained sqlite-qualify.py fixture required");
    for mode in ["eio","crash_before_sync","crash_after_sync"] {for index in [1,2] {
        let fixture=Fixture::new();let mut owner=fixture.create();
        for _ in 0..TAIL_ROWS {let revision=owner.snapshot().unwrap().revision();owner.transaction(revision,policy).unwrap();}
        let mut expected=owner.snapshot().unwrap();policy(&mut expected).unwrap();expected.revision+=1;drop(owner);
        let directory=fixture.0.join("broker");let arm=directory.join("fault-arm");
        let status=fixture.child().env("LD_PRELOAD",&library).env("CLIMAX_IO_MODE",mode)
            .env("CLIMAX_SYNC_INDEX",index.to_string()).env("CLIMAX_SYNC_TARGET","database")
            .env("CLIMAX_FAULT_DIRECTORY",&directory).env("CLIMAX_FAULT_ARM",&arm)
            .env("CLIMAX_FINAL_CHECKPOINT_ARM",&arm).status().unwrap();
        assert_eq!(status.code(),Some(if mode=="eio" {0}else{87}),"final checkpoint/{mode}/{index}");
        assert!(directory.join("fault-hit").exists(),"actual final checkpoint sync must be intercepted");
        // The independently selected floor was already published before the
        // reclaim transaction; neither uncertainty may roll it back on reopen.
        let protected=read_floor(&fixture.0);
        assert_eq!(protected.revision,expected.revision());assert_eq!(protected.sequence,expected.sequence);
        assert_eq!(protected.claims,expected.claims.len() as u64);assert_eq!(protected.attempts,expected.attempt_ids.len() as u64);
        fixture.cleanup_fault_files();
        let mut owner=fixture.open();assert_eq!(owner.snapshot().unwrap(),expected);assert_eq!(owner.floor().unwrap(),protected);
        drop(owner);let conn=fixture.sql();assert_eq!(totals(&conn).0,1);drop(conn);
        owner=fixture.open();let revision=owner.snapshot().unwrap().revision();owner.transaction(revision,policy).unwrap();
        assert_eq!(owner.floor().unwrap().revision,expected.revision()+1);
        println!("CHECKPOINT_FINAL_SYNC_FAULT mode={mode} index={index} committed_revision={}",protected.revision);
    }}
}

#[test]
fn fifo_pending_floor_is_rejected_without_blocking_or_replacing_evidence() {
    use std::os::unix::fs::FileTypeExt;
    use std::time::{Duration,Instant};
    let fixture=Fixture::new();drop(fixture.create());
    let floor=fs::read(fixture.0.join("broker-floor.json")).unwrap();
    let pending=fixture.0.join("broker-floor.pending");
    rustix::fs::mkfifoat(rustix::fs::CWD,&pending,rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR).unwrap();
    let mut child=fixture.child().env("CLIMAX_FIFO_CHILD","1").spawn().unwrap();
    let deadline=Instant::now()+Duration::from_secs(5);
    let status=loop {
        if let Some(status)=child.try_wait().unwrap() {break status;}
        if Instant::now()>=deadline {
            child.kill().unwrap();child.wait().unwrap();
            panic!("pending FIFO blocked the child beyond the bounded test deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success());
    assert!(fs::symlink_metadata(&pending).unwrap().file_type().is_fifo());
    assert_eq!(fs::read(fixture.0.join("broker-floor.json")).unwrap(),floor);
    fs::remove_file(&pending).unwrap();
    let owner=fixture.open();assert_eq!(owner.snapshot().unwrap(),genesis());
}


#[test]
fn inspection_selection_distinguishes_checkpoint_capabilities_without_writing() {
    let fixture=Fixture::new();let owner=fixture.create();let floor=owner.floor().unwrap();drop(owner);
    let path=fixture.0.join("broker");let broker=genesis().broker;
    fn bytes(root: &Path) -> std::collections::BTreeMap<PathBuf,Vec<u8>> {
        fs::read_dir(root).unwrap().map(|entry| {
            let path=entry.unwrap().path();assert!(path.is_file());
            (path.clone(),fs::read(&path).unwrap())
        }).collect()
    }
    let before=bytes(&path);let floor_before=fs::read(fixture.0.join("broker-floor.json")).unwrap();
    let inspected=SqliteStore::inspect_checkpoint_production(&path,&broker,&floor).unwrap();
    let report=inspected.report();
    assert!(report["required_capabilities"].as_array().unwrap().contains(&json!("session-continuity/3")));
    assert!(report.get("native_policy_selection").unwrap().is_null(), "FORMAT2 support is not selected continuity");
    assert_eq!(report["floor"]["revision"],floor.revision);
    inspected.check().unwrap();assert_eq!(inspected.report(),report);drop(inspected);
    let mut wrong_floor=floor.clone();wrong_floor.revision+=1;
    assert!(SqliteStore::inspect_checkpoint_production(&path,&broker,&wrong_floor).is_err());
    assert_eq!(bytes(&path),before);assert_eq!(fs::read(fixture.0.join("broker-floor.json")).unwrap(),floor_before);
    assert!(!path.join("QUARANTINE").exists());
}
#[test]
fn inspection_selection_projects_only_exact_nonsecret_native_tuple() {
    // Pure projection tests, not manufactured native eligibility or a store write.
    let signed=climax_host_channel::SigningKey::ephemeral().unwrap()
        .sign("inspection-fixture",&json!({"private":"DO_NOT_EMIT"})).unwrap();
    let digest=climax_host_channel::hash(&signed.payload);
    for version in [None,Some(1u64),Some(2),Some(3)] {
        let mut p=json!({"selected":{"update":{"control_revision":233,"private":"DO_NOT_EMIT"},"signed":signed},
            "trust":{"private":"DO_NOT_EMIT"},"private":"DO_NOT_EMIT"});
        if let Some(version)=version {
            p["session_continuity_revision"]=json!(233);
            if version>=2 {p["session_continuity_version"]=json!(version);}
        }
        let before=p.clone();let tuple=inspected_native_selection(Some(&p));
        assert_eq!(tuple,json!({"selected":true,"control_revision":233,"update_digest":digest,
            "continuity_version":version,"continuity_fence_revision":version.map(|_|233u64)}));
        assert_eq!(p,before);assert!(!tuple.to_string().contains("DO_NOT_EMIT"));
    }
    assert_eq!(inspected_native_selection(None),Value::Null);
    assert_eq!(inspected_native_selection(Some(&json!({"selected":null}))),json!({
        "selected":false,"control_revision":null,"update_digest":null,
        "continuity_version":null,"continuity_fence_revision":null}));
    let malformed=json!({"selected":{"update":{"control_revision":"DO_NOT_EMIT"},"signed":"DO_NOT_EMIT"},
        "session_continuity_version":"DO_NOT_EMIT","session_continuity_revision":"DO_NOT_EMIT"});
    let observed=inspected_native_selection(Some(&malformed));
    assert_eq!(observed,json!({"selected":true,"control_revision":null,"update_digest":null,
        "continuity_version":null,"continuity_fence_revision":null}));
    assert!(!observed.to_string().contains("DO_NOT_EMIT"));
}

#[test]
fn unchanged_checkpoint_transaction_preserves_protected_floor_and_physical_files() {
    let fixture = Fixture::new();
    let mut owner = fixture.create();
    owner.transaction(0, reserve).unwrap();
    let revision = owner.snapshot().unwrap().revision();
    owner.transaction(revision, |state| {
        state.operations.get_mut("operation-a").unwrap().cancel_requested = true;
        Ok(())
    }).unwrap();
    let before = owner.snapshot().unwrap();
    let files = ["broker-floor.json", "broker/broker.sqlite3", "broker/broker.sqlite3-wal"];
    let bytes: Vec<_> = files.iter().map(|name| fs::read(fixture.0.join(name)).unwrap()).collect();
    for _ in 0..20 {
        owner.transaction(before.revision(), |state| {
            state.operations.get_mut("operation-a").unwrap().cancel_requested = true;
            Ok(())
        }).unwrap();
    }
    let observation=owner.storage_observation().unwrap();
    assert_eq!(observation["authorization_evidence"],false);
    assert_eq!(observation["work"]["committed_revisions"],2);
    assert_eq!(observation["work"]["committed_floor_publications"],2);
    assert_eq!(observation["work"]["time_only_commits"],0);
    assert_eq!(observation["work"]["revision_only_commits"],0);
    assert_eq!(observation["work"]["unchanged_transactions"],20);
    assert_eq!(observation["work"]["commit_causes"]["admission"],1);
    assert_eq!(observation["work"]["commit_causes"]["cancellation"],1);
    assert!(observation["work"]["checkpoint_calls"].as_u64().unwrap()>0);
    for _ in 0..20 {assert_eq!(owner.storage_observation().unwrap(),observation);}
    assert_eq!(owner.snapshot().unwrap(), before);
    for (name, expected) in files.iter().zip(bytes) {
        assert_eq!(fs::read(fixture.0.join(name)).unwrap(), expected, "changed {name}");
    }
    assert_eq!(owner.transaction(before.revision(), |_| Err::<(), _>("permission_denied")), Err("permission_denied"));
    assert_eq!(owner.transaction(before.revision() - 1, |_| Ok(())), Err("invalid_transition"));
    assert_eq!(owner.transaction(before.revision(), |state| { state.operations.clear(); Ok(()) }), Err("invalid_transition"));
    drop(owner);
    assert_eq!(fixture.open().snapshot().unwrap(), before);
}

#[test]
fn selected_clock_only_observation_preserves_floor_but_security_changes_commit() {
    use crate::{broker::Broker, host_admin::{LocalAdminPeer, RecoverySecret}};
    use std::os::unix::net::UnixStream;
    let vector:Value=serde_json::from_str(include_str!("../../../../tests/conformance/climax/v2/corpus.json")).unwrap();
    let plan=&vector["fixtures"]["plan"];
    let identity=&plan["identity"];
    let profile=json!({"identity":{"host_ref":identity["host_ref"],"host_generation":identity["host_generation"],
        "workspace":identity["workspace"],"run_as":identity["run_as"],"profile":identity["profile"],"broker":identity["broker"]},
        "ceiling":plan["bounds"],"workspace_ceiling":plan["bounds"],"run_as_ceiling":plan["bounds"]});
    let (socket,_peer)=UnixStream::pair().unwrap();
    let admin=LocalAdminPeer::from_stream(&socket).unwrap();
    let mut broker=Broker::new(MemoryStore::new(genesis().broker,vec![],true).unwrap());
    broker.bootstrap_host(0,&admin,json!([profile]),&RecoverySecret::from_bytes([7;32])).unwrap();
    let state=broker.store().snapshot().unwrap();
    let f=Fixture::new();let mut owner=f.from_inner(create(&f.0.join("broker"),state,true).unwrap());
    // Models only the installed clock guard; no policy/authentication verifier
    // is mocked or disabled. Native callback/successor checks still run below.
    owner.observe_time_with(|now|require(now<=300,"untrusted_time"));
    let before=owner.snapshot().unwrap();let revision=before.revision();
    let floor=fs::read(f.0.join("broker-floor.json")).unwrap();
    let database=fs::read(f.0.join("broker/broker.sqlite3")).unwrap();
    let wal=fs::read(f.0.join("broker/broker.sqlite3-wal")).unwrap();
    for now in 100..120 {
        owner.transaction(revision,|s|{s.native_policy.as_mut().unwrap()["last_now_ms"]=json!(now);Ok(())}).unwrap();
    }
    assert_eq!(owner.snapshot().unwrap(),before);
    assert_eq!(fs::read(f.0.join("broker-floor.json")).unwrap(),floor);
    assert_eq!(fs::read(f.0.join("broker/broker.sqlite3")).unwrap(),database);
    assert_eq!(fs::read(f.0.join("broker/broker.sqlite3-wal")).unwrap(),wal);
    assert_eq!(owner.storage_observation().unwrap()["work"]["time_only_observations"],20);
    assert_eq!(owner.transaction(revision,|s|{s.native_policy.as_mut().unwrap()["last_now_ms"]=json!(200);Err::<(),_>("permission_denied")}),Err("permission_denied"));
    assert_eq!(owner.transaction(revision-1,|_|Ok(())),Err("invalid_transition"));
    assert_eq!(owner.transaction(revision,|s|{s.native_policy.as_mut().unwrap()["last_now_ms"]=json!(301);Ok(())}),Err("untrusted_time"));
    // A replay binding is security state even without a selected-policy change.
    owner.transaction(revision,|s|{let p=s.native_policy.as_mut().unwrap();
        p["last_now_ms"]=json!(200);p["evidence_owners"]["evidence-a"]=plan["owner"].clone();Ok(())}).unwrap();
    assert_eq!(owner.floor().unwrap().revision,revision+1);
    assert_eq!(owner.snapshot().unwrap().native_policy().unwrap()["last_now_ms"],200);
    assert_eq!(owner.transaction(revision+1,|s|{s.native_policy.as_mut().unwrap()["last_now_ms"]=json!(199);Ok(())}),Err("invalid_transition"));
    owner.transaction(revision+1,|s|{let p=s.native_policy.as_mut().unwrap();
        p["last_now_ms"]=json!(300);p["admin"]["active"]=json!(false);p["revision"]=json!(2);Ok(())}).unwrap();
    assert_eq!(owner.storage_observation().unwrap()["work"]["committed_floor_publications"],2);
    drop(owner);
    // Reopen retains only the durable security floor and does not silently
    // enable observation mode. The v1/unselected path still persists time.
    let mut reopened=f.open();let revision=reopened.floor().unwrap().revision;
    reopened.transaction(revision,|s|{s.native_policy.as_mut().unwrap()["last_now_ms"]=json!(301);Ok(())}).unwrap();
    assert_eq!(reopened.floor().unwrap().revision,revision+1);
    assert_eq!(reopened.storage_observation().unwrap()["work"]["time_only_commits"],1);
}


// These are measured fixture workloads, not a production throughput claim.
// Each size is a separate test process in the maintained bounded runner so its
// RSS high-water includes setup, replay and inspection for that one profile.
fn measured<T>(name: &str, run: impl FnOnce() -> T) -> (T, Value) {
    fn cpu() -> std::time::Duration {
        // Process CPU includes both user and system time.
        let value = rustix::time::clock_gettime(rustix::time::ClockId::ProcessCPUTime);
        std::time::Duration::new(value.tv_sec.try_into().unwrap(), value.tv_nsec.try_into().unwrap())
    }
    let start_cpu=cpu(); let start=std::time::Instant::now();
    let out=run();
    (out,json!({"operation":name,"wall_ms":start.elapsed().as_secs_f64()*1000.0,
        "process_cpu_ms":(cpu()-start_cpu).as_secs_f64()*1000.0}))
}

pub(crate) fn settle_measured_original(state:&mut DomainState)->Result<()> {
    let receipt=record("receipt","receipt");
    let mut value=fixture("t2");value["sequence"]=json!(state.sequence()?);
    let t2=Record::from_value(value,"t2")?;
    let op=&state.operations["operation-a"];let attempt=&op.attempts[0];
    crate::decisions::settle_decision(op.t0.value(),Some(attempt.permit.value()),
        attempt.consumption.as_ref().map(Record::value),Some(receipt.value()),t2.value(),op.plan.value(),None)?;
    let op=state.operations.get_mut("operation-a").unwrap();
    op.attempts[0].receipt=Some(receipt);op.attempts[0].settlement=Some(t2.clone());
    op.settlement=Some(t2);op.retry_actor=None;Ok(())
}
fn measured_open_close(base:&DomainState,samples:&mut Vec<Value>) {
    // Five independently initialized disposable stores. Reusing operation-a
    // inside a retained store would be a forbidden original-operation replay.
    for trial in 0..5 {
        let f=Fixture::new();
        let mut inner=create(&f.0.join("broker"),base.clone(),true).unwrap();
        let (_,mut prepare)=measured("operation_fixture_pool_preparation",||inner.prepare_checkpoint_capacity().unwrap());
        prepare["trial"]=json!(trial);samples.push(prepare);
        let mut owner=f.from_inner(inner);
        for (name,change) in [("operation_open_t0",reserve as fn(&mut DomainState)->Result<()>),
            ("operation_open_t1",issue),("operation_close_receipt_and_settlement",settle_measured_original)] {
            let revision=owner.floor().unwrap().revision;
            let (_,mut sample)=measured(name,||owner.transaction(revision,change).unwrap());
            sample["trial"]=json!(trial);samples.push(sample);
        }
        let original=owner.snapshot().unwrap();
        assert!(original.update_quiescent());
        assert!(original.operations["operation-a"].terminal());
        drop(owner);let reopened=f.open();
        assert_eq!(reopened.snapshot().unwrap(),original);
    }
}
#[test]
fn measurement_open_close_uses_valid_original_settlement() {
    let f=Fixture::new();let mut owner=f.create();
    owner.transaction(0,reserve).unwrap();owner.transaction(1,issue).unwrap();
    owner.transaction(2,|s|{s.operations.get_mut("operation-a").unwrap().cancel_requested=true;Ok(())}).unwrap();
    owner.transaction(3,settle_measured_original).unwrap();
    let old=owner.snapshot().unwrap();
    assert!(old.update_quiescent());assert!(old.operations["operation-a"].cancel_requested());
    drop(owner);assert_eq!(f.open().snapshot().unwrap(),old);
}
fn retained_state_measurement(target: usize) {
    let fixture=Fixture::new();let broker=genesis().broker;
    let mut base=genesis(); reserve(&mut base).unwrap();issue(&mut base).unwrap();policy(&mut base).unwrap();
    let empty=codec::encode(&base).unwrap().len();
    let sample=MemoryStore::new(broker.clone(),vec![profile_claim(0)],true).unwrap().snapshot().unwrap();
    let unit=codec::encode(&sample).unwrap().len()-codec::encode(&genesis()).unwrap().len()+1;
    let count=(target-empty)/unit;
    let mut state=MemoryStore::new(broker,(0..count).map(profile_claim).collect(),true).unwrap().snapshot().unwrap();
    policy(&mut state).unwrap();let lifecycle_base=state.clone();
    reserve(&mut state).unwrap();issue(&mut state).unwrap();state.validate().unwrap();
    let image=codec::encode(&state).unwrap().len();
    assert!(image<=target && target-image<unit+1);
    let original=state.operations["operation-a"].clone();
    FILE_PEAK.with(|v|v.set((0,0)));
    INSPECTION_PEAK.with(|v|v.set((0,0,0,0)));
    FILE_ALLOCATION_PEAK.with(|v|v.set([(0,0);3]));
    let (mut inner,create_sample)=measured("create_checkpoint",|| create(&fixture.0.join("broker"),state.clone(),true).unwrap());
    let (pool,pool_sample)=measured("checkpoint_pool_preparation",||inner.prepare_checkpoint_capacity().unwrap());
    let mut owner=fixture.from_inner(inner);
    let preparation_observation=owner.storage_observation().unwrap();
    let funded_database_bytes=fs::metadata(fixture.0.join("broker/broker.sqlite3")).unwrap().len();
    let mut samples=vec![create_sample,pool_sample];
    measured_open_close(&lifecycle_base,&mut samples);
    // Measure the actual full-state work separately from end-to-end writes.
    for _ in 0..5 {
        let (copy,sample)=measured("clone_state",||state.clone());samples.push(sample);
        let (_,sample)=measured("validate_successor",||state.validate_successor(&copy).unwrap());samples.push(sample);
        let (_,sample)=measured("encode_state",||codec::encode(&copy).unwrap());samples.push(sample);
        let mut next=copy;policy(&mut next).unwrap();next.revision+=1;
        let (_,sample)=measured("encode_delta",||delta(&state,&codec::encode(&next).unwrap()).unwrap());samples.push(sample);
    }
    let protected=fs::read(fixture.0.join("broker-floor.json")).unwrap();
    for _ in 0..20 {
        let (_,sample)=measured("unchanged_validated_transaction",||owner.transaction(0,|s| {
            assert_eq!(s.operation(original.plan.value().get("owner").unwrap())?,&original);Ok(())
        }).unwrap());samples.push(sample);
    }
    assert_eq!(owner.floor().unwrap().revision,0);
    assert_eq!(fs::read(fixture.0.join("broker-floor.json")).unwrap(),protected);
    let (_,sample)=measured("cancel_original",||owner.transaction(0,|s| {
        s.operations.get_mut("operation-a").unwrap().cancel_requested=true;Ok(())
    }).unwrap());samples.push(sample);
    for _ in 0..20 {
        let (_,sample)=measured("repeat_pending_cancel",||owner.transaction(1,|s| {
            s.operations.get_mut("operation-a").unwrap().cancel_requested=true;Ok(())
        }).unwrap());samples.push(sample);
    }
    // >=64 real changes exercise bounded rotation. Large retained images reach
    // the reconstruction-work threshold sooner; preserve that observed behavior.
    for _ in 0..70 {
        let rev=owner.floor().unwrap().revision;
        let (_,sample)=measured("changed_policy_transaction",||owner.transaction(rev,policy).unwrap());samples.push(sample);
    }
    let rev=owner.floor().unwrap().revision;
    let (_,sample)=measured("original_output_receipt",||owner.transaction(rev,|s| {
        s.operations.get_mut("operation-a").unwrap().attempts[0].receipt=Some(record("receipt","receipt"));
        s.sequence=s.sequence.max(20);Ok(())
    }).unwrap());samples.push(sample);
    let observation=owner.storage_observation().unwrap();
    let expected=owner.snapshot().unwrap();let floor=owner.floor().unwrap();drop(owner);
    let conn=fixture.sql();let (rows,payload,work)=totals(&conn);drop(conn);
    assert!(rows<=65 && work<=STEADY_WORK as i64);
    for _ in 0..5 {
        let (opened,sample)=measured("restart_replay",||fixture.open());samples.push(sample);
        assert_eq!(opened.snapshot().unwrap(),expected);assert_eq!(opened.floor().unwrap(),floor);drop(opened);
        let (inspected,sample)=measured("inspect_full_replay",||SqliteStore::inspect_checkpoint_production(
            &fixture.0.join("broker"),&genesis().broker,&floor).unwrap());samples.push(sample);
        assert_eq!(inspected.snapshot(),&expected);drop(inspected);
    }
    // Kill after the actual durable journal commit, before floor acknowledgement;
    // recovery must preserve the original owner and all its existing evidence.
    let status=fixture.child().env("CLIMAX_SQLITE_CRASH","checkpoint_after_commit").status().unwrap();
    assert_eq!(status.code(),Some(86));
    let (recovered,sample)=measured("recover_after_journal_commit",||fixture.open());samples.push(sample);
    let recovered_state=recovered.snapshot().unwrap();
    assert_eq!(recovered_state.operations,expected.operations);
    assert_eq!(recovered_state.claims,expected.claims);
    assert_eq!(recovered_state.revision,expected.revision+1);drop(recovered);
    let (db_peak,wal_peak)=FILE_PEAK.with(Cell::get);
    assert!(db_peak<=DB_BYTES && wal_peak<=WAL_BYTES);
    let mut physical=serde_json::Map::new();
    for name in ["broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm"] {
        match fs::metadata(fixture.0.join("broker").join(name)) {
            Ok(m)=>{physical.insert(name.into(),json!({"present":true,"logical_bytes":m.len(),"allocated_bytes":m.blocks()*512}));},
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{physical.insert(name.into(),json!({"present":false,"logical_bytes":0,"allocated_bytes":0}));},
            Err(e)=>panic!("physical measurement failed: {e}"),
        }
    }
    assert_eq!(fs::metadata(fixture.0.join("broker/broker.sqlite3")).unwrap().len(),funded_database_bytes,
        "all original lifecycle writes and recovery remain inside the funded pool");
    let status=fs::read_to_string("/proc/self/status").unwrap();
    let rss_kib=status.lines().find_map(|line|line.strip_prefix("VmHWM:"))
        .unwrap().split_whitespace().next().unwrap().parse::<u64>().unwrap();
    let (scratch_samples,scratch_logical,scratch_allocated,scratch_directories)=INSPECTION_PEAK.with(Cell::get);
    let allocated=FILE_ALLOCATION_PEAK.with(Cell::get);
    let file_samples=["broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm"].into_iter()
        .zip(allocated).map(|(name,(logical,physical))|(name.to_owned(),json!({
            "logical_peak_bytes":logical,"allocated_peak_bytes":physical})))
        .collect::<serde_json::Map<String,Value>>();
    println!("STORAGE_PROFILE {}",json!({"target_bytes":target,"encoded_image_bytes":image,
        "allocation_model":super::super::checkpoint_capacity::MODEL,"pool_preparation":pool,
        "preparation_observation":preparation_observation,
        "funded_database_bytes":funded_database_bytes,"native_root_mediation":"not exercised by this retained-state fixture",
        "operation_open_close_trials":5,"operation_open_close_scope":"independent disposable stores; conformance evidence with actual validated durable T0/T1/settlement",
        "operation_open_start_image_bytes":codec::encode(&lifecycle_base).unwrap().len(),
        "source_constants_not_measurements":{"database_limit_bytes":DB_BYTES,"wal_limit_bytes":WAL_BYTES,
            "tail_row_limit":TAIL_ROWS,"tail_byte_limit":TAIL_BYTES,"reconstruction_work_limit_bytes":STEADY_WORK},
        "inspection_scratch":{"sampling":"after capture and before replay connection close; phase samples, not an absolute filesystem peak",
            "samples":scratch_samples,"file_logical_peak_bytes":scratch_logical,
            "file_allocated_peak_bytes":scratch_allocated,"directory_allocated_peak_bytes":scratch_directories},
        "foreign_retained_claims":count,"pending_local_operations":1,"retained_rows":rows,
        "retained_payload_bytes":payload,"reconstructed_bytes":work,
        "in_process_observed_db_peak_bytes":db_peak,"in_process_observed_wal_peak_bytes":wal_peak,
        "file_phase_samples":{"scope":"physical-limit boundaries; not an absolute filesystem peak",
            "files":file_samples},
        "post_recovery_files":physical,"process_peak_rss_kib":rss_kib,"owner_observation":observation,
        "process_id":std::process::id(),
        "allocator_measurement":if std::env::var_os("CLIMAX_STORAGE_ALLOCATOR_PROFILE").is_some() {"external glibc usable-byte and fsync observations joined by process_id"} else {"not instrumented"},
        "samples":samples}));
}
#[test]
#[ignore = "bounded explicit retained-state measurement"]
fn storage_measurement_small() { retained_state_measurement(256*1024); }
#[test]
#[ignore = "bounded explicit retained-state measurement"]
fn storage_measurement_half_full() { retained_state_measurement(8*1024*1024); }
#[test]
#[ignore = "bounded explicit retained-state measurement"]
fn storage_measurement_near_limit() { retained_state_measurement(15*1024*1024); }

#[test]
fn interrupted_migration_guard_precedes_store_or_floor_interpretation() {
    let fixture=Fixture::new();drop(fixture.create());
    let db=fs::read(fixture.0.join("broker/broker.sqlite3")).unwrap();
    let floor=fs::read(fixture.0.join("broker-floor.json")).unwrap();
    let marker=fs::read(fixture.0.join("broker/FORMAT")).unwrap();
    for prefix in [b"".as_slice(),b"{",br#"{"phase":"M4"}"#,br#"{"phase":"M5"}"#] {
        fs::write(fixture.0.join(climax_ipc::migration::GUARD),prefix).unwrap();
        // Even an intentionally mixed marker is interpreted only by original-
        // transaction recovery, not ordinary startup or corruption repair.
        fs::write(fixture.0.join("broker/FORMAT"),b"climax.broker-store/1\n").unwrap();
        assert_eq!(Durable::open(&fixture.0,&genesis().broker,false).err().unwrap(),"broker_migration_recovery_required");
        assert_eq!(fs::read(fixture.0.join("broker/broker.sqlite3")).unwrap(),db);
        assert_eq!(fs::read(fixture.0.join("broker-floor.json")).unwrap(),floor);
        assert!(!fixture.0.join("broker/QUARANTINE").exists());
    }
    fs::write(fixture.0.join("broker/FORMAT"),marker).unwrap();
    fs::remove_file(fixture.0.join(climax_ipc::migration::GUARD)).unwrap();
    assert_eq!(fixture.open().floor().unwrap().revision,0);
}

fn migration_import_fixture()->(Fixture,DomainState,RecoveryFloor,PathBuf) {
    let f=Fixture::new();let selected=f.0.join("broker");
    let mut source=SqliteStore::create_synthetic(&selected,genesis().broker,vec![profile_claim(0)],true).unwrap();
    for (r,change) in [reserve as fn(&mut DomainState)->Result<()>,issue,
        |s|{s.operations.get_mut("operation-a").unwrap().cancel_requested=true;Ok(())}].into_iter().enumerate() {
        source.transaction(r as u64,change).unwrap();
    }
    let state=source.snapshot().unwrap();let old=source.floor().unwrap();source.checkpoint().unwrap();drop(source);
    fs::write(f.0.join("import-state.bin"),codec::encode(&state).unwrap()).unwrap();
    let candidate=f.0.join(".candidate");drop(new_directory_format(&candidate,FORMAT).unwrap());
    drop(OpenOptions::new().write(true).create_new(true).mode(0o600).open(candidate.join("broker.sqlite3")).unwrap());
    (f,state,old,candidate)
}
fn source_bytes(root:&Path)->std::collections::BTreeMap<String,Vec<u8>> {
    fs::read_dir(root).unwrap().map(|e|{let e=e.unwrap();(e.file_name().into_string().unwrap(),fs::read(e.path()).unwrap())}).collect()
}
#[test]
fn migration_import_preserves_pending_original_and_binds_only_final_path() {
    let (f,state,old,candidate)=migration_import_fixture();let selected=f.0.join("broker");
    let before=source_bytes(&selected);let floor=import_floor(&state).unwrap();assert_ne!(floor.digest,old.digest);
    let lease=File::open(candidate.join("writer.lock")).unwrap();lease.try_lock().unwrap();
    let mut check=||{assert_eq!(source_bytes(&selected),before);Ok(())};
    assert!(!verify_import_readonly(&candidate,&selected,&state,&floor,&mut check).unwrap());
    import_reserved(&candidate,&selected,&state,&floor,&lease,&mut check).unwrap();
    assert!(verify_import_readonly(&candidate,&selected,&state,&floor,&mut check).unwrap());
    let funded=fs::metadata(candidate.join("broker.sqlite3")).unwrap();
    assert!(funded.len()>=super::super::checkpoint_capacity::MIN_BYTES && funded.len()<=DB_BYTES);
    assert!(funded.blocks()*512>=funded.len());
    let original=state.operations["operation-a"].clone();
    assert!(original.cancel_requested && original.attempts[0].consumption.is_some()
        && original.attempts[0].receipt.is_none() && original.settlement.is_none());
    assert_eq!((floor.revision,floor.sequence,floor.claims,floor.attempts),(old.revision,old.sequence,old.claims,old.attempts));
    assert_eq!(source_bytes(&selected),before);
    assert!(!verify_import_readonly(&candidate,&f.0.join("foreign"),&state,&floor,&mut ||Ok(())).unwrap_or(false));
    // Same original import is idempotent; it cannot turn into another revision.
    import_reserved(&candidate,&selected,&state,&floor,&lease,&mut check).unwrap();
    assert!(verify_import_readonly(&candidate,&selected,&state,&floor,&mut check).unwrap());
    println!("MIGRATION_IMPORT_CORE {}",json!({"revision":floor.revision,"claims":floor.claims,"attempts":floor.attempts,
        "pending_original_preserved":true,"source_bytes_unchanged":true,"funded_database_bytes":funded.len(),"pool_precedes_bridge":true,"scope":"private SQLite import primitive; root M0-M6 publication not exercised"}));
}
#[test]
#[ignore="child-only isolated migration import fixture"]
fn migration_import_child() {
    let root=PathBuf::from(std::env::var_os("CLIMAX_IMPORT_CHILD").expect("owned import fixture"));
    let candidate=root.join(".candidate");let selected=root.join("broker");
    let state=codec::decode(&fs::read(root.join("import-state.bin")).unwrap()).unwrap();let floor=import_floor(&state).unwrap();
    let lease=File::open(candidate.join("writer.lock")).unwrap();lease.try_lock().unwrap();
    if let Some(arm)=std::env::var_os("CLIMAX_CHECKPOINT_ARM") {fs::write(arm,b"armed").unwrap();}
    if let Some(arm)=std::env::var_os("CLIMAX_FAULT_ARM") {fs::write(arm,b"armed").unwrap();}
    let result=import_reserved(&candidate,&selected,&state,&floor,&lease,&mut ||Ok(()));
    if std::env::var("CLIMAX_IO_MODE").as_deref()==Ok("eio") {assert!(result.is_err());} else {result.unwrap();}
}
fn migration_import_child_command(root:&Path)->Command {
    let mut c=Command::new(std::env::current_exe().unwrap());
    c.args(["sqlite::checkpoint::tests::migration_import_child","--exact","--ignored","--nocapture","--test-threads=1"])
        .env("CLIMAX_IMPORT_CHILD",root).env("CLIMAX_CHECKPOINT_ARM",root.join("import-arm"));c
}
#[test]
fn migration_import_crash_cuts_resume_only_exact_pending_state_and_keep_source() {
    for stage in ["import_opened","import_activated","import_identity","import_head","import_committed","import_checkpointed","import_before_pool","import_after_pool","import_closed"] {
        let (f,state,_,candidate)=migration_import_fixture();let selected=f.0.join("broker");let before=source_bytes(&selected);
        let status=migration_import_child_command(&f.0).env("CLIMAX_SQLITE_CRASH",stage).status().unwrap();assert_eq!(status.code(),Some(86),"{stage}");
        let floor=import_floor(&state).unwrap();let lease=File::open(candidate.join("writer.lock")).unwrap();lease.try_lock().unwrap();
        import_reserved(&candidate,&selected,&state,&floor,&lease,&mut ||{assert_eq!(source_bytes(&selected),before);Ok(())}).unwrap();
        assert!(verify_import_readonly(&candidate,&selected,&state,&floor,&mut ||Ok(())).unwrap());
        assert_eq!(source_bytes(&selected),before,"{stage}");
        println!("MIGRATION_IMPORT_CRASH stage={stage} original_revision={} source_unchanged=true",floor.revision);
    }
}
#[test]
fn migration_import_real_sync_failures_never_acknowledge_partial_candidate() {
    let library=std::env::var_os("CLIMAX_FAULT_LIBRARY").expect("bounded fault harness");
    for mode in ["eio","crash_before_sync","crash_after_sync"] {for index in [1,2,3] {
        let (f,state,_,candidate)=migration_import_fixture();let selected=f.0.join("broker");let before=source_bytes(&selected);
        let status=migration_import_child_command(&f.0).env("LD_PRELOAD",&library).env("CLIMAX_IO_MODE",mode)
            .env("CLIMAX_SYNC_INDEX",index.to_string()).env("CLIMAX_SYNC_TARGET","database")
            .env("CLIMAX_FAULT_DIRECTORY",&candidate).env("CLIMAX_FAULT_ARM",f.0.join("sync-arm")).status().unwrap();
        assert_eq!(status.code(),Some(if mode=="eio" {0} else {87}),"{mode}/{index}");
        assert!(candidate.join("fault-hit").exists(),"actual candidate SQLite sync must be intercepted");
        fs::remove_file(candidate.join("fault-hit")).unwrap();
        let floor=import_floor(&state).unwrap();let lease=File::open(candidate.join("writer.lock")).unwrap();lease.try_lock().unwrap();
        import_reserved(&candidate,&selected,&state,&floor,&lease,&mut ||Ok(())).unwrap();
        assert!(verify_import_readonly(&candidate,&selected,&state,&floor,&mut ||Ok(())).unwrap());assert_eq!(source_bytes(&selected),before);
        println!("MIGRATION_IMPORT_SYNC mode={mode} index={index} source_unchanged=true");
    }}
}
#[test]
fn migration_import_unknown_existing_candidate_cannot_be_initialized_or_reset() {
    let (f,state,_,candidate)=migration_import_fixture();let floor=import_floor(&state).unwrap();let path=candidate.join("broker.sqlite3");
    fs::write(&path,b"unknown existing original bytes").unwrap();let before=fs::read(&path).unwrap();
    let lease=File::open(candidate.join("writer.lock")).unwrap();lease.try_lock().unwrap();
    assert!(verify_import_readonly(&candidate,&f.0.join("broker"),&state,&floor,&mut ||Ok(())).is_err());
    assert!(import_reserved(&candidate,&f.0.join("broker"),&state,&floor,&lease,&mut ||Ok(())).is_err());
    assert_eq!(fs::read(path).unwrap(),before);
}

#[test]
fn capacity_preparation_refusal_and_acknowledgment_follow_native_floor_order() {
    let fixture=Fixture::new();let mut owner=fixture.create();
    let before=owner.snapshot().unwrap();
    let files=["broker-floor.json","broker/broker.sqlite3","broker/broker.sqlite3-wal"];
    let bytes:Vec<_>=files.iter().map(|n|fs::read(fixture.0.join(n)).unwrap()).collect();
    let calls=Cell::new(0);
    assert_eq!(owner.transaction_guarded(0,|state|{calls.set(calls.get()+1);reserve(state)},|pending| {
        assert_eq!(pending.parent,&before);assert_eq!(pending.next.revision(),1);
        assert_eq!(pending.format,"climax.broker-store/2");
        assert!(pending.image_bytes>=pending.payload_bytes);
        Err::<(),_>("capacity_completion_exhausted")
    },|()|panic!("refusal cannot acknowledge")),Err("capacity_completion_exhausted"));
    assert_eq!(calls.get(),1);assert_eq!(owner.snapshot().unwrap(),before);
    for (name,expected) in files.iter().zip(bytes) {assert_eq!(fs::read(fixture.0.join(name)).unwrap(),expected);}
    owner.transaction_guarded(0,|_|Ok(()),|_|panic!("unchanged cannot allocate"),|_:()|panic!("unchanged cannot acknowledge")).unwrap();
    let calls=Cell::new(0);
    owner.transaction_guarded(0,|state|{calls.set(calls.get()+1);reserve(state)},|pending| {
        assert_eq!(read_floor(&fixture.0).revision,0);
        Ok(pending.digest.to_string())
    },|digest| {
        let floor=read_floor(&fixture.0);
        assert_eq!(floor.revision,1);assert_eq!(floor.digest,digest);
        assert_eq!(fs::metadata(fixture.0.join("broker/broker.sqlite3-wal")).unwrap().len(),0);
        Ok(())
    }).unwrap();
    assert_eq!(calls.get(),1);assert_eq!(owner.snapshot().unwrap().revision(),1);
    // A completion-ack failure cannot return a successful native result or leave
    // the process able to issue more work, even after the floor was published.
    assert_eq!(owner.transaction_guarded(1,policy,|_|Ok(()),|()|Err("capacity_ack_failed")),Err("capacity_ack_failed"));
    assert_eq!(owner.snapshot(),Err("quarantined"));
    assert_eq!(read_floor(&fixture.0).revision,2);
    drop(owner);let reopened=fixture.open();assert_eq!(reopened.snapshot().unwrap().revision(),2);
}

#[test]
fn actual_four_mib_delta_rotates_and_preserves_all_original_claims() {
    let f=Fixture::new();
    let state=MemoryStore::new(genesis().broker,(0..64).map(profile_claim).collect(),true).unwrap().snapshot().unwrap();
    let original=state.claims.clone();
    let mut owner=f.from_inner(create(&f.0.join("broker"),state,true).unwrap());
    owner.transaction(0,|s| {
        for index in 64..896 {
            let claim=profile_claim(index);let key=claim.value()["slot_digest"].as_str().unwrap().to_owned();
            assert!(s.claims.insert(key,claim).is_none());
        }
        Ok(())
    }).unwrap();
    let observation=owner.storage_observation().unwrap();
    let predicates=&observation["work"]["checkpoint_rotation_predicates"];
    assert_eq!(predicates["tail_bytes"],1);
    assert_eq!(predicates["tail_rows"],0);
    assert_eq!(predicates["reconstruction_work"],0);
    assert_eq!(predicates["delta_at_least_image"],0);
    assert_eq!(observation["work"]["persisted_images"],1);
    assert_eq!(observation["history_rows"],1);
    let expected=owner.snapshot().unwrap();
    assert_eq!(expected.claims.len(),896);
    for (key,claim) in original {assert_eq!(expected.claims[&key],claim);}
    drop(owner);assert_eq!(f.open().snapshot().unwrap(),expected);
    println!("CHECKPOINT_BYTE_BOUNDARY {}",observation);
}

#[test]
fn completion_capacity_native_classification_and_full_image_floor_binding() {
    use crate::production::capacity;
    let f=Fixture::new();let mut owner=f.create();
    let cancel=|s:&mut DomainState|{s.operations.get_mut("operation-a").unwrap().cancel_requested=true;Ok(())};
    let retry=|s:&mut DomainState|{s.operations.get_mut("operation-a").unwrap().retry_actor=Some("actor-b".into());Ok(())};
    let receipt=|s:&mut DomainState|{s.operations.get_mut("operation-a").unwrap().attempts[0].receipt=Some(record("receipt","receipt"));Ok(())};
    let limits=json!({"events":1000,"attempts":100,"exchanges":100});
    let mut original=None;let mut saw_delta=false;
    for (change,expected) in [
        (reserve as fn(&mut DomainState)->Result<()>,"admit"),(issue,"grant"),(policy,"maintenance"),
        (cancel,"operation"),(retry,"maintenance"),(receipt,"operation"),(policy,"maintenance")
    ] {
        let state=owner.snapshot().unwrap();let revision=state.revision();
        let before=climax_ipc::production::load(&f.0.join("broker-floor.json")).unwrap();
        owner.transaction_guarded(revision,change,|p| {
            assert_eq!(p.previous_image_bytes,codec::encode(p.parent).unwrap().len());
            assert_eq!(p.image_bytes,codec::encode(p.next).unwrap().len());
            saw_delta|=p.payload_bytes<p.image_bytes;
            let prepared=capacity::describe(p,&limits,None)?;
            assert_eq!(prepared.charge,expected);
            assert_eq!(prepared.before["floor_sha256"],hash(&climax_contracts::canonical::canonical(&before)?));
            assert_eq!(prepared.before["head_bytes"],p.previous_image_bytes);
            assert_eq!(prepared.after["head_bytes"],p.image_bytes);
            assert_eq!(prepared.after["used"]["events"],p.next.execution_event_occupancy());
            if expected=="maintenance" {assert!(prepared.original.is_null());}
            else if let Some(retained)=&original {assert_eq!(&prepared.original,retained);}
            else {original=Some(prepared.original.clone());}
            Ok(prepared.after)
        },|after| {
            let actual=climax_ipc::production::load(&f.0.join("broker-floor.json")).unwrap();
            assert_eq!(after["floor_sha256"],hash(&climax_contracts::canonical::canonical(&actual)?));
            assert_eq!(fs::metadata(f.0.join("broker/broker.sqlite3-wal")).unwrap().len(),0);
            Ok(())
        }).unwrap();
    }
    assert!(saw_delta,"the accounting must actually distinguish a delta payload from its full image");
    drop(owner);let mut owner=f.open();
    owner.transaction_guarded(7,policy,|p| {
        assert_eq!(p.previous_image_bytes,codec::encode(p.parent).unwrap().len());
        assert_eq!(capacity::describe(p,&limits,None)?.charge,"maintenance");Ok(())
    },|()|Ok(())).unwrap();
    assert_eq!(owner.snapshot().unwrap().operations()["operation-a"].t0(),&record("t0","t0"));
    println!("BROKER_NATIVE_CAPACITY admission=true repeated_grant=true completion=true maintenance=true full_image_not_delta=true independently_published_floor=true restart=true");
}

#[test]
fn completion_capacity_uncertain_prepare_quarantines_without_native_commit() {
    let f=Fixture::new();let mut owner=f.create();
    let original=owner.snapshot().unwrap();let before=read_floor(&f.0);
    assert_eq!(owner.transaction_guarded(0,reserve,|_|Err::<(),_>("capacity_prepare_uncertain"),
        |()|panic!("uncertain preparation cannot acknowledge")),Err("capacity_prepare_uncertain"));
    assert_eq!(owner.snapshot(),Err("quarantined"));
    assert_eq!(owner.transaction(0,reserve),Err("quarantined"));
    assert_eq!(read_floor(&f.0),before);
    drop(owner);
    // This fixture injects only the lost prepare result; no root reservation
    // exists here. The runtime startup path separately reconciles real credit.
    assert_eq!(f.open().snapshot().unwrap(),original);
}

#[test]
fn completion_capacity_offline_lease_noop_and_exact_interrupted_original() {
    let f=Fixture::new();let mut owner=f.create();
    let corpus:Value=serde_json::from_str(include_str!("../../../../tests/conformance/climax/v2/corpus.json")).unwrap();
    let payload=&corpus["fixtures"]["policy-lease"];
    let envelope=json!({"schema":"climax.signed-evidence/1","kind":"policy-lease","key_ref":payload["key_ref"],
        "payload_hex":hex(&climax_contracts::canonical::canonical(payload).unwrap()),"signature_hex":"00".repeat(64)});
    let lease=climax_contracts::native::Record::from_value(envelope,"signed-evidence").unwrap();
    owner.retain_offline_lease(0,&lease).unwrap();
    let path=f.0.join("broker/offline-lease.json");let pending=path.with_extension("pending");
    let before=fs::metadata(&path).unwrap();let raw=fs::read(&path).unwrap();
    let floor=owner.floor().unwrap();let db=fs::read(f.0.join("broker/broker.sqlite3")).unwrap();
    for _ in 0..50 {owner.retain_offline_lease(0,&lease).unwrap();}
    let after=fs::metadata(&path).unwrap();
    assert_eq!((before.ino(),before.mtime(),before.mtime_nsec()),(after.ino(),after.mtime(),after.mtime_nsec()));
    assert_eq!(owner.floor().unwrap(),floor);assert_eq!(fs::read(f.0.join("broker/broker.sqlite3")).unwrap(),db);
    assert_eq!(owner.retain_offline_lease(1,&lease),Err("invalid_transition"));
    let part=&raw[..raw.len()/2];fs::write(&pending,part).unwrap();
    fs::set_permissions(&pending,fs::Permissions::from_mode(0o600)).unwrap();
    let partial_inode=fs::metadata(&pending).unwrap().ino();
    owner.retain_offline_lease(0,&lease).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().ino(),partial_inode);
    assert_eq!(fs::read(&path).unwrap(),raw);assert!(!pending.exists());
    let mut conflicting=raw.clone();*conflicting.last_mut().unwrap()=b'X';
    fs::write(&pending,&conflicting).unwrap();fs::set_permissions(&pending,fs::Permissions::from_mode(0o600)).unwrap();
    let inode=fs::metadata(&pending).unwrap().ino();
    assert_eq!(owner.retain_offline_lease(0,&lease),Err("offline_lease_recovery_required"));
    assert_eq!(fs::read(&pending).unwrap(),conflicting);assert_eq!(fs::metadata(&pending).unwrap().ino(),inode);
    assert_eq!(fs::read(&path).unwrap(),raw);assert_eq!(owner.floor().unwrap(),floor);
    drop(owner);let mut owner=f.open();
    assert_eq!(owner.retain_offline_lease(0,&lease),Err("offline_lease_recovery_required"));
    assert_eq!(fs::read(&pending).unwrap(),conflicting);
    println!("OFFLINE_LEASE_STORAGE identical_renewals=50 native_floor_unchanged=true exact_prefix_resumed=true conflicting_original_preserved=true restart=true authentication=upstream");
}

fn collection_receipt(stdout:&[u8],stderr:&[u8])->Record {
    let mut value=fixture("receipt");
    for (name,bytes) in [("stdout",stdout),("stderr",stderr)] {
        value[name]=json!({"retained_bytes":bytes.len(),"digest":raw_digest(bytes)});
    }
    Record::from_value(value,"receipt").unwrap()
}

#[test]
fn output_collection_is_contiguous_durable_and_does_not_rewrite_terminal_truth() {
    let fixture=Fixture::new();let mut owner=fixture.create();
    owner.transaction(0,reserve).unwrap();owner.transaction(1,issue).unwrap();
    owner.transaction(2,|state| {
        let op=state.operations.get_mut("operation-a").unwrap();
        let receipt=collection_receipt(b"one",b"two");
        let mut settled=self::fixture("t2");settled["receipt_digest"]=json!(record_digest("receipt",receipt.value())?);
        let settled=Record::from_value(settled,"t2")?;
        op.attempts[0].receipt=Some(receipt);
        op.attempts[0].settlement=Some(settled.clone());
        op.settlement=Some(settled);state.sequence=12;Ok(())
    }).unwrap();
    let state=owner.snapshot().unwrap();let op=state.operations["operation-a"].clone();
    let original=op.plan().value()["owner"].clone();let attempt=json!("attempt-a");
    let receipt=op.attempts()[0].receipt().unwrap().value().clone();
    let floor=json!({"sequence":9,"digest":"f".repeat(64)});
    assert!(crate::output_collection::retirement(&state,&original).unwrap().is_none());
    let first=json!({"cursor":0,"next_cursor":1,"stdout_hex":hex(b"one"),"stderr_hex":"","eof":false});
    let last=json!({"cursor":1,"next_cursor":2,"stdout_hex":"","stderr_hex":hex(b"two"),"eof":true});
    let append=|owner:&mut Durable,output:&Value| {
        owner.transaction(owner.snapshot().unwrap().revision(),|state|
            crate::output_collection::record(state,&original,&attempt,output,&receipt,&floor))
    };
    // A random-access EOF response cannot skip the original cursor prefix.
    let before=owner.snapshot().unwrap();append(&mut owner,&last).unwrap();assert_eq!(owner.snapshot().unwrap(),before);
    append(&mut owner,&first).unwrap();let before=owner.snapshot().unwrap();
    let original_bytes=codec::encode(&before).unwrap();
    for _ in 0..50 {append(&mut owner,&first).unwrap();}
    assert_eq!(codec::encode(&owner.snapshot().unwrap()).unwrap(),original_bytes);
    let mut conflict=first.clone();conflict["stdout_hex"]=json!(hex(b"bad"));
    assert_eq!(append(&mut owner,&conflict),Err("collection_replay_conflict"));
    assert_eq!(owner.snapshot().unwrap(),before);
    assert_eq!(owner.snapshot().unwrap().operations["operation-a"],op);
    drop(owner);let mut owner=fixture.open();
    assert!(crate::output_collection::retirement(&owner.snapshot().unwrap(),&original).unwrap().is_none());
    let empty_end=json!({"cursor":1,"next_cursor":1,"stdout_hex":"","stderr_hex":"","eof":true});
    assert_eq!(append(&mut owner,&empty_end),Err("collection_output_incomplete"));
    append(&mut owner,&last).unwrap();
    let after=owner.snapshot().unwrap();assert_eq!(after.operations["operation-a"],op);
    assert_eq!(after.output_collections.values().next().unwrap()["stdout_bytes"],3);
    assert_eq!(after.output_collections.values().next().unwrap()["stderr_bytes"],3);
    assert!(crate::output_collection::retirement(&after,&original).unwrap().is_some());
    let after_floor=read_floor(&fixture.0);drop(owner);
    let replay=fixture.open();assert_eq!(replay.snapshot().unwrap(),after);drop(replay);
    let old_reader=SqliteStore::checkpoint_reader_capabilities().iter().copied()
        .filter(|c|*c!=crate::output_collection::CAPABILITY).collect::<Vec<_>>();
    assert_eq!(SqliteStore::inspect_inner(&fixture.0.join("broker"),&genesis().broker,&after_floor,&old_reader,true)
        .err(),Some("incompatible_reader"));
    let mut regressed=after.clone();regressed.output_collections.clear();
    assert!(after.validate_successor(&regressed).is_err());
    let mut wrong=after.clone();let row=wrong.output_collections.values_mut().next().unwrap();
    row["owner"]["operation_id"]=json!("foreign-original");assert!(wrong.validate().is_err());
    println!("BROKER_DURABLE_COLLECTION contiguous=true skip_noop=true repeated_noop=50 conflict_refused=true original_T0_T1_T2_unchanged=true restart=true reader_fence=true native_effect=false");
}
#[test]
fn output_collection_final_empty_eof_is_durable_and_never_fabricates_settlement() {
    let fixture=Fixture::new();let mut owner=fixture.create();
    owner.transaction(0,reserve).unwrap();owner.transaction(1,issue).unwrap();
    owner.transaction(2,|state| {
        let op=state.operations.get_mut("operation-a").unwrap();
        op.attempts[0].receipt=Some(collection_receipt(b"last fragment",b""));Ok(())
    }).unwrap();
    let op=owner.snapshot().unwrap().operations["operation-a"].clone();
    let original=op.plan().value()["owner"].clone();let attempt=json!("attempt-a");
    let receipt=op.attempts()[0].receipt().unwrap().value().clone();let floor=json!({"sequence":8});
    let output=json!({"cursor":0,"next_cursor":1,"stdout_hex":hex(b"last fragment"),"stderr_hex":"","eof":false});
    owner.transaction(3,|s|crate::output_collection::record(s,&original,&attempt,&output,&receipt,&floor)).unwrap();
    let eof=json!({"cursor":1,"next_cursor":1,"stdout_hex":"","stderr_hex":"","eof":true});
    owner.transaction(4,|s|crate::output_collection::record(s,&original,&attempt,&eof,&receipt,&floor)).unwrap();
    let state=owner.snapshot().unwrap();let row=state.output_collections.values().next().unwrap();
    assert_eq!(row["stdout_bytes"],13);assert_eq!(row["cursor"],1);assert_eq!(row["eof"],true);
    assert!(crate::output_collection::retirement(&state,&original).unwrap().is_none(),"EOF does not fabricate terminal settlement");
    owner.transaction(5,|s|crate::output_collection::record(s,&original,&attempt,&eof,&receipt,&floor)).unwrap();
    assert_eq!(owner.snapshot().unwrap(),state);
    drop(owner);assert_eq!(fixture.open().snapshot().unwrap(),state);
}

#[test]
fn delivered_success_reclaims_a_protected_broker_checkpoint() {
    let fixture=Fixture::new();
    let mut store=fixture.create();
    store.transaction(0,reserve).unwrap();
    store.transaction(1,issue).unwrap();
    let receipt=collection_receipt(b"result",b"");
    store.transaction(2,|state| {
        let op=state.operations.get_mut("operation-a").unwrap();
        let mut t2=self::fixture("t2");
        t2["receipt_digest"]=json!(record_digest("receipt",receipt.value())?);
        let terminal=Record::from_value(t2,"t2")?;
        op.attempts[0].receipt=Some(receipt.clone());
        op.attempts[0].settlement=Some(terminal.clone());
        op.settlement=Some(terminal);
        state.sequence=12;
        let original=op.plan().value()["owner"].clone();
        crate::output_collection::record(state,&original,&json!("attempt-a"),
            &json!({"cursor":0,"next_cursor":1,"stdout_hex":hex(b"result"),"stderr_hex":"","eof":true}),
            receipt.value(),&crate::retry_collection::tests::floor())
    }).unwrap();
    let before=store.snapshot().unwrap();
    let op=&before.operations()["operation-a"];
    let owner=op.plan().value()["owner"].clone();
    let mut ack=json!({"action":"collect","owner":owner,"actor":op.plan().value()["identity"]["principal"],
        "cursor":1,"delivery_ack":"0".repeat(64)});
    assert!(store.transaction(3,|state|crate::output_collection::confirm_delivery(state,&ack)).is_err());
    assert_eq!(store.snapshot().unwrap(),before);
    ack["delivery_ack"]=json!(raw_digest(&climax_contracts::canonical::canonical(receipt.value()).unwrap()));
    store.transaction(3,|state|crate::output_collection::confirm_delivery(state,&ack)).unwrap();
    assert_eq!(store.snapshot().unwrap().output_collections.values().next().unwrap()["acknowledged"],true);
    let identity=before.broker();
    Durable::create_admission_generation(&fixture.0,identity).unwrap();
    store.start_admission_generation(identity).unwrap();
    store.discard_closed_result(&owner,&json!({})).unwrap();
    let floor=store.floor().unwrap();
    assert_eq!(floor.revision,5);
    let after=store.snapshot().unwrap();
    assert!(after.claims().is_empty() && after.operations().is_empty() && after.output_collections.is_empty());
    assert_eq!(after.execution_event_occupancy(),0);
    drop(store);
    let replay=fixture.open();
    assert_eq!(replay.snapshot().unwrap(),after);
    assert_eq!(replay.floor().unwrap(),floor);
}

#[test]
fn retry_collection_prior_fence_survives_sqlite_restart_and_releases_only_after_latest_eof() {
    use crate::retry_collection::{self as retry,tests as r};
    let fixture=Fixture::new();let initial=r::original();
    let mut owner=fixture.from_inner(create(&fixture.0.join("broker"),initial.clone(),true).unwrap());
    let original=initial.operations["operation-a"].plan().value()["owner"].clone();
    let f=r::fence(&initial);let proof=r::recovery(&initial,&f);
    owner.transaction(0,|state| {
        let op=state.operations.get_mut("operation-a").unwrap();
        op.retry_actor=Some(proof.actor.clone());op.attempts[0].recoveries.push(proof.clone());
        retry::record(state,&original,&json!("attempt-a"),&f,&r::floor())
    }).unwrap();
    let before=owner.snapshot().unwrap();drop(owner);
    let mut owner=fixture.open();assert_eq!(owner.snapshot().unwrap(),before);
    let old=before.operations["operation-a"].clone();
    owner.transaction(1,|state| {
        let op=state.operations.get_mut("operation-a").unwrap();
        let mut permit=op.attempts[0].permit().value().clone();
        permit["attempt_id"]=json!("attempt-b");permit["nonce"]=json!("nonce-b");permit["sequence"]=json!(12);
        let permit=Record::from_value(permit,"t1")?;
        let mut consumption=self::fixture("consumption");consumption["attempt_id"]=json!("attempt-b");
        consumption["permit_digest"]=json!(record_digest("permit",permit.value())?);
        let consumption=Record::from_value(consumption,"consumption")?;
        let mut receipt=collection_receipt(b"final",b"").value().clone();
        receipt["attempt_id"]=json!("attempt-b");receipt["plan_digest"]=json!(op.plan().digest());
        receipt["consumption_digest"]=json!(record_digest("consumption",consumption.value())?);
        let receipt=Record::from_value(receipt,"receipt")?;
        let mut t2=self::fixture("t2");t2["sequence"]=json!(13);t2["attempt_id"]=json!("attempt-b");
        t2["plan_digest"]=json!(op.plan().digest());t2["receipt_digest"]=json!(record_digest("receipt",receipt.value())?);
        let t2=Record::from_value(t2,"t2")?;
        op.attempts.push(Attempt {permit,consumption:Some(consumption),receipt:Some(receipt),
            settlement:Some(t2.clone()),recoveries:vec![]});
        op.settlement=Some(t2);op.retry_actor=None;
        state.nonces.insert("nonce-b".into());state.attempt_ids.insert("attempt-b".into());state.sequence=13;Ok(())
    }).unwrap();
    let settled=owner.snapshot().unwrap();
    assert_eq!(settled.operations["operation-a"].attempts[0],old.attempts[0]);
    assert_eq!(settled.operations["operation-a"].t0(),old.t0());
    assert!(crate::output_collection::retirement(&settled,&original).unwrap().is_none());
    let receipt=settled.operations["operation-a"].attempts[1].receipt().unwrap().value().clone();
    owner.transaction(2,|state|crate::output_collection::record(state,&original,&json!("attempt-b"),
        &json!({"cursor":0,"next_cursor":1,"stdout_hex":hex(b"final"),"stderr_hex":"","eof":true}),&receipt,&r::floor())).unwrap();
    let completed=owner.snapshot().unwrap();
    assert!(crate::output_collection::retirement(&completed,&original).unwrap().is_some());
    assert_eq!(completed.operations,settled.operations,"collection does not rewrite any original evidence");
    drop(owner);assert_eq!(fixture.open().snapshot().unwrap(),completed);
    println!("BROKER_RETRY_COLLECTION prior_native_fence=true latest_T2_EOF_required=true original_T0_T1_recovery_preserved=true sqlite_restart=true native_effect=false");
}

fn collection_fault_transition(state:&mut DomainState,kind:&str)->Result<()> {
    let original=state.operations["operation-a"].plan().value()["owner"].clone();
    if kind=="retry" {
        use crate::retry_collection::tests as r;
        let fence=r::fence(state);let proof=r::recovery(state,&fence);
        if !state.operations["operation-a"].attempts[0].recoveries.contains(&proof) {
            let op=state.operations.get_mut("operation-a").unwrap();
            op.retry_actor=Some(proof.actor.clone());op.attempts[0].recoveries.push(proof);
        }
        crate::retry_collection::record(state,&original,&json!("attempt-a"),&fence,&r::floor())
    } else {
        assert_eq!(kind,"eof");
        let receipt=state.operations["operation-a"].attempts[0].receipt().unwrap().value().clone();
        crate::output_collection::record(state,&original,&json!("attempt-a"),
            &json!({"cursor":1,"next_cursor":1,"stdout_hex":"","stderr_hex":"","eof":true}),
            &receipt,&crate::retry_collection::tests::floor())
    }
}
#[test]
fn retry_collection_and_final_eof_sync_faults_preserve_original_completion_truth() {
    let library=std::env::var_os("CLIMAX_FAULT_LIBRARY").expect("bounded syscall fault shim required");
    for kind in ["retry","eof"] {for target in ["database","floor"] {
        for mode in ["eio","crash_before_sync","crash_after_sync"] {for index in [1,2] {
            let fixture=Fixture::new();
            let mut owner=if kind=="retry" {
                fixture.from_inner(create(&fixture.0.join("broker"),crate::retry_collection::tests::original(),true).unwrap())
            }else{
                let mut owner=fixture.create();owner.transaction(0,reserve).unwrap();owner.transaction(1,issue).unwrap();
                owner.transaction(2,|state| {
                    let op=state.operations.get_mut("operation-a").unwrap();let receipt=collection_receipt(b"end",b"");
                    let mut t2=self::fixture("t2");t2["receipt_digest"]=json!(record_digest("receipt",receipt.value())?);
                    let t2=Record::from_value(t2,"t2")?;op.attempts[0].receipt=Some(receipt.clone());
                    op.attempts[0].settlement=Some(t2.clone());op.settlement=Some(t2);state.sequence=12;
                    let original=op.plan().value()["owner"].clone();
                    crate::output_collection::record(state,&original,&json!("attempt-a"),
                        &json!({"cursor":0,"next_cursor":1,"stdout_hex":hex(b"end"),"stderr_hex":"","eof":false}),
                        receipt.value(),&crate::retry_collection::tests::floor())
                }).unwrap();owner
            };
            let before=owner.snapshot().unwrap();let original=before.operations["operation-a"].plan().value()["owner"].clone();
            assert!(crate::output_collection::retirement(&before,&original).unwrap().is_none());
            let mut expected=before.clone();collection_fault_transition(&mut expected,kind).unwrap();expected.revision+=1;
            drop(owner);let directory=if target=="floor"{fixture.0.clone()}else{fixture.0.join("broker")};
            let status=fixture.child().env("CLIMAX_COLLECTION_FAULT_KIND",kind).env("LD_PRELOAD",&library)
                .env("CLIMAX_IO_MODE",mode).env("CLIMAX_SYNC_INDEX",index.to_string()).env("CLIMAX_SYNC_TARGET",target)
                .env("CLIMAX_FAULT_DIRECTORY",&directory).env("CLIMAX_FAULT_ARM",directory.join("fault-arm")).status().unwrap();
            assert_eq!(status.code(),Some(if mode=="eio"{0}else{87}),"{kind}/{target}/{mode}/{index}");
            assert!(directory.join("fault-hit").exists());fixture.cleanup_fault_files();
            owner=fixture.open();let recovered=owner.snapshot().unwrap();
            assert!(recovered==before || recovered==expected,"only the exact pre/post publication may recover");
            assert_eq!(owner.floor().unwrap(),read_floor(&fixture.0));
            if recovered==before {assert!(crate::output_collection::retirement(&recovered,&original).unwrap().is_none());}
            owner.transaction(recovered.revision(),|s|collection_fault_transition(s,kind)).unwrap();
            assert_eq!(owner.snapshot().unwrap(),expected);
            let op=&expected.operations["operation-a"];
            assert_eq!(op.t0(),before.operations["operation-a"].t0());
            assert_eq!(op.attempts[0].permit(),before.operations["operation-a"].attempts[0].permit());
            assert_eq!(crate::output_collection::retirement(&expected,&original).unwrap().is_some(),kind=="eof");
            println!("BROKER_COLLECTION_SYNC_FAULT kind={kind} target={target} mode={mode} index={index} original_preserved=true");
        }}
    }}
}

#[test]
fn checkpoint_capacity_preallocation_preserves_originals_and_bounds_repeated_rotation() {
    use std::time::Instant;
    for target in [256*1024,8*1024*1024,15*1024*1024] {
        let fixture=Fixture::new();
        let empty=codec::encode(&genesis()).unwrap().len();
        let sample=MemoryStore::new(genesis().broker,vec![profile_claim(0)],true).unwrap().snapshot().unwrap();
        let unit=codec::encode(&sample).unwrap().len()-empty+1;
        let mut initial=MemoryStore::new(genesis().broker,(0..(target-empty)/unit).map(profile_claim).collect(),true)
            .unwrap().snapshot().unwrap();
        reserve(&mut initial).unwrap();issue(&mut initial).unwrap();initial.validate().unwrap();
        let image=codec::encode(&initial).unwrap().len();assert!(image<codec::MAX_IMAGE);
        let mut inner=create(&fixture.0.join("broker"),initial.clone(),true).unwrap();
        let floor=inner.floor().unwrap();let started=Instant::now();
        let report=inner.prepare_checkpoint_capacity().unwrap();let provision_ms=started.elapsed().as_secs_f64()*1000.;
        assert_eq!(inner.snapshot().unwrap(),initial);assert_eq!(inner.floor().unwrap(),floor);
        assert_eq!(check_schema(&inner.conn),Ok(3));
        assert_eq!(inner.prepare_checkpoint_capacity().unwrap(),report,"already funded candidate is unchanged");
        let mut owner=fixture.from_inner(inner);let before=fs::metadata(fixture.0.join("broker/broker.sqlite3")).unwrap().len();
        let started=Instant::now();
        for _ in 0..70 {let revision=owner.snapshot().unwrap().revision();owner.transaction(revision,policy).unwrap();}
        let final_state=owner.snapshot().unwrap();assert_eq!(final_state.operations,initial.operations);
        assert_eq!(final_state.claims,initial.claims);
        let elapsed_ms=started.elapsed().as_secs_f64()*1000.;
        assert_eq!(fs::metadata(fixture.0.join("broker/broker.sqlite3")).unwrap().len(),before);
        let wal=fixture.0.join("broker/broker.sqlite3-wal");
        assert!(fs::metadata(wal).is_ok_and(|m|m.len()==0));
        drop(owner);let conn=fixture.sql();
        assert_eq!(conn.query_row("PRAGMA integrity_check",[],|r|r.get::<_,String>(0)).unwrap(),"ok");drop(conn);
        let reopened=fixture.open();assert_eq!(reopened.snapshot().unwrap(),final_state);drop(reopened);
        println!("CHECKPOINT_CAPACITY_POOL {}",json!({"image_bytes":image,"provision_ms":provision_ms,
            "write_count":70,"write_elapsed_ms":elapsed_ms,"database_bytes_unchanged":before,"report":report,
            "original_T0_T1_consumption_preserved":true,"installed_store":false}));
    }
}

#[test]
fn checkpoint_capacity_child() {
    let Some(root)=std::env::var_os("CLIMAX_POOL_CHILD") else{return;};let root=PathBuf::from(root);
    let floor=read_floor(&root);
    let mut store=SqliteStore::open_checkpoint_production_checked(&root.join("broker"),&genesis().broker,&floor,||Ok(())).unwrap();
    if let Some(arm)=std::env::var_os("CLIMAX_FAULT_ARM") {fs::write(arm,b"armed").unwrap();}
    let result=store.prepare_checkpoint_capacity();
    if std::env::var("CLIMAX_IO_MODE").as_deref()==Ok("eio") {assert!(result.is_err());assert!(store.snapshot().is_err());}
    else {result.unwrap();}
}
#[test]
fn checkpoint_capacity_interruptions_preserve_exact_native_floor_and_all_originals() {
    let stages=["capacity_pool_before_fill","capacity_pool_after_table","capacity_pool_after_first_chunk",
        "capacity_pool_after_drop","capacity_pool_after_commit","capacity_pool_after_checkpoint",
        "capacity_pool_after_fallocate","capacity_pool_after_directory"];
    let library=std::env::var_os("CLIMAX_FAULT_LIBRARY").unwrap();
    let cases=stages.iter().flat_map(|stage|["exit","SIGKILL"].map(|mode|(*stage,mode,0)))
        .chain([("sync","eio",1),("sync","eio",2)]);
    for (stage,mode,index) in cases {
        let fixture=Fixture::new();let mut owner=fixture.create();
        owner.transaction(0,reserve).unwrap();owner.transaction(1,issue).unwrap();
        let original=owner.snapshot().unwrap();let floor=owner.floor().unwrap();
        let floor_bytes=fs::read(fixture.0.join("broker-floor.json")).unwrap();drop(owner);
        let mut command=Command::new(std::env::current_exe().unwrap());
        command.args(["--exact","sqlite::checkpoint::tests::checkpoint_capacity_child","--nocapture"])
            .env("CLIMAX_POOL_CHILD",&fixture.0);
        if mode=="eio" {
            let directory=fixture.0.join("broker");
            command.env("LD_PRELOAD",&library).env("CLIMAX_IO_MODE","eio")
                .env("CLIMAX_SYNC_INDEX",index.to_string()).env("CLIMAX_SYNC_TARGET","database")
                .env("CLIMAX_FAULT_DIRECTORY",&directory).env("CLIMAX_FAULT_ARM",directory.join("fault-arm"));
        }else {command.env("CLIMAX_SQLITE_CRASH",stage).env("CLIMAX_SQLITE_FAILURE",mode);}
        let status=command.status().unwrap();
        if mode=="SIGKILL" {use std::os::unix::process::ExitStatusExt;assert_eq!(status.signal(),Some(9));}
        else {assert_eq!(status.code(),Some(if mode=="eio"{0}else{86}));}
        if mode=="eio" {assert!(fixture.0.join("broker/fault-hit").exists());}
        fixture.cleanup_fault_files();
        assert_eq!(fs::read(fixture.0.join("broker-floor.json")).unwrap(),floor_bytes);
        let owner=fixture.open();assert_eq!(owner.snapshot().unwrap(),original);assert_eq!(owner.floor().unwrap(),floor);drop(owner);
        let mut store=SqliteStore::open_checkpoint_production_checked(&fixture.0.join("broker"),&genesis().broker,&floor,||Ok(())).unwrap();
        store.prepare_checkpoint_capacity().unwrap();
        assert_eq!(store.snapshot().unwrap(),original);assert_eq!(store.floor().unwrap(),floor);
        assert_eq!(fs::read(fixture.0.join("broker-floor.json")).unwrap(),floor_bytes);
        println!("CHECKPOINT_CAPACITY_RECOVERY stage={stage} mode={mode} index={index} original_floor_unchanged=true");
    }
}


#[test]
fn capacity_startup_legacy_checkpoint_is_noop_for_checkpoint_format() {
    assert!(!rustix::process::geteuid().is_root());
    let fixture=Fixture::new();let mut owner=fixture.create();
    let state=owner.snapshot().unwrap();let floor=fs::read(fixture.0.join("broker-floor.json")).unwrap();
    #[cfg(feature="test-observation")] let observations=owner.observations();
    owner.checkpoint_legacy_before_capacity_settlement().unwrap();
    #[cfg(feature="test-observation")] assert_eq!(owner.observations(),observations);
    assert_eq!(owner.snapshot().unwrap(),state);assert_eq!(fs::read(fixture.0.join("broker-floor.json")).unwrap(),floor);
}

#[test]
fn retained_diagnostic_preserves_observed_output_without_old_execution_records() {
    let fixture=Fixture::new();
    let mut store=fixture.create();
    store.transaction(0,reserve).unwrap();
    store.transaction(1,issue).unwrap();
    let mut receipt=collection_receipt(b"partial",b"").value().clone();
    receipt["facts"]["exit"]=json!("unknown");
    receipt["facts"]["output"]=json!("unknown");
    let receipt=Record::from_value(receipt,"receipt").unwrap();
    store.transaction(2,|state| {
        let op=state.operations.get_mut("operation-a").unwrap();
        op.attempts[0].receipt=Some(receipt.clone());
        Ok(())
    }).unwrap();
    let initial=store.snapshot().unwrap();
    let op=&initial.operations()["operation-a"];
    let owner=&op.plan().value()["owner"];
    let retry=&op.plan().value()["retry"];
    let output=json!({"cursor":0,"next_cursor":1,"stdout_hex":hex(b"partial"),"stderr_hex":"","eof":false});
    let mut forged=output.clone();
    forged["stdout_hex"]=json!(hex(b"changed"));
    assert!(crate::execution_diagnostic::project(op,vec![forged]).is_err());
    let projection=crate::execution_diagnostic::project(op,vec![output.clone()]).unwrap();
    assert_eq!(projection["outcome"],"outcome_unknown");
    assert_eq!(projection["terminal"],false);
    let mut native_subject=projection.clone();
    native_subject["initiator"]=json!({"schema":"climax.native-subject/1",
        "authority_id":"a".repeat(32),"principal_id":"b".repeat(32)});
    crate::execution_diagnostic::check(&native_subject).unwrap();
    native_subject["initiator"]["principal_id"]=json!("invalid");
    assert!(crate::execution_diagnostic::check(&native_subject).is_err());
    for field in ["plan","t0","t1","receipt","consumption","request","authorization"] {
        assert!(projection.get(field).is_none(),"{field}");
    }
    Durable::create_admission_generation(&fixture.0,initial.broker()).unwrap();
    store.start_admission_generation(initial.broker()).unwrap();
    store.update_retained_results(|state| {
        state.diagnostics.insert("operation-a".into(),projection.clone());
        Ok(())
    }).unwrap();
    let staged=store.snapshot().unwrap();
    assert_eq!(staged.diagnostic(owner),Some(&projection));
    assert!(staged.operation(owner).is_ok());
    drop(store);
    let mut store=fixture.open();
    store.start_admission_generation(initial.broker()).unwrap();
    let reopened=store.snapshot().unwrap();
    assert_eq!(reopened,staged);
    // Simulate restart during retirement. The broker still has an operation,
    // but its physical history need no longer be present. Reads must use the
    // durable handoff and preserve the unknown outcome and incomplete output.
    let query=json!({"owner":owner,"action":"collect","cursor":0});
    let handoff=reopened.control_diagnostic(&query).unwrap();
    assert_eq!(handoff,&projection);
    let partial=crate::execution_diagnostic::response(handoff,&query).unwrap();
    assert_eq!(partial["output"],output);
    assert_eq!(partial["terminal"],false);
    assert_eq!(partial["owner"],*owner);
    assert_eq!(store.snapshot().unwrap(),staged);
    store.discard_closed_result(owner,&json!({})).unwrap();
    let selected=store.snapshot().unwrap();
    assert!(selected.operation(owner).is_err());
    assert!(selected.claims().is_empty());
    let slot = climax_contracts::migration::slot(retry).unwrap();
    let digest = climax_contracts::canonical::raw_digest(op.plan().request().original_bytes());
    assert_eq!(selected.diagnostic_retry(&slot, &digest).unwrap(), Some(&projection));
    assert_eq!(selected.diagnostic_retry(&slot, &"0".repeat(64)), Err("retry_conflict"));
    let collected=crate::execution_diagnostic::response(selected.control_diagnostic(&query).unwrap(),&query).unwrap();
    assert_eq!(collected,partial);
    assert_eq!(collected["output"],output);
    let unseen=crate::execution_diagnostic::response(selected.diagnostic(owner).unwrap(),
        &json!({"owner":owner,"action":"collect","cursor":1})).unwrap();
    assert!(unseen["output"].is_null(),"unknown cannot invent EOF");
    drop(store);
    assert_eq!(fixture.open().snapshot().unwrap(),selected);
}
