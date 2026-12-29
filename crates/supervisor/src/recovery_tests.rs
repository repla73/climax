//! Synthetic journal inputs only; real durable fence/reopen and settlement rules.
use crate::{
    model::{SyntheticContext, key},
    storage::ReceiptStore,
    supervisor::Supervisor,
};
use climax_contracts::{
    canonical::{canonical, hex, raw_digest},
    wire::{digest, record},
};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

struct Fixture {
    root: PathBuf,
    p: Value,
    t0: Value,
    permit: Value,
    ctx: SyntheticContext,
}
impl Fixture {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "cancel-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let c: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/climax/v2/corpus.json"
        ))
        .unwrap();
        let mut p = c["fixtures"]["plan"].clone();
        p["invocation"]["cwd"]["path"] = json!(root);
        p["invocation_digest"] = json!(digest("invocation", &p["invocation"]).unwrap());
        p["bounds"]["native_privilege"] = json!("host_user");
        p["bounds"]["trust"] = json!("trusted_host");
        p["bounds"]["limits"]["memory_bytes"] = json!(67108864);
        let mut t0 = c["fixtures"]["t0"].clone();
        let mut permit = c["fixtures"]["t1"].clone();
        for v in [&mut t0, &mut permit] {
            v["plan_digest"] = json!(digest("plan", &p).unwrap());
            v["invocation_digest"] = p["invocation_digest"].clone();
        }
        let ctx=SyntheticContext::decode_online(&canonical(&json!({"schema":"climax.supervisor-online-context/1",
            "writer":p["components"]["supervisor"],"peer":p["components"]["broker"],"identity":p["identity"],
            "root":root,"run_as":p["bounds"]["run_as"],"profile_digest":p["bounds"]["profile_digest"]})).unwrap()).unwrap();
        Self {
            root,
            p,
            t0,
            permit,
            ctx,
        }
    }
    fn store(&self) -> ReceiptStore {
        let mut store =
            ReceiptStore::create(&self.root.join("receipts"), self.ctx.clone()).unwrap();
        store
            .append(
                json!({"kind":"prepare","plan_hex":hex(&canonical(&self.p).unwrap()),
            "t0_hex":hex(&canonical(&self.t0).unwrap()),"attempt_id":"attempt-a"}),
            )
            .unwrap();
        store
    }
    fn fence(&self) -> Value {
        json!({"schema":"climax.local-fence-request/2","sender":self.ctx.peer(),"recipient":self.ctx.writer(),
        "kind":"prestart","plan_hex":hex(&canonical(&self.p).unwrap()),"t0_hex":hex(&canonical(&self.t0).unwrap()),
        "permit_hex":hex(&canonical(&self.permit).unwrap()),"attempt_id":"attempt-a","disposition":"cancelled_before_start",
        "reason_digest":raw_digest(b"cancel"),"query_contract":null,"absent_predicate":null})
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn idle_retention_skips_admission_until_expiry_and_rechecks_after_refusal() {
    let f = Fixture::new();
    let mut store = f.store();
    store.append(json!({"kind":"m06_fence","fence_request":f.fence(),"now_ms":1500})).unwrap();
    store.compact_history(std::slice::from_ref(&f.p["owner"]), 1500, false).unwrap();
    let floor = store.floor();
    let expires = f.permit["expires_ms"].as_i64().unwrap();
    let mut s = Supervisor::new(store, None).unwrap();
    for _ in 0..50 {
        s.maintain_retention(expires - 1, || panic!("idle admission")).unwrap();
    }
    s.maintain_retention(expires, || Ok(None)).unwrap();
    assert_eq!(s.store().floor(), floor);
    assert_eq!(s.maintain_retention(expires, || Err("activation_resume_required".into())),
               Err("activation_resume_required".into()));
    assert_eq!(s.store().floor(), floor);
    s.maintain_retention(expires, || Ok(Some(false))).unwrap();
    assert_eq!(s.store().floor().sequence, floor.sequence + 1);
    assert_eq!(s.store().state().retired_expiry_ms, expires);
    s.maintain_retention(expires, || panic!("repeated admission")).unwrap();
}

#[test]
fn retained_checkpoint_keeps_another_admitted_attempt_and_requires_the_new_floor() {
    let f=Fixture::new();
    let mut store=f.store();
    store.append(json!({"kind":"m06_fence","fence_request":f.fence(),"now_ms":1500})).unwrap();
    let mut active_plan=f.p.clone();active_plan["owner"]["operation_id"]=json!("still-admitted");
    active_plan["operation_id"]=json!("still-admitted");
    let mut active_t0=f.t0.clone();
    active_t0["owner"]=active_plan["owner"].clone();
    active_t0["plan_digest"]=json!(digest("plan",&active_plan).unwrap());
    store.append(json!({"kind":"prepare","plan_hex":hex(&canonical(&active_plan).unwrap()),
        "t0_hex":hex(&canonical(&active_t0).unwrap()),"attempt_id":"active-attempt"})).unwrap();
    let active=key(&active_plan["owner"],"active-attempt").unwrap();
    let before=store.floor();
    store.compact_history(std::slice::from_ref(&f.p["owner"]),1500,false).unwrap();
    let after=store.floor();
    assert_eq!(after.sequence,before.sequence+1);
    assert_eq!(store.state().attempt(&active).unwrap().state,"prepared");
    assert!(store.state().attempt(&key(&f.p["owner"],"attempt-a").unwrap()).is_err());
    assert_eq!(store.retained_sql_rows().unwrap(),4,"old prefix before floor acknowledgement");
    drop(store);
    let path=f.root.join("receipts");
    let mut recovered=ReceiptStore::open(&path,f.ctx.clone(),&before).unwrap();
    assert_eq!(recovered.floor(),after);
    assert_eq!(recovered.state().attempt(&active).unwrap().state,"prepared");
    assert!(recovered.acknowledge_retention_fixture(f.root.join("floor.json"),&before).is_err());
    recovered.acknowledge_retention_fixture(f.root.join("floor.json"),&after).unwrap();
    assert_eq!(recovered.retained_sql_rows().unwrap(),1);
    assert!(recovered.state().retired_nonces.contains_key(&raw_digest(f.permit["nonce"].as_str().unwrap().as_bytes())));
    let expires=f.permit["expires_ms"].as_i64().unwrap();
    recovered.compact_history(&[],expires,false).unwrap();
    let after=recovered.floor();
    assert!(recovered.state().retired_nonces.is_empty());
    assert_eq!(recovered.state().retired_expiry_ms,expires);
    assert_eq!(recovered.retained_sql_rows().unwrap(),1);
    assert_eq!(fs::metadata(path.join("physical.sqlite3-wal")).unwrap().len(),0);
    drop(recovered);
    let recovered=ReceiptStore::open(&path,f.ctx.clone(),&after).unwrap();
    assert_eq!(recovered.state().attempt(&active).unwrap().state,"prepared");
    assert_eq!(recovered.retained_sql_rows().unwrap(),1);
    drop(recovered);
    assert!(ReceiptStore::inspect(&path,&f.ctx,&before).is_err(),"an older protected floor is stale");
}

#[test]
fn receiptless_retirement_reopens_original_fence_and_blocks_reprepare() {
    let f = Fixture::new();
    let mut supervisor = Supervisor::new(f.store(), None).unwrap();
    let owner = &f.p["owner"];
    let pristine = supervisor.store().floor();
    assert!(supervisor.retire_completed(owner, 1500, true).is_err());
    assert_eq!(supervisor.store().floor(), pristine);
    let mut request = f.fence();
    request["permit_hex"] = Value::Null;
    let proof = supervisor.fence(&request).unwrap();
    let before = supervisor.store().floor();
    assert_eq!(supervisor.retire_completed(owner, 1500, false).unwrap_err(),"retention_active");
    assert_eq!(supervisor.store().floor(), before);
    supervisor.retire_completed(owner, 1500, true).unwrap();
    let after = supervisor.store().floor();
    assert_eq!(after.sequence, before.sequence + 1);
    assert!(supervisor.store().state().attempts.is_empty());
    supervisor.retire_completed(owner, 1600, true).unwrap();
    assert_eq!(supervisor.store().floor(), after);
    drop(supervisor);
    let reader = rusqlite::Connection::open_with_flags(f.root.join("receipts/physical.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(reader.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0)).unwrap(),2);
    drop(reader);
    let path = f.root.join("receipts");
    let old: Vec<_> = crate::model::READER_CAPABILITIES.iter().copied()
        .filter(|cap| *cap != "supervisor.fenced-retirement/2").collect();
    let unchanged = domain_fingerprint(&f.root);
    assert_eq!(ReceiptStore::inspect_for_reader(&path, &f.ctx, &after, &old).err().unwrap(),"incompatible_reader");
    assert_eq!(domain_fingerprint(&f.root), unchanged);
    let mut reopened = ReceiptStore::open(&path, f.ctx.clone(), &before).unwrap();
    assert_eq!(reopened.floor(), after);
    reopened.acknowledge_retention_fixture(f.root.join("floor.json"), &after).unwrap();
    assert_eq!(reopened.retained_sql_rows().unwrap(), 1);
    drop(reopened);
    let mut reopened = ReceiptStore::open(&path, f.ctx.clone(), &after).unwrap();
    assert!(reopened.append(json!({"kind":"prepare","plan_hex":request["plan_hex"],
        "t0_hex":request["t0_hex"],"attempt_id":"fresh-attempt"})).is_err());
    assert_eq!(reopened.floor(), after);
    let mut supervisor = Supervisor::new(reopened, None).unwrap();
    request["kind"] = json!("inspect_prestart");
    assert_eq!(supervisor.fence(&request).unwrap(), proof);
}

#[test]
fn historical_prestart_lookup_cannot_create_or_rebind_a_fence() {
    let f = Fixture::new();
    let mut supervisor = Supervisor::new(f.store(), None).unwrap();
    let mut q = f.fence();
    q["permit_hex"] = Value::Null;
    q["attempt_id"] = json!("revoked-before-t1");
    q["kind"] = json!("inspect_prestart");
    let before = supervisor.store().floor();
    assert_eq!(supervisor.fence(&q).unwrap_err(), "history_unavailable");
    assert_eq!(supervisor.store().floor(), before);
    q["kind"] = json!("prestart");
    let original = supervisor.fence(&q).unwrap();
    let after = supervisor.store().floor();
    q["kind"] = json!("inspect_prestart");
    assert_eq!(supervisor.fence(&q).unwrap(), original);
    q["attempt_id"] = json!("unrelated");
    assert_eq!(supervisor.fence(&q).unwrap_err(), "binding_mismatch");
    assert_eq!(supervisor.store().floor(), after);
}

#[test]
fn later_cancel_recovers_original_preparation_failure_after_reopen() {
    let f = Fixture::new();
    let mut supervisor = Supervisor::new(f.store(), None).unwrap();
    let mut q = f.fence();
    q["permit_hex"] = Value::Null;
    q["disposition"] = json!("preparation_failed");
    let original = supervisor.fence(&q).unwrap();
    let floor = supervisor.store().floor();
    drop(supervisor);
    let store = ReceiptStore::open(&f.root.join("receipts"), f.ctx.clone(), &floor).unwrap();
    let mut reopened = Supervisor::new(store, None).unwrap();
    q["disposition"] = json!("cancelled_before_start");
    q["reason_digest"] = json!(raw_digest(b"later cancellation"));
    assert_eq!(reopened.fence(&q).unwrap(), original);
    q["attempt_id"] = json!("other-attempt");
    assert!(reopened.fence(&q).is_err());
    assert_eq!(reopened.store().floor(), floor);
}

#[test]
fn issued_unconsumed_cancel_has_durable_terminal_proof() {
    let f = Fixture::new();
    let mut store = f.store();
    let k = key(&f.p["owner"], "attempt-a").unwrap();
    // p136 had already persisted cancellation without consumption or receipt.
    store.append(json!({"kind":"cancel","key":k})).unwrap();
    let mut s = Supervisor::new(store, None).unwrap();
    let q = f.fence();
    let proof = s.fence(&q).unwrap();
    let k = key(&f.p["owner"], "attempt-a").unwrap();
    let a = s.store().state().attempts[&k].clone();
    assert!(a.consumption.is_none() && a.permit.is_none());
    assert_eq!(a.state, "destroyed");
    let receipt = a.receipt.as_ref().expect("positive cancellation receipt");
    assert_eq!(
        receipt.value()["facts"]["absence_proof"],
        raw_digest(&canonical(&proof).unwrap())
    );
    let mut t2: Value = serde_json::from_str::<Value>(include_str!(
        "../../../tests/conformance/climax/v2/corpus.json"
    ))
    .unwrap()["fixtures"]["t2"]
        .clone();
    t2["plan_digest"] = f.t0["plan_digest"].clone();
    t2["invocation_digest"] = f.t0["invocation_digest"].clone();
    t2["facts"] = receipt.value()["facts"].clone();
    t2["receipt_digest"] = json!(digest("receipt", receipt.value()).unwrap());
    t2["outcome"] = json!("cancelled_not_started");
    assert_eq!(
        climax_broker::decisions::settle_decision(
            &f.t0,
            Some(&f.permit),
            None,
            Some(receipt.value()),
            &t2,
            &f.p,
            None
        )
        .unwrap(),
        "cancelled_not_started"
    );
    for variant in [
        "legacy",
        "output",
        "no_proof",
        "unknown_cleanup",
        "owner",
        "attempt",
        "writer",
        "consumption",
    ] {
        let mut r = receipt.value().clone();
        match variant {
            "legacy" => r["schema"] = json!("climax.receipt/1"),
            "output" => r["stdout"]["retained_bytes"] = json!(1),
            "no_proof" => r["facts"]["absence_proof"] = Value::Null,
            "unknown_cleanup" => r["facts"]["cleanup"] = json!("unknown"),
            "owner" => r["owner"]["operation_id"] = json!("other"),
            "attempt" => r["attempt_id"] = json!("other"),
            "writer" => r["writer"]["store_uuid"] = json!("other"),
            "consumption" => r["consumption_digest"] = json!(raw_digest(b"invented")),
            _ => unreachable!(),
        }
        let mut settlement = t2.clone();
        settlement["facts"] = r["facts"].clone();
        settlement["receipt_digest"] = json!(digest("receipt", &r).unwrap());
        assert!(
            climax_broker::decisions::settle_decision(
                &f.t0,
                Some(&f.permit),
                None,
                Some(&r),
                &settlement,
                &f.p,
                None
            )
            .is_err(),
            "{variant}"
        );
    }
    let floor = s.store().floor();
    s.store().checkpoint().unwrap();
    drop(s);
    let mut reopened = Supervisor::new(
        ReceiptStore::open(&f.root.join("receipts"), f.ctx.clone(), &floor).unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(
        reopened.fence(&q).unwrap(),
        proof,
        "lost acknowledgement recovers original proof"
    );
    assert_eq!(reopened.store().state().attempts[&k].receipt, a.receipt);
    let mut copy = reopened.store().state().clone();
    assert_eq!(
        copy.apply(
            copy.sequence + 1,
            &json!({"kind":"consume","key":k,"permit_hex":q["permit_hex"],"now_ms":1000}),
            &f.ctx
        )
        .unwrap_err(),
        "invalid_transition"
    );
    assert_eq!(copy.apply(copy.sequence+1,&json!({"kind":"prepare","plan_hex":q["plan_hex"],"t0_hex":q["t0_hex"],"attempt_id":"replacement"}),&f.ctx).unwrap_err(),"invalid_transition");
    assert_eq!(
        a.batch(0).unwrap(),
        json!({"cursor":0,"next_cursor":0,"stdout_hex":"","stderr_hex":"","eof":true})
    );
}

#[test]
fn cancellation_fence_rejects_mismatch_or_any_possible_execution() {
    for variant in [
        "wrong_permit",
        "missing_attempt",
        "consumption",
        "native",
        "output",
        "receipt",
    ] {
        let f = Fixture::new();
        let store = f.store();
        let mut state = store.state().clone();
        let mut q = f.fence();
        let k = key(&f.p["owner"], "attempt-a").unwrap();
        let a = std::sync::Arc::make_mut(state.attempts.get_mut(&k).unwrap());
        match variant {
            "wrong_permit" => {
                let mut p = f.permit.clone();
                p["attempt_id"] = json!("other");
                q["permit_hex"] = json!(hex(&canonical(&p).unwrap()));
            }
            "missing_attempt" => q["attempt_id"] = json!("other"),
            "consumption" => a.permit = Some(record(f.permit.clone(), "t1").unwrap()),
            "native" => a.native = Some(json!([])),
            "output" => a.stdout.push(1),
            "receipt" => {
                a.receipt = Some(
                    record(
                        serde_json::from_str::<Value>(include_str!(
                            "../../../tests/conformance/climax/v2/corpus.json"
                        ))
                        .unwrap()["fixtures"]["receipt"]
                            .clone(),
                        "receipt",
                    )
                    .unwrap(),
                )
            }
            _ => unreachable!(),
        }
        assert!(
            state
                .apply(
                    state.sequence + 1,
                    &json!({"kind":"m06_fence","fence_request":q,"now_ms":1000}),
                    &f.ctx
                )
                .is_err(),
            "{variant}"
        );
    }
}

#[cfg(target_os = "linux")]
fn domain_fingerprint(root: &std::path::Path) -> std::collections::BTreeMap<String, Value> {
    use std::os::unix::fs::MetadataExt;
    fn visit(root: &std::path::Path, path: &std::path::Path, out: &mut std::collections::BTreeMap<String, Value>) {
        for entry in fs::read_dir(path).unwrap() {
            let p = entry.unwrap().path();
            let m = fs::symlink_metadata(&p).unwrap();
            if m.is_dir() { visit(root, &p, out); }
            else {
                out.insert(p.strip_prefix(root).unwrap().to_str().unwrap().into(), json!({
                    "dev":m.dev(),"ino":m.ino(),"mode":m.mode(),"links":m.nlink(),
                    "uid":m.uid(),"gid":m.gid(),"modified":[m.mtime(),m.mtime_nsec()],
                    "changed":[m.ctime(),m.ctime_nsec()],"bytes":hex(&fs::read(&p).unwrap())}));
            }
        }
    }
    let mut out = std::collections::BTreeMap::new(); visit(root, root, &mut out); out
}

#[test]
#[cfg(target_os = "linux")]
fn issued_cancel_inspection_rejects_legacy_semantics_without_poisoning() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let store = f.store();
    let mut s = Supervisor::new(store, None).unwrap();
    let q = f.fence();
    let proof = s.fence(&q).unwrap();
    let floor = s.store().floor();
    drop(s);
    let fp = f.root.join("independent-floor.json");
    fs::write(&fp, canonical(&floor.value()).unwrap()).unwrap();
    fs::set_permissions(&fp, fs::Permissions::from_mode(0o600)).unwrap();
    let before = domain_fingerprint(&f.root);
    let path = f.root.join("receipts");
    let old_reader = ["supervisor.physical-journal/1", "supervisor.native-execution/2"];
    // Same SQL/FORMAT and coarse version, but the issued-T1 fence is a newer
    // semantic capability. The former open+replay probe quarantined this case.
    assert_eq!(ReceiptStore::inspect_for_reader(&path, &f.ctx, &floor, &old_reader).err().unwrap(),
        "incompatible_reader");
    assert_eq!(domain_fingerprint(&f.root), before);
    assert!(!path.join("QUARANTINE").exists());
    let inspected = ReceiptStore::inspect(&path, &f.ctx, &floor).unwrap();
    assert_eq!(inspected.floor(), floor);
    assert!(inspected.report()["required_capabilities"].as_array().unwrap()
        .contains(&json!("supervisor.issued-cancel/1")));
    inspected.check().unwrap(); drop(inspected);
    assert_eq!(domain_fingerprint(&f.root), before);
    let mut reopened = Supervisor::new(ReceiptStore::open(&path, f.ctx.clone(), &floor).unwrap(), None).unwrap();
    assert_eq!(reopened.fence(&q).unwrap(), proof);
}

#[test]
#[cfg(target_os = "linux")]
fn active_owner_inspection_is_inconclusive_without_wal_or_quarantine_changes() {
    let f = Fixture::new();
    let store = f.store();
    let floor = store.floor();
    let before = domain_fingerprint(&f.root);
    assert_eq!(ReceiptStore::inspect(&f.root.join("receipts"), &f.ctx, &floor).err().unwrap(),
        "snapshot_inconclusive");
    assert_eq!(domain_fingerprint(&f.root), before);
    drop(store);
    let inspected = ReceiptStore::inspect(&f.root.join("receipts"), &f.ctx, &floor).unwrap();
    assert_eq!(inspected.floor(), floor);
}

#[test]
#[cfg(target_os = "linux")]
fn future_schema_writer_guard_fails_before_native_connection_or_quarantine() {
    let f = Fixture::new();
    let store = f.store(); let floor = store.floor(); drop(store);
    let path = f.root.join("receipts");
    let c = rusqlite::Connection::open(path.join("physical.sqlite3")).unwrap();
    c.execute_batch("PRAGMA user_version=2;").unwrap(); drop(c);
    let before = domain_fingerprint(&f.root);
    assert_eq!(ReceiptStore::inspect(&path, &f.ctx, &floor).err().unwrap(), "incompatible_reader");
    assert_eq!(ReceiptStore::open(&path, f.ctx.clone(), &floor).err().unwrap(), "incompatible_reader");
    assert_eq!(domain_fingerprint(&f.root), before);
    assert!(!path.join("QUARANTINE").exists());
}

#[test]
#[cfg(target_os = "linux")]
fn corrupt_and_prequarantined_inspection_is_read_only_but_owner_remains_stopped() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let store = f.store(); let floor = store.floor(); drop(store);
    let path = f.root.join("receipts");
    let c = rusqlite::Connection::open(path.join("physical.sqlite3")).unwrap();
    c.execute("UPDATE journal SET digest=?1 WHERE sequence=1", ["0".repeat(64)]).unwrap(); drop(c);
    let before = domain_fingerprint(&f.root);
    assert_eq!(ReceiptStore::inspect(&path, &f.ctx, &floor).err().unwrap(), "quarantined_history");
    assert_eq!(domain_fingerprint(&f.root), before);
    // Only an explicit original writer open records a durable corruption stop.
    assert_eq!(ReceiptStore::open(&path, f.ctx.clone(), &floor).err().unwrap(), "quarantined_history");
    assert!(path.join("QUARANTINE").exists());
    fs::set_permissions(path.join("QUARANTINE"), fs::Permissions::from_mode(0o600)).unwrap();
    let quarantined = domain_fingerprint(&f.root);
    assert_eq!(ReceiptStore::inspect(&path, &f.ctx, &floor).err().unwrap(), "quarantined");
    assert_eq!(domain_fingerprint(&f.root), quarantined);
}

#[test]
#[cfg(target_os = "linux")]
fn changed_activation_callback_stops_before_writable_open() {
    let f = Fixture::new();
    let store = f.store(); let floor = store.floor(); drop(store);
    let before = domain_fingerprint(&f.root);
    assert_eq!(ReceiptStore::open_checked(&f.root.join("receipts"), f.ctx.clone(), &floor,
        || Err("runtime_binding_changed".into())).err().unwrap(), "runtime_binding_changed");
    assert_eq!(domain_fingerprint(&f.root), before);
}

#[test]
#[cfg(target_os = "linux")]
fn replaced_lock_is_inconclusive_and_cannot_be_promoted_to_writer() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let store = f.store(); let floor = store.floor(); drop(store);
    let path = f.root.join("receipts");
    let inspected = ReceiptStore::inspect(&path, &f.ctx, &floor).unwrap();
    // An out-of-protocol same-owner actor is modeled explicitly; the snapshot
    // refuses to certify the changed source, and never repairs its lock path.
    let lock = path.join("writer.lock");
    fs::rename(&lock, f.root.join("retained-original-lock")).unwrap();
    fs::write(&lock, b"").unwrap(); fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    let changed = domain_fingerprint(&f.root);
    assert_eq!(inspected.check().unwrap_err(), "snapshot_inconclusive");
    drop(inspected);
    assert_eq!(domain_fingerprint(&f.root), changed);
    assert!(!path.join("QUARANTINE").exists());
}

#[test]
#[cfg(target_os = "linux")]
fn inspection_crash_child() {
    if std::env::var_os("CLIMAX_INSPECTION_CRASH_OUTPUT").is_none() {return;}
    let f = Fixture::new();
    let store = f.store();
    let mut supervisor = Supervisor::new(store, None).unwrap();
    supervisor.fence(&f.fence()).unwrap();
    panic!("the owned fixture must exit at the real commit-to-checkpoint boundary");
}

#[test]
#[cfg(target_os = "linux")]
fn inspection_reads_committed_wal_and_ignores_only_uncommitted_tail_in_private_copy() {
    use std::io::Write;
    let fixture = Fixture::new();
    let output = fixture.root.join("child.json");
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "recovery_tests::inspection_crash_child", "--nocapture"])
        .env("CLIMAX_INSPECTION_CRASH_OUTPUT", &output).status().unwrap();
    assert_eq!(status.code(), Some(86));
    let description: Value = serde_json::from_slice(&fs::read(&output).unwrap()).unwrap();
    let ctx = SyntheticContext::decode_online(&canonical(&description["context"]).unwrap()).unwrap();
    let floor = crate::storage::Floor::decode(&description["floor"]).unwrap();
    let root = PathBuf::from(ctx.root()); let path = root.join("receipts");
    let wal = path.join("physical.sqlite3-wal");
    assert!(fs::metadata(&wal).unwrap().len() > 32);
    let before = domain_fingerprint(&root);
    let inspected = ReceiptStore::inspect(&path, &ctx, &floor).unwrap();
    assert_eq!(inspected.floor(), floor);
    assert!(inspected.state().attempts.values().all(|a| a.receipt.is_some()));
    drop(inspected);
    assert_eq!(domain_fingerprint(&root), before);
    // An incomplete frame after the final commit is not a committed event. The
    // source WAL is copied byte-for-byte and SQLite handles only the copy.
    fs::OpenOptions::new().append(true).open(&wal).unwrap().write_all(b"incomplete-frame").unwrap();
    let with_tail = domain_fingerprint(&root);
    let inspected = ReceiptStore::inspect(&path, &ctx, &floor).unwrap();
    assert_eq!(inspected.floor(), floor); drop(inspected);
    assert_eq!(domain_fingerprint(&root), with_tail);
    fs::remove_dir_all(root).unwrap();
}


#[test]
#[cfg(target_os = "linux")]
fn descriptor_pressure_child() {
    let Ok(mode) = std::env::var("CLIMAX_INSPECTION_FD_MODE") else { return; };
    let free: usize = std::env::var("CLIMAX_INSPECTION_FD_FREE").unwrap().parse().unwrap();
    let fixture = Fixture::new();
    let output = fixture.root.join("child.json");
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "recovery_tests::inspection_crash_child", "--nocapture"])
        .env_remove("CLIMAX_INSPECTION_FD_MODE")
        .env("CLIMAX_INSPECTION_CRASH_OUTPUT", &output).status().unwrap();
    assert_eq!(status.code(), Some(86));
    let description: Value = serde_json::from_slice(&fs::read(&output).unwrap()).unwrap();
    let ctx = SyntheticContext::decode_online(&canonical(&description["context"]).unwrap()).unwrap();
    let floor = crate::storage::Floor::decode(&description["floor"]).unwrap();
    let root = PathBuf::from(ctx.root()); let path = root.join("receipts");
    assert!(fs::metadata(path.join("physical.sqlite3-wal")).unwrap().len() > 32);
    let before = domain_fingerprint(&root);
    rustix::process::setrlimit(rustix::process::Resource::Nofile,
        rustix::process::Rlimit { current: Some(64), maximum: Some(64) }).unwrap();
    let mut pressure = Vec::new();
    let mut exhaust = || {
        while let Ok(file) = fs::File::open("/dev/null") { pressure.push(file); }
        for _ in 0..free { pressure.pop(); }
    };
    let result = if mode == "postpromotion" {
        ReceiptStore::open_checked(&path, ctx.clone(), &floor, || { exhaust(); Ok(()) }).map(|_| ())
    } else {
        exhaust();
        if mode == "inspect" { ReceiptStore::inspect(&path, &ctx, &floor).map(|_| ()) }
        else { ReceiptStore::open(&path, ctx.clone(), &floor).map(|_| ()) }
    };
    drop(pressure);
    if let Err(error) = &result {
        assert!(["snapshot_inconclusive", "snapshot_resource_exhausted"].contains(&error.as_str()),
            "{mode}/{free}: unexpected error {error}");
        assert_eq!(climax_ipc::production::inspection_failure("supervisor", &Value::Null, error)["outcome"],
            "inconclusive");
    }
    assert!(!path.join("QUARANTINE").exists(), "{mode}/{free}: resource failure poisoned valid WAL");
    if mode == "inspect" || (mode == "prepromotion" && result.is_err()) { assert_eq!(domain_fingerprint(&root), before); }
    let replay = ReceiptStore::inspect(&path, &ctx, &floor).unwrap();
    assert_eq!(replay.floor(), floor); drop(replay);
    eprintln!("descriptor pressure {mode}/{free}: {result:?}; no quarantine; original floor replayable");
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[cfg(target_os = "linux")]
fn descriptor_exhaustion_before_and_after_lease_promotion_never_quarantines() {
    // Process-local limits must not affect the test runner or other tests.
    // Zero through six free descriptors cover lease, scratch/schema replay,
    // and the final writable SQLite open that caused both reported regressions.
    for mode in ["inspect", "prepromotion", "postpromotion"] {
        for free in 0..=6 {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "recovery_tests::descriptor_pressure_child", "--nocapture"])
                .env("CLIMAX_INSPECTION_FD_MODE", mode)
                .env("CLIMAX_INSPECTION_FD_FREE", free.to_string()).output().unwrap();
            assert!(output.status.success(), "{mode}/{free}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            eprintln!("{}", String::from_utf8_lossy(&output.stderr));
        }
    }
}


#[test]
fn separated_workload_fields_require_capability_before_schema_replay() {
    let requires = |event: Value| crate::model::event_capabilities(&event).unwrap()
        .iter().any(|c| c == "supervisor.separated-workload/2");
    for workload in [json!({"schema":"climax.workload-start/1"}), json!({"schema":"future/9"}), Value::Null] {
        assert!(requires(json!({"kind":"native","identity":{"workload":workload}})));
        assert!(requires(json!({"kind":"command_exit","workload":workload})));
    }
    assert!(!requires(json!({"kind":"native","identity":{}})));
    assert!(!requires(json!({"kind":"command_exit"})));
}


#[test]
fn receiptless_prestart_retirement_preserves_update_quiescence() {
    for disposition in ["preparation_failed", "cancelled_before_start"] {
        let f = Fixture::new();
        let mut s = Supervisor::new(f.store(), None).unwrap();
        assert!(s.update_quiescent(), "pristine prepared attempt is already safe");
        let mut q = f.fence();
        q["permit_hex"] = Value::Null;
        q["disposition"] = json!(disposition);
        let proof = s.fence(&q).unwrap();
        assert_eq!(proof["no_consumption"], true);
        assert_eq!(proof["dispatch_fenced"], true);
        assert_eq!(proof["cleanup"], "proven");
        assert_eq!(proof["residue"], "none");
        let k = key(&f.p["owner"], "attempt-a").unwrap();
        let a = &s.store().state().attempts[&k];
        assert_eq!(a.state, "destroyed");
        assert!(a.cancelled && !a.recovery_unknown && a.permit.is_none()
            && a.native.is_none() && a.consumption.is_none() && a.receipt.is_none());
        assert!(s.update_quiescent(), "safe original prestart retirement cannot strand update");
        let floor = s.store().floor();
        s.store().checkpoint().unwrap();
        drop(s);
        let reopened = Supervisor::new(
            ReceiptStore::open(&f.root.join("receipts"), f.ctx.clone(), &floor).unwrap(), None).unwrap();
        assert!(reopened.update_quiescent(), "replay must preserve the same physical proof");
        let mut state = reopened.store().state().clone();
        assert_eq!(state.apply(state.sequence + 1,
            &json!({"kind":"consume","key":k,"permit_hex":hex(&canonical(&f.permit).unwrap()),"now_ms":1000}),
            &f.ctx).unwrap_err(), "invalid_transition", "retirement never authorizes late execution");
    }
}

#[test]
fn capacity_guard_refuses_before_supervisor_journal_and_holds_through_wal_drain() {
    use std::cell::Cell;
    let f=Fixture::new();let mut store=f.store();let k=key(&f.p["owner"],"attempt-a").unwrap();
    let root=f.root.join("receipts");let floor=store.floor();
    let before=fs::read(root.join("physical.sqlite3")).unwrap();let calls=Cell::new(0);
    let cancel=json!({"kind":"cancel","key":k});
    assert_eq!(store.append_guarded(cancel.clone(),|pending| {
        let (state,event,bytes)=(pending.before,pending.event,pending.payload_bytes);
        calls.set(calls.get()+1);assert_eq!(state.sequence,floor.sequence);
        assert_eq!(event,&cancel);assert_eq!(bytes,canonical(event).unwrap().len());
        Err::<(),_>("capacity_completion_exhausted".into())
    },|()|panic!("refusal cannot acknowledge")).unwrap_err(),"capacity_completion_exhausted");
    assert_eq!(calls.get(),1);assert_eq!(store.floor(),floor);
    assert_eq!(fs::read(root.join("physical.sqlite3")).unwrap(),before);
    assert!(!store.state().attempt(&k).unwrap().cancelled);
    store.append_guarded(cancel,|_|Ok("original"),|original| {
        assert_eq!(original,"original");assert_eq!(fs::metadata(root.join("physical.sqlite3-wal")).unwrap().len(),0);
        Ok(())
    }).unwrap();
    assert!(store.state().attempt(&k).unwrap().cancelled);
    assert_eq!(store.append_guarded(json!({"kind":"destroy","key":k}),|_|Ok(()),
        |()|Err("capacity_ack_failed".into())).unwrap_err(),"capacity_ack_failed");
    assert_eq!(store.state().attempt(&k).unwrap().state,"destroyed");
    assert!(store.state().attempt(&k).unwrap().permit.is_none());
    assert!(store.append(json!({"kind":"reconcile"})).is_err());
    assert!(!root.join("QUARANTINE").exists(),"lost capacity acknowledgement preserves valid original journal");
}


#[cfg(target_os="linux")]
#[test]
fn committed_cancel_reaches_child_while_storage_acknowledgement_is_stalled() {
    use std::{os::unix::process::ExitStatusExt, process::Command, sync::mpsc, time::{Duration,Instant}};
    use rustix::process::{Pid,PidfdFlags,Signal,pidfd_open,pidfd_send_signal};
    let f = Fixture::new();
    let mut store = f.store();
    let before = store.floor();
    let floor_path = f.root.join("floor.json");
    store.acknowledge_retention_fixture(floor_path.clone(),&before).unwrap();
    let key = key(&f.p["owner"],"attempt-a").unwrap();
    let cancel = json!({"kind":"cancel","key":key});
    let rejected = store.append_guarded_after_floor(cancel.clone(), |_| Err::<(),_>("capacity_refused".into()),
        |_|panic!("no transfer"), |_|panic!("no signal before durable intent"));
    assert_eq!(rejected.unwrap_err(),"capacity_refused");
    assert_eq!(store.floor(),before);

    let mut child = Command::new("/bin/sleep").arg("8").spawn().unwrap();
    let fd = pidfd_open(Pid::from_raw(child.id() as i32).unwrap(),PidfdFlags::empty()).unwrap();
    let (waiting,wait_for_storage) = mpsc::channel();
    let (release, stalled) = mpsc::channel();
    let observed = std::thread::spawn(move || {
        let reached = wait_for_storage.recv_timeout(Duration::from_secs(3)).is_ok();
        let until = Instant::now()+Duration::from_secs(2);
        let result = loop {
            if let Some(status) = child.try_wait().unwrap() {break reached && status.signal()==Some(15);}
            if !reached || Instant::now()>=until {let _=child.kill();let _=child.wait();break false;}
            std::thread::sleep(Duration::from_millis(2));
        };
        let _ = release.send(());
        result
    });
    let result = store.append_guarded_after_floor(cancel, |_| Ok(()), |_| {
        waiting.send(()).unwrap();
        stalled.recv_timeout(Duration::from_secs(4)).unwrap();
        Err("capacity_ack_lost".into())
    }, |state| {
        assert!(state.attempt(&key)?.cancelled);
        assert_eq!(climax_ipc::production::load(&floor_path)?["sequence"],before.sequence+1);
        assert!(fs::metadata(f.root.join("receipts/physical.sqlite3-wal")).unwrap().len()>0);
        pidfd_send_signal(&fd, Signal::TERM).map_err(crate::err)
    });
    assert_eq!(result.unwrap_err(),"capacity_ack_lost");
    assert!(observed.join().unwrap());
    let selected = store.floor();
    drop(store);
    let reopened = ReceiptStore::open(&f.root.join("receipts"),f.ctx.clone(),&selected).unwrap();
    let original = reopened.state().attempt(&key).unwrap();
    assert!(original.cancelled);
    assert!(original.receipt.is_none());
    assert_eq!(reopened.floor(),selected);
}

fn capacity_fixture()->(Fixture,String) {
    let mut f=Fixture::new();
    // Replay-only authority fixtures: no signature is used to authenticate an
    // external caller and this test never invokes native execution.
    f.p["authority"]["max_clock_skew_ms"]=json!(10);
    f.p["authority"]["entitlement"]["bounds"]=f.p["bounds"].clone();
    for field in ["local_ceiling","workspace_ceiling","run_as_ceiling"] {
        f.p["authority"][field]=f.p["bounds"].clone();
    }
    let corpus:Value=serde_json::from_str(include_str!("../../../tests/conformance/climax/v2/corpus.json")).unwrap();
    let mut evidence:Value=serde_json::from_slice(&climax_contracts::canonical::unhex(
        corpus["fixtures"]["supervisor-request"]["authority_evidence_hex"].as_str().unwrap()).unwrap()).unwrap();
    let mut payload:Value=serde_json::from_slice(&climax_contracts::canonical::unhex(evidence["payload_hex"].as_str().unwrap()).unwrap()).unwrap();
    payload["entitlement"]=f.p["authority"]["entitlement"].clone();
    evidence["payload_hex"]=json!(hex(&canonical(&payload).unwrap()));
    for v in [&mut f.t0,&mut f.permit] {
        v["plan_digest"]=json!(digest("plan",&f.p).unwrap());
        v["identity"]=f.p["identity"].clone();
        v["authority_evidence_digest"]=json!(digest("authority-evidence",&evidence).unwrap());
    }
    (f,hex(&canonical(&evidence).unwrap()))
}
#[test]
fn completion_capacity_supervisor_classifies_original_progress_polling_and_eof() {
    use crate::storage::capacity;
    let (f,evidence)=capacity_fixture();let root=f.root.join("receipts");
    let mut store=ReceiptStore::create(&root,f.ctx.clone()).unwrap();
    let limits=json!({"events":100000,"attempts":2048,"exchanges":16384});
    let original=capacity::original(&record(f.p.clone(),"plan").unwrap(),&record(f.t0.clone(),"t0").unwrap());
    let k=key(&f.p["owner"],"attempt-a").unwrap();
    let append=|store:&mut ReceiptStore,event:Value,expected:&str| {
        let before=store.floor();
        store.append_guarded(event,|pending| {
            let p=capacity::describe(pending,&limits)?;
            assert_eq!(p.charge,expected);
            assert_eq!(p.original,if expected=="maintenance"{Value::Null}else{original.clone()});
            assert_eq!(p.before["used"]["events"],before.sequence);
            assert_eq!(p.after["used"]["events"],before.sequence+1);
            assert_eq!(p.before["floor_sha256"],raw_digest(&canonical(&before.value()).unwrap()));
            assert_eq!(p.after["floor_sha256"],raw_digest(&canonical(&pending.after_floor.value()).unwrap()));
            Ok(())
        },|()|Ok(())).unwrap_or_else(|error|panic!("{expected}: {error}"));
        assert_eq!(fs::metadata(root.join("physical.sqlite3-wal")).unwrap().len(),0);
    };
    let control=|action:&str,id:&str,cursor:u64,rejected:bool| {
        let request=json!({"schema":"climax.supervisor-request/2","action":action,"owner":f.p["owner"],
            "attempt_id":"attempt-a","plan_hex":hex(&canonical(&f.p).unwrap()),
            "plan_digest":digest("plan",&f.p).unwrap(),"permit_hex":if action=="start"{json!(hex(&canonical(&f.permit).unwrap()))}else{Value::Null},
            "cursor":cursor,"request_id":id,"authority_evidence_hex":evidence,"lease_derivation_hex":null});
        json!({"kind":"control","request":String::from_utf8(canonical(&request).unwrap()).unwrap(),
            "t0_hex":hex(&canonical(&f.t0).unwrap()),"now_ms":1000,"rejected":rejected})
    };
    append(&mut store,control("prepare","prepare-a",0,false),"grant");
    append(&mut store,control("prepare","prepare-b",0,false),"maintenance");
    append(&mut store,control("start","start-a",0,false),"grant");
    append(&mut store,control("start","start-b",0,false),"maintenance");
    append(&mut store,control("status","status-a",0,false),"operation");
    append(&mut store,control("status","status-b",0,false),"maintenance");
    append(&mut store,json!({"kind":"native","key":k,"command_index":0,
        "identity":{"pid":1,"start_ticks":1,"boot_id":"fixture","supervisor_pid":2}}),"operation");
    append(&mut store,json!({"kind":"output","key":k,"stdout_hex":hex(&vec![b'x';4096]),
        "stderr_hex":"","truncated":false}),"operation");
    append(&mut store,control("collect","collect-a",0,false),"operation");
    append(&mut store,control("collect","collect-b",0,false),"maintenance");
    append(&mut store,control("status","status-c",0,false),"operation");
    append(&mut store,control("status","status-d",0,false),"maintenance");
    append(&mut store,json!({"kind":"command_exit","key":k,"command_index":0,"exit":"zero"}),"operation");
    let mut facts=store.state().attempt(&k).unwrap().receipt.as_ref().unwrap().value()["facts"].clone();
    for (field,value) in [("start","started"),("exit","zero"),("output","proven"),("cleanup","proven"),("residue","none")] {
        facts[field]=json!(value);
    }
    append(&mut store,json!({"kind":"observe","key":k,"facts":facts,"state":"exited"}),"operation");
    append(&mut store,control("status","status-final-a",0,false),"operation");
    append(&mut store,control("status","status-final-b",0,false),"maintenance");
    append(&mut store,control("collect","eof-a",1,false),"operation");
    append(&mut store,control("collect","eof-b",1,false),"maintenance");
    append(&mut store,control("collect","rejected",1,true),"maintenance");
    let floor=store.floor();let receipt=store.state().attempt(&k).unwrap().receipt.clone();
    drop(store);
    let mut reopened=ReceiptStore::open(&root,f.ctx.clone(),&floor).unwrap();
    assert_eq!(reopened.state().attempt(&k).unwrap().receipt,receipt);
    append(&mut reopened,control("collect","eof-after-restart",1,false),"maintenance");
    let response=&reopened.state().exchanges[&format!("{k}:eof-a")].response["response"];
    assert_eq!(response["output"]["eof"],true);assert_eq!(response["cursor"],1);
    assert_eq!(response["output"]["next_cursor"],1);
    println!("SUPERVISOR_NATIVE_CAPACITY grant=true repeated_control_maintenance=true original_output=true durable_eof=true final_receipt=true restart=true native_effect=fixture");
}
#[test]
fn completion_capacity_supervisor_uncertain_prepare_leaves_native_sql_untouched() {
    let f=Fixture::new();let mut store=f.store();let floor=store.floor();
    let root=f.root.join("receipts");let db=fs::read(root.join("physical.sqlite3")).unwrap();
    let k=key(&f.p["owner"],"attempt-a").unwrap();
    let cancel=json!({"kind":"cancel","key":k});
    assert_eq!(store.append_guarded(cancel.clone(),|_|Err::<(),_>("capacity_prepare_uncertain".into()),
        |()|panic!("uncertain preparation cannot commit")).unwrap_err(),"capacity_prepare_uncertain");
    assert_eq!(store.floor(),floor);
    assert_eq!(fs::read(root.join("physical.sqlite3")).unwrap(),db);
    assert!(!root.join("QUARANTINE").exists());
    assert_eq!(store.append(cancel).unwrap_err(),"quarantined");
    drop(store);
    let reopened=ReceiptStore::open(&root,f.ctx.clone(),&floor).unwrap();
    assert!(!reopened.state().attempt(&k).unwrap().cancelled);
}
#[test]
fn completion_capacity_supervisor_reconciles_each_original_once() {
    let (f,_)=capacity_fixture();let mut store=f.store();let k=key(&f.p["owner"],"attempt-a").unwrap();
    store.append(json!({"kind":"consume","key":k,"permit_hex":hex(&canonical(&f.permit).unwrap()),"now_ms":1000})).unwrap();
    let before=store.floor();let owner=Supervisor::new(store,None).unwrap();
    assert_eq!(owner.store().floor().sequence,before.sequence+1);
    assert!(owner.store().state().attempt(&k).unwrap().recovery_unknown);
    let floor=owner.store().floor();
    // Reconciliation is recovery evidence only; it cannot publish a positive
    // terminal result or release the original completion reservation.
    assert_eq!(owner.store().state().attempt(&k).unwrap().state,"unknown");
    owner.store().checkpoint().unwrap();
    drop(owner);
    let owner=Supervisor::new(ReceiptStore::open(&f.root.join("receipts"),f.ctx.clone(),&floor).unwrap(),None).unwrap();
    assert_eq!(owner.store().floor(),floor,"restart does not append the same uncertainty again");
}

#[test]
fn principal_exclusion_only_fences_unissued_originals() {
    let f = Fixture::new();
    let mut ctx = f.ctx.clone();
    let mut subject = f.p["identity"]["principal"].clone();
    subject["principal_id"] = json!("cccccccccccccccccccccccccccccccc");
    ctx.value["identity"]["principal"] = subject.clone();
    ctx.value["workload"] = json!({"target":{
        "principal":subject, "run_as":f.p["identity"]["run_as"],
        "workspace":{"path":f.root}, "control_roots":[f.root]}});
    ctx.value["execution_store"] = json!({"policy":{"schema":"climax.execution-store/3"}});
    let plan = record(f.p.clone(), "plan").unwrap();
    let t0 = record(f.t0.clone(), "t0").unwrap();
    assert_eq!(ctx.bind(&plan, &t0).unwrap_err(), "workload_context_binding");
    let mut q = f.fence();
    let permit = q["permit_hex"].take();
    q["disposition"] = json!("preparation_failed");
    let event = json!({"kind":"principal_exclusion","fence_request":q,"now_ms":1500});
    assert!(crate::model::event_capabilities(&event).unwrap()
        .iter().any(|s| s == crate::model::PRINCIPAL_EXCLUSION));
    for (key, value) in [("permit_hex",permit), ("kind",json!("retry")),
        ("sender",q["recipient"].clone()), ("t0_hex",q["plan_hex"].clone())] {
        let mut changed = event.clone();
        changed["fence_request"][key] = value;
        let mut empty = crate::model::State::default();
        assert!(empty.apply(1, &changed, &ctx).is_err());
        assert!(empty.prestarts.is_empty());
    }
    let mut missing = event.clone();
    missing["kind"] = json!("m06_fence");
    let mut empty = crate::model::State::default();
    assert!(empty.apply(1, &missing, &ctx).is_err());
    assert!(empty.apply(1, &event, &f.ctx).is_err());
    let mut other = ctx.clone();
    other.value["identity"]["run_as"]["generation"] = json!("999");
    assert!(empty.apply(1, &event, &other).is_err());
    let mut prepared = f.store().state().clone();
    assert!(prepared.apply(2, &event, &ctx).is_err());
    assert!(prepared.prestarts.is_empty());
    let original = canonical(&event).unwrap();
    let mut restored = crate::model::State::default();
    for s in [&mut empty, &mut restored] {
        s.apply(1, &serde_json::from_slice(&original).unwrap(), &ctx).unwrap();
        let proof = s.prestarts.values().next().unwrap();
        assert_eq!(proof["request"], q);
        assert_eq!(proof["owner"], f.p["owner"]);
        assert_eq!(proof["dispatch_fenced"], true);
        assert_eq!(proof["no_consumption"], true);
        assert!(s.attempts.is_empty());
        assert!(crate::recovery::allow_prepare(s,&plan,&t0).is_err());
        assert!(s.apply(2,&event,&ctx).is_err());
    }
    assert_eq!(empty.prestarts,restored.prestarts);
    #[cfg(target_os = "linux")]
    {
        let root = f.root.join("unissued");
        let store = ReceiptStore::create(&root, ctx.clone()).unwrap();
        let floor = ReceiptStore::record_history_fixture(store, &[event]);
        let old: Vec<_> = crate::model::READER_CAPABILITIES.iter().copied()
            .filter(|s| *s != crate::model::PRINCIPAL_EXCLUSION).collect();
        assert_eq!(ReceiptStore::inspect_for_reader(&root, &ctx, &floor, &old).err().unwrap(),
            "incompatible_reader");
        assert!(!root.join("QUARANTINE").exists());
        let mut reopened = ReceiptStore::open(&root, ctx.clone(), &floor).unwrap();
        assert_eq!(reopened.floor(), floor);
        assert_eq!(reopened.state().prestarts, empty.prestarts);
        assert_eq!(reopened.compact_history(std::slice::from_ref(&f.p["owner"]), 1600, false)
            .unwrap_err(), "retention_active");
        let checkpoint = reopened.record_fenced_checkpoint_fixture(&f.p["owner"]);
        assert_eq!(ReceiptStore::inspect_for_reader(&root, &ctx, &checkpoint, &old).err().unwrap(),
            "incompatible_reader");
        let reopened = ReceiptStore::open(&root, ctx, &checkpoint).unwrap();
        assert!(reopened.state().fenced_checkpoint);
        assert_eq!(reopened.state().prestarts, empty.prestarts);
        assert_eq!(reopened.floor(), checkpoint);
        assert!(crate::recovery::allow_prepare(reopened.state(), &plan, &t0).is_err());
    }
}
