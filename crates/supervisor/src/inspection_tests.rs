//! inspection real broker + physical journal + supervisor control integration.
//! Physical observations below are synthetic test inputs, never native-execution
//! evidence. No launch, verity authority, production store or network is used.
use super::control;
use crate::{model::SyntheticContext, storage::ReceiptStore, supervisor::Supervisor};
use climax_broker::{
    broker::Broker,
    inspection,
    local::{Command, LocalSupervisor},
    plan::{
        CheckStage, Control, CurrentFacts, HostAuthority, RecoveryProof, Resolution, ResolvedPlan,
    },
    store::{DomainStore, MemoryStore},
};
use climax_contracts::{
    Result,
    canonical::{canonical, digest, hex, raw_digest},
    schema::Record,
};
use climax_ipc::{Endpoint, Peer};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        // Portable synthetic integration: caller supplies a disposable private
        // root. Real native/verity target qualification is a separate suite.
        let root = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").expect("private test root"));
        crate::storage::check_root(&root).expect("owned canonical private test root");
        assert!(root.ancestors().all(|p| !p.is_symlink()));
        // Parallel tests can observe the same clock tick. Identity is local to
        // this process, not inferred from timestamp resolution.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = root.join(format!("i-{}-{}", std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
struct Host(Value);
impl HostAuthority for Host {
    fn authenticate_retry(&self, r: &Record, _: &[u8]) -> Result<()> {
        crate::decisions::require(
            r.value()["principal"] == self.0["identity"]["principal"],
            "authority_denied",
        )
    }
    fn resolve(&self, _: &Record) -> Result<Resolution> {
        Ok(Resolution {
            operation_id: self.0["operation_id"].as_str().unwrap().into(),
            identity: self.0["identity"].clone(),
            authority: self.0["authority"].clone(),
            components: self.0["components"].clone(),
            material_inputs: json!([]),
            executable_digests: self.0["invocation"]["commands"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["executable_digest"].as_str().unwrap().into())
                .collect(),
            locks: json!([]),
            now_ms: 200,
        })
    }
    fn current(&self, _: &ResolvedPlan, _: &Value, _: CheckStage) -> Result<CurrentFacts> {
        Ok(CurrentFacts {
            identity: self.0["identity"].clone(),
            authority: self.0["authority"].clone(),
            components: self.0["components"].clone(),
            material_inputs: json!([]),
            locks: json!([]),
            now_ms: 300,
            trusted_time: true,
            ready: true,
            approval_plan_digest: None,
            delegation: None,
            max_permit_lifetime_ms: 4000,
        })
    }
    fn authorize_control(&self, p: &ResolvedPlan, _: Control) -> Result<()> {
        crate::decisions::require(
            p.value()["owner"] == self.0["owner"] && p.value()["identity"] == self.0["identity"],
            "authority_denied",
        )
    }
    fn verify_evidence(&self, _: &ResolvedPlan, _: &Record) -> Result<()> {
        Err("owner_evidence_required")
    }
    fn compare_legacy(&self, _: &Record, _: &[u8]) -> Result<bool> {
        Err("authority_denied")
    }
    fn verify_absence(&self, _: &ResolvedPlan, _: &RecoveryProof) -> Result<()> {
        Err("owner_evidence_required")
    }
    fn authorize_retry_actor(&self, _: &ResolvedPlan, _: &str) -> Result<()> {
        Err("authority_denied")
    }
}
fn record(v: Value, def: &str) -> Record {
    Record::from_value(v, def).unwrap()
}
fn revision(b: &Broker<MemoryStore>) -> u64 {
    b.store().snapshot().unwrap().revision()
}
fn setup(root: &Scratch) -> (Host, Broker<MemoryStore>, ReceiptStore) {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/climax/v1/corpus.json"
    ))
    .unwrap();
    let mut p = corpus["fixtures"]["plan"].clone();
    p["invocation"]["cwd"]["path"] = json!(root.0);
    p["bounds"]["native_privilege"] = json!("host_user");
    p["bounds"]["trust"] = json!("trusted_host");
    p["bounds"]["limits"]["memory_bytes"] = json!(67108864);
    p["bounds"]["limits"]["stdout_bytes"] = json!(65536);
    p["bounds"]["limits"]["stderr_bytes"] = json!(65536);
    for field in ["local_ceiling", "workspace_ceiling", "run_as_ceiling"] {
        p["authority"][field] = p["bounds"].clone();
    }
    p["authority"]["grant"]["ceiling"] = p["bounds"].clone();
    let ctx=SyntheticContext::decode(&canonical(&json!({"schema":"climax.m05-synthetic/1","writer":p["components"]["supervisor"],"peer":p["components"]["broker"],
        "identity":p["identity"],"root":root.0,"run_as":p["bounds"]["run_as"],"profile_digest":p["bounds"]["profile_digest"]})).unwrap()).unwrap();
    let store = ReceiptStore::create(&root.0.join("s"), ctx).unwrap();
    let q = json!({"schema":"climax.public-request/1","retry":p["retry"],"target_identity":p["identity"],"invocation":p["invocation"],"bounds":p["bounds"]});
    let mut b = Broker::new(
        MemoryStore::new(
            record(p["components"]["broker"].clone(), "component"),
            vec![],
            true,
        )
        .unwrap(),
    );
    let host = Host(p);
    b.admit(
        0,
        &record(q["retry"].clone(), "retry_identity"),
        &canonical(&q).unwrap(),
        &host,
    )
    .unwrap();
    (host, b, store)
}
fn peer() -> Peer {
    let stat = fs::read_to_string("/proc/self/stat").unwrap();
    let ticks = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap()
        .parse::<u64>()
        .unwrap();
    Peer::pin(&json!({"pid":std::process::id(),"uid":rustix::process::geteuid().as_raw(),"gid":rustix::process::getegid().as_raw(),"start_ticks":ticks})).unwrap()
}
fn connection(root: &Scratch, h: &Host) -> (Endpoint, LocalSupervisor) {
    let path = root.0.join("x");
    let endpoint = Endpoint::bind(&path).unwrap();
    let local = LocalSupervisor::new(
        path,
        peer(),
        h.0["components"]["broker"].clone(),
        h.0["components"]["supervisor"].clone(),
    )
    .unwrap();
    (endpoint, local)
}
async fn serve(endpoint: &Endpoint, s: &mut Supervisor, count: usize) -> Value {
    let mut last = Value::Null;
    for _ in 0..count {
        let (stream, _) = endpoint.listener.accept().await.unwrap();
        peer().verify(&stream).unwrap();
        let raw = climax_ipc::read_frame(&stream).await.unwrap();
        last = control(s, &raw);
        climax_ipc::write_frame(&stream, &canonical(&last).unwrap())
            .await
            .unwrap();
    }
    last
}
fn query(h: &Host, view: &str, attempt: Option<&str>, cursor: u64, id: &str) -> Value {
    json!({"schema":"climax.control-inspection/1","view":view,"owner":h.0["owner"],"attempt_id":attempt,"cursor":cursor,"request_id":id,"auth_evidence_ref":"synthetic-inspection"})
}
fn chain(v: &Value, settled: bool) {
    let t0 = &v["t0"];
    let t2 = &v["settlement"];
    for r in [&v["t1"], &v["receipt"], &v["prestart"], t2]
        .into_iter()
        .filter(|r| !r.is_null())
    {
        assert_eq!(r["owner"], v["owner"]);
        assert_eq!(r["plan_digest"], v["plan_digest"]);
        assert_eq!(r["invocation_digest"], v["invocation_digest"]);
    }
    if !v["consumption"].is_null() {
        assert_eq!(
            v["consumption"]["permit_digest"],
            digest("permit", &v["t1"]).unwrap()
        );
        assert_eq!(
            v["receipt"]["consumption_digest"],
            digest("consumption", &v["consumption"]).unwrap()
        );
    }
    assert_eq!(
        v["projection"]["sequence"],
        if t2.is_null() {
            t0["sequence"].clone()
        } else {
            t2["sequence"].clone()
        }
    );
    if settled {
        assert_eq!(t2["terminal"], true);
    }
    if !t2.is_null() {
        assert_eq!(
            v["projection"]["settlement_digest"],
            digest("settlement", t2).unwrap()
        );
        assert_eq!(t2["t0_sequence"], t0["sequence"]);
        if v["receipt"].is_null() {
            assert_eq!(t2["attempt_id"], Value::Null);
            assert_eq!(t2["receipt_digest"], Value::Null);
            assert_eq!(
                t2["prestart_evidence_digest"],
                digest("prestart", &v["prestart"]).unwrap()
            );
            assert!(t0["sequence"].as_u64().unwrap() < v["prestart"]["sequence"].as_u64().unwrap());
            assert!(v["prestart"]["sequence"].as_u64().unwrap() < t2["sequence"].as_u64().unwrap());
        } else {
            assert_eq!(
                t2["receipt_digest"],
                digest("receipt", &v["receipt"]).unwrap()
            );
            assert_eq!(t2["attempt_id"], v["attempt_id"]);
        }
    } else {
        assert!(v["projection"]["settlement_digest"].is_null());
    }
}
#[tokio::test]
async fn inspection_real_inspection_read_collect_dispatch() {
    let root = Scratch::new();
    let (h, mut b, mut store) = setup(&root);
    let owner = h.0["owner"].clone();
    let mut samples = vec![];
    for view in ["status", "approval"] {
        let v = inspection::read(&b, &owner, view, None, &h).unwrap();
        chain(&v, false);
        assert_eq!(v["projection"]["state"], "reserved");
        samples.push(v);
    }
    assert_eq!(revision(&b), 1);
    let permit = b
        .issue(revision(&b), &owner, "a", "n", 3000, None, &h)
        .unwrap();
    let op = b.status(&owner, &h).unwrap();
    store.append(json!({"kind":"prepare","plan_hex":hex(op.plan().record().original_bytes()),"t0_hex":hex(op.t0().original_bytes()),"attempt_id":"a"})).unwrap();
    let key = crate::model::key(&owner, "a").unwrap();
    store.append(json!({"kind":"consume","key":key,"permit_hex":hex(permit.record().original_bytes()),"now_ms":320})).unwrap();
    store.append(json!({"kind":"native","key":key,"command_index":0,"identity":{"pid":123,"start_ticks":1,"boot_id":"synthetic","supervisor_pid":456}})).unwrap();
    for size in [8192, 8192, 4096] {
        store.append(json!({"kind":"output","key":key,"stdout_hex":hex(&vec![b'a';size]),"stderr_hex":hex(&vec![b'b';size]),"truncated":false})).unwrap();
    }
    let floor = store.floor();
    for stream in ["stdout_hex", "stderr_hex"] {
        let mut bad =
            json!({"kind":"output","key":key,"stdout_hex":"","stderr_hex":"","truncated":false});
        bad[stream] = json!(hex(&vec![0; 8193]));
        assert_eq!(store.append(bad).unwrap_err(), "bounds_exceeded");
        assert_eq!(store.floor(), floor);
    }
    assert!(
        store.state().attempt(&key).unwrap().batch(3).is_err(),
        "no EOF without output proof"
    );
    store
        .append(json!({"kind":"command_exit","key":key,"command_index":0,"exit":"zero"}))
        .unwrap();
    let mut facts = store
        .state()
        .attempt(&key)
        .unwrap()
        .receipt
        .as_ref()
        .unwrap()
        .value()["facts"]
        .clone();
    for (k, v) in [
        ("exit", "zero"),
        ("output", "proven"),
        ("cleanup", "proven"),
        ("residue", "none"),
    ] {
        facts[k] = json!(v);
    }
    store
        .append(json!({"kind":"observe","key":key,"facts":facts,"state":"exited"}))
        .unwrap();
    let mut supervisor = Supervisor::new(store, None).unwrap();
    let (endpoint, mut local) = connection(&root, &h);
    let bads = [
        query(&h, "status", None, 1, "bad-cursor"),
        query(&h, "receipt", None, 0, "missing-attempt"),
        query(&h, "status", Some("wrong"), 0, "wrong-attempt"),
    ];
    for q in bads {
        assert!(
            inspection::dispatch(&mut local, &mut b, &q, &h)
                .await
                .is_err()
        );
    }
    let mut foreign = query(&h, "status", None, 0, "foreign");
    foreign["owner"]["store_generation"] = json!("99");
    assert!(
        inspection::dispatch(&mut local, &mut b, &foreign, &h)
            .await
            .is_err()
    );
    let mut bytes = [vec![], vec![]];
    for cursor in 0..=3 {
        let q = query(
            &h,
            "collection",
            Some("a"),
            cursor,
            &format!("collect-{cursor}"),
        );
        let (result, physical) = tokio::join!(
            inspection::dispatch(&mut local, &mut b, &q, &h),
            serve(&endpoint, &mut supervisor, 1)
        );
        let v = result.unwrap();
        chain(&v, true);
        let batch = &v["output"];
        assert_eq!(v["output_digest"], digest("output", batch).unwrap());
        assert_eq!(batch["cursor"], cursor);
        for (i, stream) in ["stdout_hex", "stderr_hex"].iter().enumerate() {
            let chunk =
                climax_contracts::canonical::unhex(batch[stream].as_str().unwrap()).unwrap();
            assert!(chunk.len() <= 8192);
            bytes[i].extend(chunk);
        }
        assert_eq!(
            batch["next_cursor"],
            if cursor < 3 { cursor + 1 } else { cursor }
        );
        assert_eq!(batch["eof"], cursor == 3);
        // Same request replay must preserve exact physical bytes and output.
        let (replay, wire) = tokio::join!(
            inspection::dispatch(&mut local, &mut b, &q, &h),
            serve(&endpoint, &mut supervisor, 1)
        );
        assert_eq!(wire["result"], physical["result"]);
        assert_eq!(replay.unwrap()["output"], *batch);
        // Direct collect API, different request ID, same immutable cursor.
        let id = format!("direct-{cursor}");
        let cmd = Command {
            action: "collect",
            attempt: "a",
            request_id: &id,
            nonce: None,
            actor: None,
            cursor,
            stdin: &[],
            pretty: false,
        };
        let (replay, _) = tokio::join!(
            inspection::collect(&mut local, &mut b, &owner, cmd, &h),
            serve(&endpoint, &mut supervisor, 1)
        );
        assert_eq!(replay.unwrap()["output"], *batch);
        if cursor == 0 {
            let mut conflict = q.clone();
            conflict["cursor"] = json!(1);
            let (result, _) = tokio::join!(
                inspection::dispatch(&mut local, &mut b, &conflict, &h),
                serve(&endpoint, &mut supervisor, 1)
            );
            assert!(result.unwrap_err().contains("retry_conflict"));
            let mut wrong = physical["result"].clone();
            wrong["response"]["receipt_digest"] = json!("0".repeat(64));
            wrong["response"]["output"]["eof"] = json!(true);
            wrong["response"]["output_digest"] =
                json!(digest("output", &wrong["response"]["output"]).unwrap());
            assert!(
                inspection::project(
                    &b.status(&owner, &h).unwrap(),
                    "collection",
                    Some("a"),
                    cursor,
                    Some(&wrong)
                )
                .is_err()
            );
        }
        samples.push(v);
    }
    for (i, stream) in ["stdout", "stderr"].iter().enumerate() {
        assert_eq!(bytes[i].len(), 20480);
        let op = b.status(&owner, &h).unwrap();
        let r = op.attempts()[0].receipt().unwrap().value();
        assert_eq!(r[stream]["digest"], raw_digest(&bytes[i]));
        assert_eq!(r[stream]["retained_bytes"], 20480);
    }
    let skipped = query(&h, "collection", Some("a"), 4, "skip");
    let (result, _) = tokio::join!(
        inspection::dispatch(&mut local, &mut b, &skipped, &h),
        serve(&endpoint, &mut supervisor, 1)
    );
    assert!(result.is_err());
    for view in ["status", "approval", "operation", "receipt", "evidence"] {
        let q = query(&h, view, Some("a"), 0, view);
        let v = inspection::dispatch(&mut local, &mut b, &q, &h)
            .await
            .unwrap();
        chain(&v, true);
        samples.push(v);
    }
    assert!(
        b.issue(revision(&b), &owner, "b", "n2", 3000, None, &h)
            .is_err()
    );
    supervisor.shutdown().await.unwrap();

    // Synthetic prepared journal input, then actual cancel + fence; no native launch.
    let pre_root = Scratch::new();
    let (h, mut b, mut store) = setup(&pre_root);
    let owner = h.0["owner"].clone();
    let op = b.status(&owner, &h).unwrap();
    store.append(json!({"kind":"prepare","plan_hex":hex(op.plan().record().original_bytes()),"t0_hex":hex(op.t0().original_bytes()),"attempt_id":"pre"})).unwrap();
    let mut supervisor = Supervisor::new(store, None).unwrap();
    let (endpoint, mut local) = connection(&pre_root, &h);
    let cmd = Command {
        action: "cancel",
        attempt: "pre",
        request_id: "pre-cancel",
        nonce: None,
        actor: None,
        cursor: 0,
        stdin: &[],
        pretty: false,
    };
    let (result, _) = tokio::join!(
        local.control(&mut b, &owner, cmd, &h),
        serve(&endpoint, &mut supervisor, 2)
    );
    result.unwrap();
    let v = inspection::read(&b, &owner, "status", None, &h).unwrap();
    chain(&v, true);
    assert!(v["t1"].is_null() && v["receipt"].is_null() && v["attempt_id"].is_null());
    assert_eq!(v["settlement"]["outcome"], "cancelled_not_started");
    samples.push(v);
    supervisor.shutdown().await.unwrap();
    let output = PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap())
        .join("inspection-samples.json");
    fs::write(output, serde_json::to_vec(&samples).unwrap()).unwrap();
    println!(
        "PASS inspection: {} real inspection projections; 3 x 2 stream batches, 8192 inclusive, 8193 rejected, replay/conflict, EOF proof, owner/attempt denial, prestart T2",
        samples.len()
    );
}

#[tokio::test]
async fn identity_fresh_prepare_rejects_plan_identity_as_current_authority() {
    let root = Scratch::new();
    let (h, b, store) = setup(&root);
    let owner = h.0["owner"].clone();
    let op = b.status(&owner, &h).unwrap();
    let request = json!({
        "schema":"climax.supervisor-request/1",
        "action":"prepare",
        "owner":owner,
        "attempt_id":"external-a",
        "plan_hex":hex(op.plan().record().original_bytes()),
        "plan_digest":op.plan().digest(),
        "permit_hex":null,
        "cursor":0,
        "request_id":"external-prepare"
    });
    let mut wrong = op.plan().value()["identity"].clone();
    wrong["principal"]["subject"] = json!("different-user");
    let mut supervisor = Supervisor::new(store, None).unwrap();
    assert!(
        supervisor
            .handle_with_current(
                &h.0["components"]["broker"],
                &hex(op.t0().original_bytes()),
                &canonical(&request).unwrap(),
                &[],
                Some(&wrong),
            )
            .is_err()
    );
    assert!(
        supervisor.store().state().attempts.is_empty(),
        "rejected current-principal substitution must not create a physical attempt"
    );
    supervisor.shutdown().await.unwrap();
}
