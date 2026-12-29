//! Synthetic endpoint observations over authenticated IPC; no native launch.
use super::*;
use crate::store::{Attempt, MemoryStore};
use climax_contracts::{native as n, wire};
use std::{fs, os::unix::fs::DirBuilderExt};
struct Host(Value);
impl HostAuthority for Host {
    fn authenticate_retry(&self, _: &Record, _: &[u8]) -> climax_contracts::Result<()> {
        Err("authority_denied")
    }
    fn resolve(&self, _: &Record) -> climax_contracts::Result<Resolution> {
        Err("authority_denied")
    }
    fn current(
        &self,
        _: &ResolvedPlan,
        _: &Value,
        _: CheckStage,
    ) -> climax_contracts::Result<CurrentFacts> {
        Err("authority_denied")
    }
    fn authorize_control(&self, p: &ResolvedPlan, _: Control) -> climax_contracts::Result<()> {
        require(p.value()["owner"] == self.0, "foreign_owner")
    }
    fn verify_evidence(&self, _: &ResolvedPlan, _: &Record) -> climax_contracts::Result<()> {
        Err("owner_evidence_required")
    }
    fn compare_legacy(&self, _: &Record, _: &[u8]) -> climax_contracts::Result<bool> {
        Err("authority_denied")
    }
    fn verify_absence(&self, _: &ResolvedPlan, _: &RecoveryProof) -> climax_contracts::Result<()> {
        Err("authority_denied")
    }
    fn authorize_retry_actor(&self, _: &ResolvedPlan, _: &str) -> climax_contracts::Result<()> {
        Err("authority_denied")
    }
}
fn fixture() -> (Value, Broker<MemoryStore>) { fixture_argument(0, true) }
fn fixture_argument(argument_bytes: usize, retain_corpus_pi: bool) -> (Value, Broker<MemoryStore>) {
    fixture_commands(argument_bytes, retain_corpus_pi, 1)
}
fn fixture_commands(argument_bytes: usize, retain_corpus_pi: bool, commands: usize) -> (Value, Broker<MemoryStore>) {
    let c: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/climax/v2/corpus.json"
    ))
    .unwrap();
    let mut c = c["fixtures"].clone();
    if !retain_corpus_pi {
        // The shipped /2 schema permits an absent Pi for a native execution profile.
        let profile = json!("climax-host-user-verity-v1");
        c["plan"]["components"]["pi"] = Value::Null;
        c["public-request"]["target_identity"]["profile"]["ref"] = profile.clone();
        for name in ["plan", "t0", "t1"] { c[name]["identity"]["profile"]["ref"] = profile.clone(); }
    }
    if argument_bytes > 0 {
        c["public-request"]["invocation"]["commands"][0]["argv"].as_array_mut().unwrap()
            .push(json!("x".repeat(argument_bytes)));
        c["plan"]["invocation"] = c["public-request"]["invocation"].clone();
    }
    if commands > 1 {
        let command = c["public-request"]["invocation"]["commands"][0].clone();
        c["public-request"]["invocation"]["commands"] = json!(vec![command; commands]);
        c["plan"]["invocation"] = c["public-request"]["invocation"].clone();
    }
    if argument_bytes > 0 || !retain_corpus_pi || commands > 1 {
        let request_digest = n::digest_v2("request", &c["public-request"]).unwrap();
        let invocation_digest = digest("invocation", &c["plan"]["invocation"]).unwrap();
        for name in ["plan", "t0", "retry-claim"] { c[name]["request_fingerprint"] = json!(request_digest); }
        for name in ["plan", "t0", "t1", "receipt"] { c[name]["invocation_digest"] = json!(invocation_digest); }
        c["retry-claim"]["original_request_hex"] = json!(hex(&canonical(&c["public-request"]).unwrap()));
        let mut authorization: Value = serde_json::from_slice(
            &climax_contracts::canonical::unhex(c["signed-evidence"]["payload_hex"].as_str().unwrap()).unwrap()).unwrap();
        authorization["binding"]["request_digest"] = json!(request_digest);
        c["signed-evidence"]["payload_hex"] = json!(hex(&canonical(&authorization).unwrap()));
        let evidence_digest = n::digest_v2("authority-evidence", &c["signed-evidence"]).unwrap();
        for name in ["t0", "t1"] { c[name]["authority_evidence_digest"] = json!(evidence_digest); }
    }
    c["plan"]["authority"]["max_clock_skew_ms"] = json!(0);
    let plan_digest = digest("plan", &c["plan"]).unwrap();
    for name in ["t0", "t1", "receipt", "supervisor-response"] {
        c[name]["plan_digest"] = json!(plan_digest);
    }
    let r = |name: &str| wire::record(c[name].clone(), name).unwrap();
    let plan = ResolvedPlan::restore_online(
        r("plan"),
        r("public-request"),
        n::Record::from_value(c["signed-evidence"].clone(), "signed-evidence").unwrap(),
    )
    .unwrap();
    let store = MemoryStore::new(
        wire::record(c["plan"]["components"]["broker"].clone(), "component").unwrap(),
        vec![],
        true,
    )
    .unwrap();
    let mut state = store.snapshot().unwrap();
    state.sequence = 11;
    state.claims.insert(
        c["t0"]["retry_slot"].as_str().unwrap().into(),
        r("retry-claim"),
    );
    state.operations.insert(
        "operation-a".into(),
        Operation {
            plan,
            t0: r("t0"),
            attempts: vec![Attempt {
                permit: r("t1"),
                consumption: None,
                receipt: None,
                settlement: None,
                recoveries: vec![],
            }],
            prestart: None,
            settlement: None,
            cancel_requested: false,
            retry_actor: None,
        },
    );
    state.nonces.insert("nonce-a".into());
    state.attempt_ids.insert("attempt-a".into());
    (c, Broker::new(MemoryStore::preview(state).unwrap()))
}
fn peer() -> ipc::Peer {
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
    ipc::Peer::pin(&json!({"pid":std::process::id(),"uid":rustix::process::geteuid().as_raw(),"gid":rustix::process::getegid().as_raw(),"start_ticks":ticks})).unwrap()
}
#[tokio::test]
async fn queued_cancel_preserves_prepare_connection_and_exact_response() {
    let (c,_) = fixture_argument(0,false);
    let root=std::env::temp_dir().join(format!("paused-prepare-{}",std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let endpoint=ipc::Endpoint::bind(&root.join("s")).unwrap();
    let mut local=LocalSupervisor::new(root.join("s"),peer(),
        c["plan"]["components"]["broker"].clone(),c["plan"]["components"]["supervisor"].clone()).unwrap();
    let signal=std::sync::Arc::new(tokio::sync::Notify::new());
    local.queued_cancel=Some(signal.clone());
    let frame=json!({"schema":"climax.local-call/2","request_hex":hex(b"original-prepare")});
    let accept=async {
        let (stream,_)=endpoint.listener.accept().await.unwrap();
        peer().verify(&stream).unwrap();
        assert_eq!(ipc::read_request_frame(&stream).await.unwrap(),canonical(&frame).unwrap());
        signal.notify_one();
        stream
    };
    let (server,paused)=tokio::time::timeout(ipc::IO_TIMEOUT,async {
        tokio::join!(accept,local.prepare_reply(&frame))
    }).await.unwrap();
    assert_eq!(paused.unwrap_err(),"prepare_reply_pending");
    assert!(local.floor.is_none());
    let deadline=local.waiting_prepare.as_ref().unwrap().2;
    signal.notify_one();
    assert_eq!(local.prepare_reply(&frame).await.unwrap_err(),"prepare_reply_pending");
    assert_eq!(local.waiting_prepare.as_ref().unwrap().2,deadline);
    let reply=json!({"schema":"climax.local-reply/2","sender":local.recipient,"recipient":local.sender,
        "request_digest":raw_digest(&canonical(&frame).unwrap()),"floor":{"sequence":5,"digest":"f".repeat(64)},
        "result":{"prepared":true},"error":null});
    ipc::write_frame(&server,&canonical(&reply).unwrap()).await.unwrap();
    assert_eq!(local.prepare_reply(&frame).await.unwrap(),reply);
    assert_eq!(local.floor.as_ref().unwrap(),&reply["floor"]);
    assert!(local.waiting_prepare.is_none());
    assert!(tokio::time::timeout(std::time::Duration::from_millis(20),endpoint.listener.accept()).await.is_err());
    assert!(ipc::read_frame(&server).await.is_err());
    drop(endpoint);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn queued_cancel_yields_a_stalled_issued_reply_without_inventing_settlement() {
    let (c, broker) = fixture_argument(0, false);
    let before = broker.store().snapshot().unwrap();
    let (client, server) = tokio::net::UnixStream::pair().unwrap();
    let mut local = LocalSupervisor::new(std::env::temp_dir().join("unused"), peer(),
        c["plan"]["components"]["broker"].clone(), c["plan"]["components"]["supervisor"].clone()).unwrap();
    let queue = std::sync::Arc::new(tokio::sync::Notify::new());
    local.queued_cancel = Some(queue.clone());
    let frame = json!({"schema":"climax.local-call/2","request_hex":hex(&canonical(&c["t1"]).unwrap())});
    let wait_for_issued = async {
        assert_eq!(ipc::read_request_frame(&server).await.unwrap(), canonical(&frame).unwrap());
        queue.notify_one();
    };
    let ((), result) = tokio::time::timeout(std::time::Duration::from_millis(900), async {
        tokio::join!(wait_for_issued, local.exchange_with_stop(client, &frame, true, None, true, false))
    }).await.unwrap();
    assert_eq!(result.unwrap_err(), "outcome_unknown");
    assert_eq!(before, broker.store().snapshot().unwrap());
    assert!(local.floor.is_none());
}

#[tokio::test]
async fn stalled_physical_cancel_returns_original_pending_intent_without_settlement() {
    for retain_corpus_pi in [false, true] {
        check_stalled_cancel(retain_corpus_pi,false).await;
    }
}

#[tokio::test]
async fn foreground_revocation_slice_yields_with_real_socket_and_pending_owner() {
    use crate::physical_client::{PhysicalClient,maintenance_slice};
    use std::time::Duration;
    let (c,mut broker)=fixture_argument(0,false);
    let owner=c["plan"]["owner"].clone();
    let host=Host(owner.clone());
    broker.cancel(0,&owner,&host).unwrap();
    let pending=broker.store().snapshot().unwrap();
    let root=std::env::temp_dir().join(format!("foreground-revoke-{}",std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let endpoint=ipc::Endpoint::bind(&root.join("s")).unwrap();
    let local=LocalSupervisor::new(root.join("s"),peer(),c["plan"]["components"]["broker"].clone(),
        c["plan"]["components"]["supervisor"].clone()).unwrap();
    let mut physical=PhysicalClient::new(local,None,std::sync::Arc::new(||unreachable!()));
    let stalled=async {
        let (stream,_)=endpoint.listener.accept().await.unwrap();
        peer().verify(&stream).unwrap();
        let envelope=ipc::decode(&ipc::read_request_frame(&stream).await.unwrap()).unwrap();
        let bytes=climax_contracts::canonical::unhex(envelope["request_hex"].as_str().unwrap()).unwrap();
        let control=wire::decode(&bytes,"supervisor-request",false).unwrap();
        assert_eq!(control.value()["owner"],owner);
        assert_eq!(control.value()["action"],"cancel");
        let (notice,_)=endpoint.listener.accept().await.unwrap();
        peer().verify(&notice).unwrap();
        let issued=ipc::decode(&ipc::read_request_frame(&notice).await.unwrap()).unwrap();
        assert_eq!(issued["permit_sha256"],raw_digest(pending.operation(&owner).unwrap()
            .attempts()[0].permit().original_bytes()));
        stream // hold the reply past the scheduled yield
    };
    let (held,result)=tokio::time::timeout(Duration::from_millis(700),async {
        tokio::join!(stalled,maintenance_slice(physical.dispatch_idle_slice(&mut broker,&host,false)))
    }).await.unwrap();
    assert!(result.is_none());
    assert_eq!(broker.store().snapshot().unwrap(),pending);
    assert!(pending.operation(&owner).unwrap().cancel_requested());
    drop(held);drop(endpoint);fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn recovery_only_pump_observes_cleanup_after_incomplete_cancel_and_reopen() {
    use crate::physical_client::PhysicalClient;
    let (mut c, mut b) = fixture_argument(0, false);
    let owner = c["plan"]["owner"].clone();
    let host = Host(owner.clone());
    b.cancel(0, &owner, &host).unwrap();
    c["consumption"]["permit_digest"] = json!(digest("permit", &c["t1"]).unwrap());
    c["receipt"]["consumption_digest"] = json!(digest("consumption", &c["consumption"]).unwrap());
    let root = std::env::temp_dir().join(format!("cancel-reopen-{}",std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let endpoint = ipc::Endpoint::bind(&root.join("s")).unwrap();
    let mut ids=std::collections::HashSet::from(["policy-revocation-status".to_owned()]);
    for step in 0..3 {
        let complete=step==2;
        let mut pump = PhysicalClient::new(LocalSupervisor::new(root.join("s"), peer(),
            c["plan"]["components"]["broker"].clone(), c["plan"]["components"]["supervisor"].clone()).unwrap(), None, std::sync::Arc::new(||unreachable!()));
        let serve = async {
            let (stream, _) = endpoint.listener.accept().await.unwrap();
            peer().verify(&stream).unwrap();
            let raw = ipc::read_request_frame(&stream).await.unwrap();
            let envelope = ipc::decode(&raw).unwrap();
            let call = ipc::decode(&climax_contracts::canonical::unhex(
                envelope["request_hex"].as_str().unwrap()).unwrap()).unwrap();
            assert_eq!(call["owner"], owner);
            assert_eq!(call["attempt_id"], "attempt-a");
            assert_eq!(call["action"], if step==0 { "cancel" } else { "status" });
            if step==0 {
                assert_eq!(call["request_id"], "policy-revocation");
            } else {
                // A prior client cancel can already occupy the obvious status
                // ID. A still-incomplete observation must not stick to it.
                assert!(ids.insert(call["request_id"].as_str().unwrap().to_owned()));
            }
            let mut receipt=c["receipt"].clone();
            receipt["facts"]["command_exit_codes"]=json!([null]);
            if step==0 {
                let (notice,_)=endpoint.listener.accept().await.unwrap();
                peer().verify(&notice).unwrap();
                let stop=ipc::decode(&ipc::read_request_frame(&notice).await.unwrap()).unwrap();
                assert_eq!(stop["permit_sha256"],raw_digest(&canonical(&c["t1"]).unwrap()));
            }
            if !complete {
                for k in ["exit","output","cleanup","residue"] {receipt["facts"][k]=json!("unknown");}
                receipt["facts"]["cancel"]=json!("requested");
            } else {
                receipt["sequence"]=json!(3);
                receipt["facts"]["exit"]=json!("signal");
                receipt["facts"]["cancel"]=json!("confirmed");
            }
            let mut response=c["supervisor-response"].clone();
            for k in ["action","owner","request_id","attempt_id","cursor","plan_digest"] {
                response[k]=call[k].clone();
            }
            response["sequence"]=json!(if complete {8} else {4});
            response["state"]=json!(if complete {"exited"} else {"running"});
            response["disposition"]=json!(if step==0 {"cancel_requested"} else {"status"});
            response["receipt_digest"]=json!(digest("receipt",&receipt).unwrap());
            let reply=json!({"schema":"climax.local-reply/2","sender":envelope["recipient"],
                "recipient":envelope["sender"],"request_digest":raw_digest(&raw),"error":null,
                "floor":{"sequence":if complete {2} else {1},"digest":raw_digest(&raw)},
                "result":{"response":response,"receipt":receipt,"consumption":c["consumption"]}});
            ipc::write_frame(&stream,&canonical(&reply).unwrap()).await.unwrap();
        };
        let (result,())=tokio::time::timeout(std::time::Duration::from_secs(3),async {
            tokio::join!(pump.dispatch_idle_slice(&mut b,&host,false),serve)
        }).await.unwrap();
        let replies=result.unwrap();
        assert_eq!(replies[0]["dispatch"],"delivered","{replies:?}");
        let state=b.store().snapshot().unwrap();
        state.validate().unwrap();
        let op=state.operation(&owner).unwrap();
        assert!(op.cancel_requested());
        assert_eq!(op.attempts().len(),1);
        assert_eq!(op.terminal(),complete);
        assert_eq!(op.attempts()[0].receipt().unwrap().value()["facts"]["cancel"],
            if complete {"confirmed"} else {"requested"});
        b=Broker::new(MemoryStore::preview(state).unwrap());
    }
    assert!(tokio::time::timeout(std::time::Duration::from_millis(30),endpoint.listener.accept()).await.is_err());
    drop(endpoint);
    fs::remove_dir(root).unwrap();
}

#[tokio::test]
async fn queued_cancel_preempts_an_issued_cancel_after_its_notice() {
    check_stalled_cancel(false,true).await;
}

async fn check_stalled_cancel(retain_corpus_pi: bool, new_control: bool) {
    let (c, mut broker) = fixture_argument(0, retain_corpus_pi);
    let owner = c["plan"]["owner"].clone();
    let host = Host(owner.clone());
    broker.cancel(0, &owner, &host).unwrap();
    let pending = broker.store().snapshot().unwrap();
    let mut q = c["ingress-control"].clone();
    q["action"] = json!("cancel"); q["owner"] = owner.clone(); q["cursor"] = json!(0);
    let request = n::Record::from_value(q.clone(), "ingress-control").unwrap();
    let authorized = json!({"owner":owner,"request_id":q["request_id"],
        "cancel_requested":true,"termination_proven":false});
    let root = std::env::temp_dir().join(format!("stalled-cancel-{}-{new_control}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let endpoint = ipc::Endpoint::bind(&root.join("s")).unwrap();
    let mut local = LocalSupervisor::new(root.join("s"), peer(),
        c["plan"]["components"]["broker"].clone(), c["plan"]["components"]["supervisor"].clone()).unwrap();
    let priority=std::sync::Arc::new(tokio::sync::Notify::new());
    if new_control { local.queued_cancel=Some(priority.clone()); }
    let stall = async {
        let (stream, _) = endpoint.listener.accept().await.unwrap();
        peer().verify(&stream).unwrap();
        let raw = ipc::read_request_frame(&stream).await.unwrap();
        let envelope = ipc::decode(&raw).unwrap();
        let bytes = climax_contracts::canonical::unhex(envelope["request_hex"].as_str().unwrap()).unwrap();
        let control = wire::decode(&bytes,"supervisor-request",false).unwrap();
        assert_eq!(control.value()["request_id"], q["request_id"]);
        assert_eq!(control.value()["owner"], owner);
        assert_eq!(control.value()["action"], "cancel");
        if !retain_corpus_pi {
            let (signal, _) = endpoint.listener.accept().await.unwrap();
            peer().verify(&signal).unwrap();
            let frame = ipc::read_request_frame(&signal).await.unwrap();
            let permit = pending.operation(&owner).unwrap().attempts()[0].permit();
            assert_eq!(ipc::decode(&frame).unwrap(),json!({"schema":"climax.local-issued-stop/1",
                "sender":envelope["sender"],"recipient":envelope["recipient"],
                "permit_sha256":raw_digest(permit.original_bytes())}));
        } else {
            assert!(tokio::time::timeout(std::time::Duration::from_millis(50),
                endpoint.listener.accept()).await.is_err());
        }
        if new_control { priority.notify_one(); }
        tokio::time::sleep(std::time::Duration::from_millis(1250)).await;
        drop(stream);
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        // Intent must return after both complete sends even if there is no
        // competing control to wake the broker. Pi still needs its real reply.
        let limit=std::time::Duration::from_millis(if retain_corpus_pi {2500} else {700});
        let call=local.physical_authorized_control(&mut broker,&request,authorized.clone(),&host);
        let (result,())=tokio::join!(tokio::time::timeout(limit,call),stall);
        (result.unwrap(),())
    }).await.unwrap();
    if retain_corpus_pi {
        assert!(result.is_err(), "a retained Pi owner needs its physical response");
    } else {
        assert_eq!(result.unwrap(), json!({"authorization":authorized}));
    }
    assert_eq!(broker.store().snapshot().unwrap(),pending);
    assert!(!pending.operation(&owner).unwrap().terminal());
    assert!(pending.operation(&owner).unwrap().attempts()[0].receipt().is_none());
    drop(endpoint);fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn prestart_fence_reply_loss_resumes_the_original_and_both_legacy_labels() {
    for legacy in [None, Some("cancel-before-t1"), Some("revoked-before-t1")] {
        let (c, b) = fixture_argument(0, false);
        let owner = c["plan"]["owner"].clone();
        let host = Host(owner.clone());
        let mut state = b.store().snapshot().unwrap();
        state.operations.get_mut("operation-a").unwrap().attempts.clear();
        state.sequence = 10;
        state.nonces.clear();
        state.attempt_ids.clear();
        let mut b = Broker::new(MemoryStore::preview(state).unwrap());
        b.cancel(0, &owner, &host).unwrap();
        let mut q = c["ingress-control"].clone();
        q["action"] = json!("cancel");
        q["owner"] = owner.clone();
        q["cursor"] = json!(0);
        let request = n::Record::from_value(q.clone(), "ingress-control").unwrap();
        let authorized = json!({"owner":owner,"request_id":q["request_id"],
            "cancel_requested":true,"termination_proven":false});
        let root = std::env::temp_dir().join(format!("t0-fence-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let endpoint = ipc::Endpoint::bind(&root.join("s")).unwrap();
        let connect = || LocalSupervisor::new(root.join("s"), peer(),
            c["plan"]["components"]["broker"].clone(), c["plan"]["components"]["supervisor"].clone()).unwrap();
        let attempt = crate::production::attempt(&owner);
        let serve = async {
            let mut saved = Value::Null;
            for seq in 1..=6 {
                let (stream, _) = endpoint.listener.accept().await.unwrap();
                peer().verify(&stream).unwrap();
                let raw = ipc::read_request_frame(&stream).await.unwrap();
                let mut envelope = ipc::decode(&raw).unwrap();
                let mut reply = json!({"schema":"climax.local-reply/2","sender":c["plan"]["components"]["supervisor"],
                    "recipient":c["plan"]["components"]["broker"],"request_digest":raw_digest(&raw),
                    "floor":{"sequence":seq,"digest":raw_digest(&[seq])},"error":null,"result":null});
                if seq == 1 || seq == 3 {
                    let call = ipc::decode(&climax_contracts::canonical::unhex(envelope["request_hex"].as_str().unwrap()).unwrap()).unwrap();
                    assert_eq!(call["action"], "cancel");
                    assert_eq!(call["owner"], owner);
                    assert_eq!(call["attempt_id"], if seq==1 { legacy.unwrap_or(&attempt) } else { &attempt });
                    let mut response = c["supervisor-response"].clone();
                    for key in ["action","request_id","owner","attempt_id","plan_digest","cursor"] {
                        response[key] = call[key].clone();
                    }
                    response["sequence"] = json!(seq * 4);
                    response["state"] = json!("prepared");
                    response["disposition"] = json!("cancel_requested");
                    response["output"] = Value::Null;
                    response["output_digest"] = Value::Null;
                    response["receipt_digest"] = Value::Null;
                    reply["result"] = json!({"response":response,"receipt":null,"consumption":null});
                } else {
                    assert_eq!(envelope["kind"], if seq<=4 { "prestart" } else { "inspect_prestart" });
                    assert!(envelope["permit_hex"].is_null());
                    assert_eq!(envelope["disposition"], "cancelled_before_start");
                    if seq == 2 {
                        saved = json!({"schema":"climax.local-fence/2","request":envelope,
                            "writer":c["plan"]["components"]["supervisor"],"owner":owner,
                            "plan_digest":c["t0"]["plan_digest"],"t0_sequence":10,"sequence":seq,
                            "observed_ms":201,"no_consumption":true,"dispatch_fenced":true,
                            "cleanup":"proven","residue":"none"});
                        continue; // response dropped after the supervisor's original fence
                    }
                    envelope["kind"] = json!("prestart");
                    if ipc::matches_original_fence(&saved["request"], &envelope) {
                        reply["result"] = saved.clone();
                    } else {
                        reply["error"] = json!("binding_mismatch");
                    }
                }
                ipc::write_frame(&stream, &canonical(&reply).unwrap()).await.unwrap();
                if seq>=4 && reply["error"].is_null() { return raw_digest(&canonical(&saved).unwrap()); }
            }
            panic!("original fence never matched");
        };
        let client = async {
            let mut direct = connect();
            if let Some(label) = legacy {
                direct.control(&mut b, &owner, Command { action:"cancel",attempt:label,request_id:"historical",
                    nonce:None,actor:None,cursor:0,stdin:&[],pretty:false }, &host).await.unwrap_err();
            } else {
                direct.physical_authorized_control(&mut b,&request,authorized,&host).await.unwrap_err();
            }
            drop(direct);
            let pending=b.store().snapshot().unwrap();
            assert!(!pending.operation(&owner).unwrap().terminal());
            let mut reopened=Broker::new(MemoryStore::preview(pending).unwrap());
            let delivered=connect().dispatch_revocation_slice(&mut reopened,&host).await.unwrap();
            assert_eq!(delivered[0]["dispatch"],"delivered","{delivered:?}");
            let recovered=reopened.store().snapshot().unwrap();
            let op=recovered.operation(&owner).unwrap();
            assert!(op.attempts().is_empty() && op.terminal() && op.cancel_requested());
            let t2=op.settlement().unwrap().value();
            assert_eq!(t2["outcome"],"cancelled_not_started");
            assert_eq!(t2["prestart_evidence_digest"], digest("prestart",op.prestart().unwrap().value()).unwrap());
            assert!(t2["attempt_id"].is_null() && t2["receipt_digest"].is_null());
            t2["facts"]["absence_proof"].clone()
        };
        let (proof,settled)=tokio::time::timeout(std::time::Duration::from_secs(4),
            async { tokio::join!(serve,client) }).await.unwrap();
        assert_eq!(proof,settled);
        drop(endpoint);
        fs::remove_dir(&root).unwrap();
    }
}

#[tokio::test]
async fn cancellation_fence_receipt_settles_issued_owner_without_consumption() {
    check_issued_fence(false).await;
}

#[tokio::test]
async fn idle_issued_owner_recovers_a_lost_fence_reply_without_start_or_cancel() {
    check_issued_fence(true).await;
}

async fn check_issued_fence(idle: bool) {
    let (c, mut b) = fixture_argument(0, !idle);
    let owner = c["plan"]["owner"].clone();
    let h = Host(owner.clone());
    if !idle { b.cancel(0, &owner, &h).unwrap(); }
    assert_eq!(unobserved_issuance(&b.status(&owner, &h).unwrap()), idle);
    let pending_revision = b.store().snapshot().unwrap().revision();
    let root = std::env::temp_dir().join(format!("cancel-ipc-{idle}-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let endpoint = ipc::Endpoint::bind(&root.join("s")).unwrap();
    let mut local = LocalSupervisor::new(
        root.join("s"),
        peer(),
        c["plan"]["components"]["broker"].clone(),
        c["plan"]["components"]["supervisor"].clone(),
    )
    .unwrap();
    let serve = async {
        let mut proof = Value::Null;
        for seq in 1..=3 {
            let (stream, _) = endpoint.listener.accept().await.unwrap();
            peer().verify(&stream).unwrap();
            let raw = ipc::read_request_frame(&stream).await.unwrap();
            let q = ipc::decode(&raw).unwrap();
            let result = if seq == 2 {
                assert_eq!(q["kind"], "prestart");
                assert_eq!(q["disposition"], "cancelled_before_start");
                assert_eq!(q["permit_hex"], hex(&canonical(&c["t1"]).unwrap()));
                proof = json!({"schema":"climax.local-fence/2","request":q,"writer":c["plan"]["components"]["supervisor"],"owner":owner,"plan_digest":c["t0"]["plan_digest"],"t0_sequence":10,"sequence":seq,"observed_ms":201,"no_consumption":true,"dispatch_fenced":true,"cleanup":"proven","residue":"none"});
                if idle { continue; } // committed fence, lost IPC reply
                proof.clone()
            } else {
                let request = ipc::decode(
                    &climax_contracts::canonical::unhex(q["request_hex"].as_str().unwrap())
                        .unwrap(),
                )
                .unwrap();
                assert_eq!(
                    request["action"],
                    if seq == 1 && !idle { "cancel" } else { "status" }
                );
                let mut response = c["supervisor-response"].clone();
                for k in [
                    "owner",
                    "attempt_id",
                    "action",
                    "request_id",
                    "plan_digest",
                    "cursor",
                ] {
                    response[k] = request[k].clone();
                }
                response["sequence"] = json!(seq * 4);
                response["state"] = json!(if seq == 1 { "prepared" } else { "destroyed" });
                response["disposition"] = json!(if seq == 1 && !idle {
                    "cancel_requested"
                } else {
                    "status"
                });
                response["output"] = Value::Null;
                response["output_digest"] = Value::Null;
                let receipt = if seq == 1 {
                    Value::Null
                } else {
                    let mut r = c["receipt"].clone();
                    r["sequence"] = json!(8);
                    r["consumption_digest"] = Value::Null;
                    r["facts"] = json!({"start":"not_started","exit":"not_applicable","output":"proven","truncated":false,"cleanup":"proven","residue":"none","publication":"not_applicable","semantic":"not_required","cancel":"confirmed","absence_proof":raw_digest(&canonical(&proof).unwrap()),"transfer_receipt":null});
                    r
                };
                response["receipt_digest"] = if receipt.is_null() {
                    Value::Null
                } else {
                    json!(digest("receipt", &receipt).unwrap())
                };
                json!({"response":response,"receipt":receipt,"consumption":null})
            };
            let reply = json!({"schema":"climax.local-reply/2","sender":c["plan"]["components"]["supervisor"],"recipient":c["plan"]["components"]["broker"],"request_digest":raw_digest(&raw),"floor":{"sequence":seq,"digest":raw_digest(&[seq as u8])},"error":null,"result":result});
            ipc::write_frame(&stream, &canonical(&reply).unwrap())
                .await
                .unwrap();
        }
    };
    let cancel = async {
        if idle {
            let original = b.store().snapshot().unwrap();
            let first = local.fence_abandoned_slice(&mut b, &h).await.unwrap();
            assert_eq!(first[0]["dispatch"], "pending");
            assert_eq!(b.store().snapshot().unwrap(), original);
            b = Broker::new(MemoryStore::preview(original).unwrap());
            let next = local.fence_abandoned_slice(&mut b, &h).await.unwrap();
            assert_eq!(next[0]["dispatch"], "observed_issued", "{next:?}");
            assert!(local.fence_abandoned_slice(&mut b, &h).await.unwrap().is_empty());
            return Ok(json!({"broker":projection(&b.status(&owner, &h).unwrap())}));
        }
        local.control(&mut b, &owner, Command {
            action: "cancel", attempt: "attempt-a", request_id: "cancel", nonce: None,
            actor: None, cursor: 0, stdin: &[], pretty: false,
        }, &h).await
    };
    let (result, server) = tokio::join!(
        cancel,
        tokio::time::timeout(std::time::Duration::from_secs(5), serve)
    );
    let result = result.unwrap();
    server.unwrap();
    assert!(b.store().snapshot().unwrap().revision() > pending_revision);
    assert_eq!(result["broker"]["outcome"], "cancelled_not_started");
    assert_eq!(result["broker"]["terminal"], true);
    let op = b.status(&owner, &h).unwrap();
    assert_eq!(op.attempts().len(), 1);
    assert!(op.prestart().is_none());
    assert!(op.attempts()[0].consumption().is_none());
    assert_eq!(op.attempts()[0].permit().value(), &c["t1"]);
    assert!(op.cancel_requested());
    let final_state = b.store().snapshot().unwrap();
    final_state.validate().unwrap();
    // A late, correctly authorized cancellation cannot occupy the physical
    // lane behind this terminal receipt, even when the peer never responds.
    let mut q = c["ingress-control"].clone();
    q["action"] = json!("cancel"); q["owner"] = owner.clone(); q["cursor"] = json!(0);
    let request = n::Record::from_value(q.clone(), "ingress-control").unwrap();
    let authorized = json!({"owner":owner,"request_id":q["request_id"],
        "cancel_requested":true,"termination_proven":false});
    let late = tokio::time::timeout(std::time::Duration::from_millis(600),
        local.physical_authorized_control(&mut b, &request, authorized.clone(), &h)).await.unwrap().unwrap();
    assert_eq!(late["authorization"], authorized);
    assert!(late["physical"]["physical"].is_null());
    assert_eq!(late["physical"]["broker"]["settlement"], final_state.operation(&owner).unwrap().settlement().unwrap().value().clone());
    assert_eq!(local.physical_authorized_control(&mut b, &request, authorized, &Host(Value::Null))
        .await.unwrap_err(), "foreign_owner");
    assert_eq!(b.store().snapshot().unwrap(), final_state);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(25), endpoint.listener.accept()).await.is_err());
    drop(endpoint);
    fs::remove_dir(&root).unwrap();
}

#[tokio::test]
async fn idle_issued_owner_observes_a_consumed_start_without_stopping_it() {
    let (mut c, mut b) = fixture_argument(0, false);
    let owner = c["plan"]["owner"].clone();
    let h = Host(owner.clone());
    c["consumption"]["permit_digest"] = json!(digest("permit", &c["t1"]).unwrap());
    c["receipt"]["consumption_digest"] = json!(digest("consumption", &c["consumption"]).unwrap());
    c["receipt"]["facts"]["command_exit_codes"] = json!([null]);
    for field in ["exit", "output", "cleanup", "residue"] {
        c["receipt"]["facts"][field] = json!("unknown");
    }
    let root = std::env::temp_dir().join(format!("issued-status-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let endpoint = ipc::Endpoint::bind(&root.join("s")).unwrap();
    let mut local = LocalSupervisor::new(root.join("s"), peer(), c["plan"]["components"]["broker"].clone(),
        c["plan"]["components"]["supervisor"].clone()).unwrap();
    let original = b.store().snapshot().unwrap();
    let denied = local.fence_abandoned_slice(&mut b, &Host(Value::Null)).await.unwrap();
    assert_eq!(denied[0]["error"], "foreign_owner");
    assert_eq!(b.store().snapshot().unwrap(), original);
    let observe = async {
        let (stream, _) = endpoint.listener.accept().await.unwrap();
        peer().verify(&stream).unwrap();
        let frame = ipc::read_request_frame(&stream).await.unwrap();
        let envelope = ipc::decode(&frame).unwrap();
        let raw = climax_contracts::canonical::unhex(envelope["request_hex"].as_str().unwrap()).unwrap();
        let call = ipc::decode(&raw).unwrap();
        assert_eq!(call["action"], "status");
        assert_eq!(call["owner"], owner);
        assert_eq!(call["attempt_id"], c["t1"]["attempt_id"]);
        let mut response = c["supervisor-response"].clone();
        for key in ["action","request_id","owner","attempt_id","plan_digest","cursor"] {
            response[key] = call[key].clone();
        }
        response["state"] = json!("running");
        response["disposition"] = json!("status");
        response["sequence"] = json!(4);
        for key in ["output", "output_digest"] { response[key] = Value::Null; }
        response["receipt_digest"] = json!(digest("receipt", &c["receipt"]).unwrap());
        let reply = json!({"schema":"climax.local-reply/2","sender":envelope["recipient"],
            "recipient":envelope["sender"],"request_digest":raw_digest(&frame),
            "floor":{"sequence":1,"digest":raw_digest(b"status")},"error":null,
            "result":{"response":response,"receipt":c["receipt"],"consumption":c["consumption"]}});
        ipc::write_frame(&stream, &canonical(&reply).unwrap()).await.unwrap();
    };
    let (result, ()) = tokio::join!(local.fence_abandoned_slice(&mut b, &h), observe);
    let result = result.unwrap();
    assert_eq!(result[0]["dispatch"], "observed_issued", "{result:?}");
    let op = b.status(&owner, &h).unwrap();
    assert!(!op.cancel_requested() && !op.terminal());
    assert_eq!(op.attempts()[0].consumption().unwrap().value(), &c["consumption"]);
    assert!(local.fence_abandoned_slice(&mut b, &h).await.unwrap().is_empty());
    assert!(tokio::time::timeout(std::time::Duration::from_millis(25), endpoint.listener.accept()).await.is_err());
    drop(endpoint);
    fs::remove_dir(&root).unwrap();
}

// Exercise the private post-authorization seam, not a replacement grant path.
// The supervisor is an authenticated in-process IPC fixture; it launches no work.
struct CollectObservation {
    result: Result<Value>,
    before: crate::store::DomainState,
    after: crate::store::DomainState,
    authorized: Value,
    output: Value,
}

async fn collect_observation(exit: Option<Option<u8>>, foreign_response: bool) -> CollectObservation {
    collect_observation_argument(exit, foreign_response, 0).await
}
async fn collect_observation_argument(exit: Option<Option<u8>>, foreign_response: bool, argument_bytes: usize) -> CollectObservation {
    collect_exchange(exit, foreign_response, argument_bytes, None).await
}
async fn collect_exchange(exit: Option<Option<u8>>, foreign_response: bool, argument_bytes: usize,
                          rejection: Option<&str>) -> CollectObservation {
    collect_commands(exit, foreign_response, argument_bytes, rejection, false).await
}
async fn collect_commands(exit: Option<Option<u8>>, foreign_response: bool, argument_bytes: usize,
                          rejection: Option<&str>, continuation: bool) -> CollectObservation {
    let (mut c, mut b) = fixture_commands(argument_bytes, !continuation, if continuation {2} else {1});
    let owner = c["plan"]["owner"].clone();

    let mut q = c["ingress-control"].clone();
    q["action"] = json!("collect");
    q["request_id"] = json!("first-collect");
    let request = n::Record::from_value(q, "ingress-control").unwrap();
    let output = json!({"cursor":0,"next_cursor":1,"stdout_hex":hex(b"stdout\n"),
        "stderr_hex":hex(b"stderr\n"),"eof":exit.is_some_and(|code|code.is_some())});
    // fixture() deliberately changes the plan's clock skew. Rebind the synthetic
    // physical evidence to that exact resulting permit, not the corpus digest.
    c["consumption"]["permit_digest"] = json!(digest("permit", &c["t1"]).unwrap());
    c["receipt"]["consumption_digest"] = json!(digest("consumption", &c["consumption"]).unwrap());
    if let Some(code) = exit {
        c["receipt"]["facts"]["exit"] = json!(match code {
            Some(0) => "zero", Some(_) => "nonzero", None => "unknown",
        });
        c["receipt"]["facts"]["command_exit_codes"] = json!([code]);
        if continuation {
            c["receipt"]["facts"]["exit"] = json!("unknown");
        } else if code.is_none() {
            c["receipt"]["facts"]["output"] = json!("unknown");
            c["receipt"]["facts"]["cleanup"] = json!("unknown");
            c["receipt"]["facts"]["residue"] = json!("unknown");
        }
        for (stream, bytes) in [("stdout", b"stdout\n".as_slice()), ("stderr", b"stderr\n".as_slice())] {
            c["receipt"][stream] = json!({"retained_bytes":bytes.len(),"digest":raw_digest(bytes)});
        }
    }
    if rejection.is_some() && exit == Some(None) {
        let consumption = wire::record(c["consumption"].clone(), "consumption").unwrap();
        let receipt = wire::record(c["receipt"].clone(), "receipt").unwrap();
        let host = Host(owner.clone());
        let proof = Evidence { host: &host, consumption: Some(&consumption), receipt: Some(&receipt),
                               absence: None, prestart: None };
        let rev = b.store().snapshot().unwrap().revision();
        b.observe_consumption(rev, &owner, consumption.clone(), &proof).unwrap();
        b.settle(rev + 1, &owner, receipt.clone(), &proof).unwrap();
    }
    let before = b.store().snapshot().unwrap();
    let op = before.operation(&owner).unwrap();
    let authorized = json!({"owner":owner,"initiator":c["plan"]["identity"]["principal"],
        "plan":c["plan"],"receipt":op.attempts()[0].receipt().map(Record::value),
        "settlement":op.settlement().map(Record::value),"cursor":0});
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!("collect-ipc-{}-{}", std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let endpoint = ipc::Endpoint::bind(&root.join("s")).unwrap();
    let mut local = LocalSupervisor::new(root.join("s"), peer(),
        c["plan"]["components"]["broker"].clone(), c["plan"]["components"]["supervisor"].clone()).unwrap();
    let frames = std::cell::Cell::new(0);
    let serve = async {
        let (stream, _) = endpoint.listener.accept().await.unwrap();
        peer().verify(&stream).unwrap();
        let raw = ipc::read_request_frame(&stream).await.unwrap();
        frames.set(frames.get() + 1);
        let envelope = ipc::decode(&raw).unwrap();
        let call = ipc::decode(&climax_contracts::canonical::unhex(
            envelope["request_hex"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(call["action"], "collect");
        assert_eq!(call["owner"], owner);
        assert_eq!(call["attempt_id"], "attempt-a");
        assert_eq!(call["request_id"], "first-collect");
        let mut response = c["supervisor-response"].clone();
        for field in ["action", "request_id", "owner", "attempt_id", "plan_digest", "cursor"] {
            response[field] = call[field].clone();
        }
        if foreign_response { response["owner"]["operation_id"] = json!("another-operation"); }
        response["state"] = json!(if continuation { "unknown" } else if output["eof"] == true { "exited" } else { "running" });
        response["disposition"] = json!("collected");
        response["sequence"] = json!(4);
        response["output"] = output.clone();
        response["output_digest"] = json!(digest("output", &output).unwrap());
        response["receipt_digest"] = if exit.is_some() {
            json!(digest("receipt", &c["receipt"]).unwrap())
        } else { Value::Null };
        let result = json!({"response":response,
            "receipt":if exit.is_some(){c["receipt"].clone()}else{Value::Null},
            "consumption":if exit.is_some(){c["consumption"].clone()}else{Value::Null}});
        let reply = json!({"schema":"climax.local-reply/2",
            "sender":c["plan"]["components"]["supervisor"],"recipient":c["plan"]["components"]["broker"],
            "request_digest":raw_digest(&raw),"floor":{"sequence":1,"digest":raw_digest(b"collect-fixture")},
            "result":if rejection.is_some() {Value::Null} else {result},"error":rejection});
        ipc::write_frame(&stream, &canonical(&reply).unwrap()).await.unwrap();
    };
    let host = Host(owner.clone());
    let collect = async {
        let result = local.physical_authorized_control(&mut b, &request, authorized.clone(), &host).await;
        assert!(frames.get() > 0 || result.is_ok(), "collect refused before endpoint exchange: {result:?}");
        result
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5),
        async { tokio::join!(collect, serve) }).await.expect("one bounded collect round trip");
    assert_eq!(frames.get(), 1, "no extra query, prepare, start or retry");
    assert!(tokio::time::timeout(std::time::Duration::from_millis(20), endpoint.listener.accept()).await.is_err());
    let after = b.store().snapshot().unwrap();
    after.validate().unwrap();
    drop(endpoint);
    fs::remove_dir(&root).unwrap();
    CollectObservation { result, before, after, authorized, output }
}

#[tokio::test]
async fn collect_first_receipt_and_exit_match_output_for_success_and_failure() {
    for code in [0, 7] {
        let observed = collect_observation(Some(Some(code)), false).await;
        let result = observed.result.unwrap();
        let projected = &result["authorization"];
        let owner = &observed.authorized["owner"];
        let before = observed.before.operation(owner).unwrap();
        let after = observed.after.operation(owner).unwrap();
        assert!(before.settlement().is_none());
        assert!(before.attempts()[0].receipt().is_none());
        assert_eq!(projected["receipt"], *after.attempts()[0].receipt().unwrap().value(),
            "regression: the old first collect returned null alongside fresh output");
        assert_eq!(projected["settlement"], *after.settlement().unwrap().value());
        assert_eq!(projected["receipt"]["facts"]["command_exit_codes"], json!([code]));
        assert_eq!(projected["settlement"]["terminal"], true);
        assert_eq!(projected["settlement"]["outcome"] == "success", code == 0);
        for field in ["owner", "initiator", "plan", "cursor"] {
            assert_eq!(projected[field], observed.authorized[field], "public contract: {field}");
        }
        assert_eq!(projected.as_object().unwrap().len(), observed.authorized.as_object().unwrap().len());
        assert_eq!(result["physical"]["physical"]["response"]["output"], observed.output);
        // The existing native /2 verifier must see the exact same snapshot and
        // physical result. Do not infer success from bytes or a physical receipt.
        let mut request = json!({"schema":"climax.ingress-control/2","action":"collect",
            "owner":owner,"request_id":"first-collect","auth_evidence_ref":"auth-a","cursor":0,
            "actor":projected["initiator"]});
        let native = crate::native_inspection::observation(after, &request,
            result["physical"].get("physical")).unwrap();
        assert_eq!(native["inspection"]["receipt"], projected["receipt"]);
        assert_eq!(native["inspection"]["settlement"], projected["settlement"]);
        assert_eq!(native["inspection"]["output"], observed.output);
        request["owner"]["operation_id"] = json!("another-operation");
        assert!(crate::native_inspection::observation(after, &request,
            result["physical"].get("physical")).is_err());
    }
}

#[tokio::test]
async fn collect_during_interrupted_retirement_uses_the_committed_original() {
    // A real local IPC exchange produces the bound exit, streams and EOF.
    // Model loss of the physical retirement reply at the existing two commits.
    let observed = collect_observation(Some(Some(17)), false).await;
    let mut state = observed.after;
    let owner = observed.authorized["owner"].clone();
    let id = owner["operation_id"].as_str().unwrap().to_owned();
    let mut q = json!({"action":"collect","owner":owner,"cursor":0});
    assert!(state.control_diagnostic(&q).is_none());
    let diagnostic = crate::execution_diagnostic::project(state.operation(&owner).unwrap(),
        vec![observed.output.clone()]).unwrap();
    let before = state.clone();
    state.diagnostics.insert(id,diagnostic);
    before.validate_retained_successor(&state).unwrap();
    let mut control = q.clone();
    control["action"] = json!("cancel");
    assert!(state.control_diagnostic(&control).is_none());
    control = q.clone();
    control["delivery_ack"] = json!("a".repeat(64));
    assert!(state.control_diagnostic(&control).is_none());
    for overlap in [true, false] {
        assert_eq!(state.operation(&owner).is_ok(), overlap);
        let snapshot = state.clone();
        let read = |request: &Value| crate::execution_diagnostic::response(
            state.control_diagnostic(request).expect("must not reopen retired Supervisor output"),request).unwrap();
        q["cursor"] = json!(0);
        let first = read(&q);
        assert_eq!(first["owner"],owner);
        assert_eq!(first["output"],observed.output);
        assert_eq!(first["exit_code"],17);
        assert!(first.get("receipt").is_none() && first.get("settlement").is_none());
        q["cursor"] = json!(1);
        assert_eq!(read(&q)["output"],json!({"cursor":1,"next_cursor":1,
            "stdout_hex":"","stderr_hex":"","eof":true}));
        let mut foreign = q.clone();
        foreign["owner"]["store_uuid"] = json!("foreign");
        assert!(state.control_diagnostic(&foreign).is_none());
        assert_eq!(state,snapshot);
        if overlap {
            state.discard_result(&owner).unwrap();
            snapshot.validate_retained_successor(&state).unwrap();
        }
    }
}

#[tokio::test]
async fn live_tail_preserves_the_provisional_receipt_and_nonterminal_settlement() {
    let observed = collect_exchange(Some(None), false, 0, Some("output_pending")).await;
    assert_eq!(observed.authorized["settlement"]["terminal"], false);
    assert_eq!(observed.authorized["receipt"]["facts"]["output"], "unknown");
    assert_eq!(observed.result.unwrap(), json!({"authorization":observed.authorized,"output_pending":true}));
    assert_eq!(observed.after, observed.before);
}

#[tokio::test]
async fn only_live_tail_returns_the_authorized_original_without_an_output_page() {
    for code in ["output_pending", "outcome_unknown", "history_unavailable", "binding_mismatch"] {
        let observed = collect_exchange(None, false, 0, Some(code)).await;
        if code == "output_pending" {
            let result = observed.result.unwrap();
            assert_eq!(result["output_pending"], true);
            let value = &result["authorization"];
            assert_eq!(value, &observed.authorized);
            assert!(value.get("output").is_none());
            assert!(value["receipt"].is_null() && value["settlement"].is_null());
        } else {
            assert_eq!(observed.result.unwrap_err(), format!("endpoint_rejected:{code}"));
        }
        assert_eq!(observed.after, observed.before);
    }
}

#[tokio::test]
async fn collect_pending_without_receipt_does_not_invent_an_exit_or_settlement() {
    let observed = collect_observation(None, false).await;
    let result = observed.result.unwrap();
    assert_eq!(result["authorization"], observed.authorized);
    assert!(result["authorization"]["receipt"].is_null());
    assert!(result["authorization"]["settlement"].is_null());
    assert_eq!(result["physical"]["physical"]["response"]["output"], observed.output);
    assert_eq!(observed.output["eof"], false);
    assert_eq!(observed.after, observed.before);
}

#[tokio::test]
async fn continuation_unknown_releases_only_the_proven_physical_slot() {
    let observed = collect_commands(Some(Some(0)), false, 0, None, true).await;
    let result = observed.result.unwrap();
    assert_eq!(result["physical"]["physical"]["response"]["output"]["eof"], true);
    let mut state = observed.after;
    let op = state.operations["operation-a"].clone();
    assert_eq!(op.plan().value()["invocation"]["commands"].as_array().unwrap().len(), 2);
    assert_eq!(op.outcome(), "outcome_unknown");
    assert!(!op.terminal());
    assert_eq!(op.settlement().unwrap().value()["facts"]["command_exit_codes"], json!([0]));
    state.require_physical_slot(op.plan(), None).unwrap();
    assert!(state.physically_quiescent());
    for defect in ["missing", "mismatched", "unclean"] {
        let mut blocked = op.clone();
        let a = blocked.attempts.last_mut().unwrap();
        let mut receipt = a.receipt.as_ref().unwrap().value().clone();
        let mut t2 = a.settlement.as_ref().unwrap().value().clone();
        match defect {
            "missing" => a.receipt = None,
            "mismatched" => t2["receipt_digest"] = json!("0".repeat(64)),
            _ => {
                receipt["facts"]["cleanup"] = json!("unknown");
                receipt["facts"]["residue"] = json!("unknown");
                t2["facts"] = receipt["facts"].clone();
                t2["receipt_digest"] = json!(n::digest_v2("receipt", &receipt).unwrap());
                a.receipt = Some(wire::record(receipt, "receipt").unwrap());
            }
        }
        a.settlement = Some(wire::record(t2, "t2").unwrap());
        blocked.settlement = a.settlement.clone();
        state.operations.insert("operation-a".into(), blocked);
        assert_eq!(state.require_physical_slot(op.plan(), None), Err("physical_owner_busy".into()), "{defect}");
    }
}

#[tokio::test]
async fn collect_unknown_receipt_remains_outcome_unknown_with_null_exit_code() {
    let observed = collect_observation(Some(None), false).await;
    let result = observed.result.unwrap();
    assert_eq!(result["authorization"]["receipt"]["facts"]["exit"], "unknown");
    assert_eq!(result["authorization"]["receipt"]["facts"]["command_exit_codes"], json!([null]));
    assert_eq!(result["authorization"]["settlement"]["outcome"], "outcome_unknown");
    assert_eq!(result["authorization"]["settlement"]["terminal"], false);
    assert_eq!(result["physical"]["physical"]["response"]["output"]["eof"], false);
}

#[tokio::test]
async fn collect_foreign_physical_owner_is_rejected_without_projecting_or_mutating() {
    let observed = collect_observation(Some(Some(0)), true).await;
    assert_eq!(observed.result.unwrap_err(), "binding_mismatch");
    assert_eq!(observed.after, observed.before);
}

#[tokio::test]
async fn collect_native_authorization_failure_never_reaches_physical_projection() {
    let (c, mut b) = fixture();
    let before = b.store().snapshot().unwrap();
    let mut q = c["ingress-control"].clone();
    q["action"] = json!("collect");
    let request = n::Record::from_value(q, "ingress-control").unwrap();
    let evidence = n::Record::from_value(c["signed-evidence"].clone(), "signed-evidence").unwrap();
    // This fixture has no selected native authorization policy. The public
    // entrance must reject before the post-authorization helper or any socket.
    let mut local = LocalSupervisor::new(std::env::temp_dir().join("no-collect-endpoint"), peer(),
        c["plan"]["components"]["broker"].clone(), c["plan"]["components"]["supervisor"].clone()).unwrap();
    let result = local.control_authorized_online(&mut b, &request, &evidence,
        climax_contracts::authorization::Time { now_ms: 300, skew_ms: 0 },
        &Host(c["plan"]["owner"].clone())).await;
    assert_eq!(result.unwrap_err(), "not_initialized");
    assert_eq!(b.store().snapshot().unwrap(), before);
}

#[test]
fn repeated_pending_cancellation_rechecks_authority_without_new_revision() {
    let (c, mut broker) = fixture();
    let owner = c["plan"]["owner"].clone();
    let host = Host(owner.clone());
    broker.cancel(0, &owner, &host).unwrap();
    let cancelled = broker.store().snapshot().unwrap();
    assert!(cancelled.operations()["operation-a"].cancel_requested());
    for _ in 0..50 {
        broker.cancel(cancelled.revision(), &owner, &host).unwrap();
    }
    assert_eq!(broker.store().snapshot().unwrap(), cancelled);
    assert_eq!(broker.cancel(cancelled.revision(), &owner, &Host(Value::Null)), Err("foreign_owner"));
    assert_eq!(broker.store().snapshot().unwrap(), cancelled);
    assert!(cancelled.operations()["operation-a"].attempts()[0].receipt().is_none());
    assert!(!cancelled.operations()["operation-a"].terminal());
}

#[tokio::test]
async fn retry_collection_native_adapter_persists_observed_floor_atomically() {
    use crate::retry_collection::tests as r;
    let initial=r::original();let f=r::fence(&initial);
    let owner=initial.operations["operation-a"].plan().value()["owner"].clone();
    let components=initial.operations["operation-a"].plan().value()["components"].clone();
    let mut broker=Broker::new(MemoryStore::preview(initial.clone()).unwrap());
    let host=r::Host {owner:owner.clone(),allowed:true};
    let root=std::env::temp_dir().join(format!("rca-{}",std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let endpoint=ipc::Endpoint::bind(&root.join("s")).unwrap();
    let mut local=LocalSupervisor::new(root.join("s"),peer(),components["broker"].clone(),components["supervisor"].clone()).unwrap();
    let serve=async {
        let (stream,_)=endpoint.listener.accept().await.unwrap();peer().verify(&stream).unwrap();
        let raw=ipc::read_request_frame(&stream).await.unwrap();let call=ipc::decode(&raw).unwrap();
        assert_eq!(call,f["request"],"exact original native fence request");
        ipc::write_frame(&stream,&canonical(&json!({"schema":"climax.local-reply/1",
            "sender":components["supervisor"],"recipient":components["broker"],
            "request_digest":raw_digest(&raw),"floor":r::floor(),"error":null,"result":f})).unwrap()).await.unwrap();
    };
    let (result,())=tokio::time::timeout(std::time::Duration::from_secs(5),
        async {tokio::join!(local.authorize_retry(&mut broker,&owner,"retry-actor",&host),serve)}).await.unwrap();
    result.unwrap();let after=broker.store().snapshot().unwrap();
    assert_eq!(after.revision(),1);let row=after.output_collections.values().next().unwrap();
    assert_eq!(row["receipt_sha256"],raw_digest(&canonical(&f).unwrap()));
    assert_eq!(row["floor_sha256"],raw_digest(&canonical(&r::floor()).unwrap()));
    assert_eq!(after.operations["operation-a"].t0(),initial.operations["operation-a"].t0());
    assert!(after.operations["operation-a"].attempts()[0].receipt().is_none());
    drop(endpoint);fs::remove_dir(root).unwrap();
}
#[tokio::test]
async fn retry_collection_legacy_backfill_is_bounded_original_and_never_issues_work() {
    use crate::retry_collection::tests as r;
    let initial=r::original();let f=r::fence(&initial);let proof=r::recovery(&initial,&f);
    let owner=proof.owner.clone();let components=initial.operations["operation-a"].plan().value()["components"].clone();
    let mut legacy=initial.clone();
    legacy.operations.get_mut("operation-a").unwrap().attempts[0].recoveries.push(proof);
    let mut broker=Broker::new(MemoryStore::preview(legacy.clone()).unwrap());
    let host=r::Host {owner:owner.clone(),allowed:true};
    let root=std::env::temp_dir().join(format!("rcb-{}",std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let endpoint=ipc::Endpoint::bind(&root.join("s")).unwrap();
    let mut local=LocalSupervisor::new(root.join("s"),peer(),components["broker"].clone(),components["supervisor"].clone()).unwrap();
    for pass in 0..2 {
        let serve=async {
            for index in 0..if pass==0 {2}else{1} {
                let (stream,_)=endpoint.listener.accept().await.unwrap();peer().verify(&stream).unwrap();
                let raw=ipc::read_request_frame(&stream).await.unwrap();let call=ipc::decode(&raw).unwrap();
                let is_fence=pass==0 && index==0;
                if is_fence {assert_eq!(call,f["request"]);}
                else {
                    assert_eq!(call["schema"],"climax.local-call/1");
                    let q=ipc::decode(&climax_contracts::canonical::unhex(call["request_hex"].as_str().unwrap()).unwrap()).unwrap();
                    assert_eq!(q["action"],"collect");assert_eq!(q["owner"],owner);
                    assert_eq!(q["attempt_id"],"attempt-a");assert!(q["permit_hex"].is_null());
                }
                ipc::write_frame(&stream,&canonical(&json!({"schema":"climax.local-reply/1",
                    "sender":components["supervisor"],"recipient":components["broker"],"request_digest":raw_digest(&raw),
                    "floor":r::floor(),"error":if is_fence {Value::Null}else{json!("outcome_unknown")},
                    "result":if is_fence {f.clone()}else{Value::Null}})).unwrap()).await.unwrap();
            }
        };
        let command=Command {action:"collect",attempt:"attempt-a",request_id:"legacy-collect",
            nonce:None,actor:None,cursor:0,stdin:&[],pretty:false};
        let (result,())=tokio::time::timeout(std::time::Duration::from_secs(5),
            async {tokio::join!(local.control(&mut broker,&owner,command,&host),serve)}).await.unwrap();
        assert_eq!(result.unwrap_err(),"endpoint_rejected:outcome_unknown");
        let after=broker.store().snapshot().unwrap();assert_eq!(after.revision(),1);
        assert_eq!(after.operations,legacy.operations);assert_eq!(after.output_collections.len(),1);
        assert!(crate::output_collection::retirement(&after,&owner).unwrap().is_none());
    }
    drop(endpoint);fs::remove_dir(root).unwrap();
}

#[tokio::test]
async fn collect_large_admitted_invocation_stays_inside_public_frame() {
    let observed = collect_observation_argument(Some(Some(0)), false, 45_000).await;
    let result = observed.result.unwrap();
    let raw = canonical(&json!({"result": result, "error": null})).unwrap();
    eprintln!("native collect reply: {} bytes; client frame limit: 262144", raw.len());
    assert!(raw.len() <= 262_144, "native collect reply is {} bytes", raw.len());
    assert_eq!(result["authorization"]["plan"]["invocation"]["commands"][0]["argv"]
        .as_array().unwrap().last().unwrap().as_str().unwrap().len(), 45_000);
    assert_eq!(result["physical"]["physical"]["response"]["output"], observed.output);
    assert_eq!(result["authorization"]["receipt"]["facts"]["cleanup"], "proven");
}
