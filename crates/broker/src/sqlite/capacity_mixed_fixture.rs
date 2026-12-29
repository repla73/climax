//! Test-only real Broker admission inputs. No dispatch, privilege or capacity bypass.
//! The MemoryStore test verifies the constructor only, never physical admission.
use super::*;
use crate::{broker::{Admission,Broker},plan::{CheckStage,Control,CurrentFacts,HostAuthority,ResolvedPlan,Resolution,RecoveryProof},store::DomainStore};
use std::sync::{Arc,Barrier,mpsc};

pub(super) struct Contender {pub index:usize,raw:Vec<u8>,retry:Record,host:Host}
struct Host {plan:Value,id:String,approval:Option<String>}
impl HostAuthority for Host {
    fn authenticate_retry(&self,r:&Record,raw:&[u8])->Result<()> {
        let q:Value=serde_json::from_slice(raw).map_err(|_|"fixture_request")?;
        if q["retry"]!=*r.value() || q["retry"]["principal"]!=self.plan["identity"]["principal"] {
            return Err("fixture_authority".into());
        }
        Ok(())
    }
    fn resolve(&self,_:&Record)->Result<Resolution> {
        Ok(Resolution {operation_id:self.id.clone(),identity:self.plan["identity"].clone(),
            authority:self.plan["authority"].clone(),components:self.plan["components"].clone(),
            material_inputs:self.plan["material_inputs"].clone(),
            executable_digests:self.plan["invocation"]["commands"].as_array().unwrap().iter()
                .map(|c|c["executable_digest"].as_str().unwrap().to_owned()).collect(),
            locks:json!([]),now_ms:self.plan["created_ms"].as_i64().unwrap()})
    }
    fn current(&self,_:&ResolvedPlan,l:&Value,_:CheckStage)->Result<CurrentFacts> {
        Ok(CurrentFacts {identity:self.plan["identity"].clone(),authority:self.plan["authority"].clone(),
            components:self.plan["components"].clone(),material_inputs:self.plan["material_inputs"].clone(),
            locks:l.clone(),now_ms:self.plan["created_ms"].as_i64().unwrap(),trusted_time:true,ready:true,
            approval_plan_digest:self.approval.clone(),delegation:None,max_permit_lifetime_ms:3000})
    }
    fn authorize_control(&self,_:&ResolvedPlan,_:Control)->Result<()> {Err("fixture_unused".into())}
    fn verify_evidence(&self,_:&ResolvedPlan,_:&Record)->Result<()> {Err("fixture_unused".into())}
    fn compare_legacy(&self,_:&Record,_:&[u8])->Result<bool> {Err("fixture_unused".into())}
    fn verify_absence(&self,_:&ResolvedPlan,_:&RecoveryProof)->Result<()> {Err("fixture_unused".into())}
    fn authorize_retry_actor(&self,_:&ResolvedPlan,_:&str)->Result<()> {Err("fixture_unused".into())}
}
fn contender(index:usize)->Contender {
    assert!(index<16);let f=fixtures();let plan=f[if index%2==0{"plan"}else{"admin-plan"}].clone();
    let mut q=f["public-request"].clone();
    q["target_identity"]=plan["identity"].clone();q["bounds"]=plan["bounds"].clone();
    q["invocation"]=plan["invocation"].clone();
    q["retry"]["principal"]=plan["identity"]["principal"].clone();
    q["retry"]["scope"]=plan["bounds"]["scope"].clone();
    q["retry"]["key"]=json!(format!("mixed-capacity-{index:02}"));
    let retry=Record::from_value(q["retry"].clone(),"retry_identity").unwrap();
    let raw=canonical(&q).unwrap();
    let request=Record::from_value(q,"public-request").unwrap();
    let mut host=Host{plan,id:format!("mixed-original-{index:02}"),approval:None};
    if host.plan["authority"]["approval"]=="exact_plan" {
        // Model the corpus's explicit approval for this exact resolved request,
        // not any future plan passed to current(). No workload is dispatched.
        let resolved=ResolvedPlan::resolve(request.clone(),&host.resolve(&request).unwrap()).unwrap();
        host.approval=Some(resolved.digest());
    }
    Contender {index,raw,retry,host}
}
/// Sixteen genuinely simultaneous input producers. The real broker serializes
/// their transactions; ordering is fixed so the admitted prefix mixes both routes.
pub(super) fn contenders()->Vec<Contender> {
    let barrier=Arc::new(Barrier::new(16));let (tx,rx)=mpsc::sync_channel(16);let mut workers=vec![];
    for index in 0..16 {
        let b=barrier.clone();let tx=tx.clone();
        workers.push(std::thread::spawn(move||{let request=contender(index);b.wait();tx.send(request).unwrap();}));
    }
    drop(tx);let mut out=rx.into_iter().collect::<Vec<_>>();
    for worker in workers {worker.join().unwrap();}
    assert_eq!(out.len(),16);out.sort_by_key(|c|c.index);out
}
impl Contender {
    pub(super) fn admit<S:DomainStore>(&self,broker:&mut Broker<S>)->Result<Admission> {
        let revision=broker.store().snapshot()?.revision();
        broker.admit(revision,&self.retry,&self.raw,&self.host)
    }
}
#[test]
fn mixed_contender_constructor_uses_real_broker_original_bindings() {
    assert!(!rustix::process::geteuid().is_root());
    let f=fixtures();let owner=Record::from_value(f["plan"]["components"]["broker"].clone(),"component").unwrap();
    let mut broker=Broker::new(MemoryStore::new(owner,vec![],true).unwrap());
    let empty=broker.store().snapshot().unwrap();
    let mut denied=contender(1);denied.host.approval=None;
    assert_eq!(denied.admit(&mut broker),Err("authority_denied".into()));
    assert_eq!(broker.store().snapshot().unwrap(),empty);
    denied.host.approval=Some("0".repeat(64));
    assert_eq!(denied.admit(&mut broker),Err("authority_denied".into()));
    assert_eq!(broker.store().snapshot().unwrap(),empty);
    let requests=contenders();let mut slots=std::collections::BTreeSet::new();
    for pair in requests.chunks_exact(2) {
        // Each pair tests both original-binding constructors and exact retries.
        // A new contender on the occupied physical owner cannot receive a T0.
        let mut broker=Broker::new(MemoryStore::new(empty.broker().clone(),vec![],true).unwrap());
        for request in pair {
            assert!(matches!(request.admit(&mut broker).unwrap(),Admission::Reserved{..}));
            let state=broker.store().snapshot().unwrap();let op=&state.operations()[&request.host.id];
            let binding=capacity::original(op);let expected=if request.index%2==0{"ordinary"}else{"admin"};
            assert_eq!(binding["route"],expected);assert_eq!(binding["operation_id"],request.host.id);
            assert_eq!(binding["native_owner"],request.host.plan["components"][if expected=="admin"{"helper"}else{"supervisor"}]);
            assert!(slots.insert(op.t0().value()["retry_slot"].as_str().unwrap().to_owned()));
        }
        let before=broker.store().snapshot().unwrap();
        for request in pair {
            assert!(matches!(request.admit(&mut broker).unwrap(),Admission::Existing{..}));
            let other=&requests[(request.index+2)%requests.len()];
            assert_eq!(other.admit(&mut broker),Err("physical_owner_busy".into()));
        }
        assert_eq!(broker.store().snapshot().unwrap(),before);
    }
    assert_eq!(slots.len(),16);
    eprintln!("MIXED_CONSTRUCTOR callers=16 ordinary=8 admin=8 real_broker=true physical_capacity=false migration_eligibility=false");
}

// The child owns actual SQL. Parent only provisions custody/policy and later
// verifies the stopped source through the protected migration adapter.
pub(super) fn seed(state:&Path,broker:Record) {
    let mut store=SqliteStore::create_historical_fixture(&state.join("broker"),broker).unwrap();
    let snapshot=store.snapshot().unwrap();let native=store.floor().unwrap();
    let floor=json!({"revision":native.revision,"sequence":native.sequence,"claims":native.claims,"attempts":native.attempts,"digest":native.digest});
    let history=store.legacy_history_proof(&native).unwrap();let measurement=store.storage_observation().unwrap();
    let usage=capacity::usage(&snapshot,&floor,codec::encode(&snapshot).unwrap().len(),&limits()).unwrap();
    let uid=rustix::process::getuid().as_raw();let gid=rustix::process::getgid().as_raw();
    save(&state.join("broker-floor.json"),&floor,uid,gid,0o600);
    save(&state.join("seed-usage.json"),&usage,uid,gid,0o600);
    save(&state.join("legacy-seed.json"),&json!({"measurement":measurement,
        "history_sha256":raw_digest(&canonical(&history).unwrap())}),uid,gid,0o600);
}
/// Bound collection by the exact caller count, not channel closure: workers
/// deliberately retain their sender while awaiting the coordinator's outcome.
fn waiting_contenders()->(Vec<(Contender,mpsc::SyncSender<()>)>,Vec<std::thread::JoinHandle<()>>) {
    let barrier=Arc::new(Barrier::new(16));let (tx,rx)=mpsc::sync_channel(16);let mut workers=vec![];
    for index in 0..16 {let tx=tx.clone();let barrier=barrier.clone();
        workers.push(std::thread::spawn(move||{let request=contender(index);let (done,wait)=mpsc::sync_channel(1);
            barrier.wait();tx.send((request,done)).unwrap();wait.recv_timeout(std::time::Duration::from_secs(60)).unwrap();}));
    }
    drop(tx);let deadline=std::time::Instant::now()+std::time::Duration::from_secs(10);
    let mut requests=Vec::with_capacity(16);
    for _ in 0..16 {requests.push(rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())).expect("all sixteen requests before acknowledgements"));}
    assert!(matches!(rx.try_recv(),Err(mpsc::TryRecvError::Empty)));
    requests.sort_by_key(|(r,_)|r.index);(requests,workers)
}
#[test]
fn mixed_waiter_queue_receives_all_before_acknowledgement() {
    assert!(!rustix::process::geteuid().is_root());
    let (requests,workers)=waiting_contenders();
    assert_eq!(requests.len(),16);assert_eq!(workers.len(),16);
    assert!(workers.iter().all(|worker|!worker.is_finished()));
    for (index,(request,done)) in requests.into_iter().enumerate() {
        assert_eq!(request.index,index);done.send(()).unwrap();
    }
    for worker in workers {worker.join().unwrap();}
}

pub(super) fn native_admit(state:&Path,identity:Record) {
    assert!(!rustix::process::geteuid().is_root());
    let open=||Durable::open_capacity_checked(state,&identity,false,||Ok(())).unwrap();
    let mut broker=Broker::new(open());let mut admitted=vec![];let mut refused=vec![];
    let (requests,workers)=waiting_contenders();
    for (request,done) in requests {
        let before=broker.store().snapshot().unwrap();
        match request.admit(&mut broker) {
            Ok(Admission::Reserved{..})=>{
                assert!(request.index<3,"must respect the immutable owner cap, not fill disk");
                let after=broker.store().snapshot().unwrap();let op=&after.operations()[&request.host.id];
                let original=capacity::original(op);let record=Client::lookup("broker","operation",original.clone()).unwrap();
                assert_eq!(record["state"],"admitted");
                admitted.push(json!({"index":request.index,"original":original,"record":record}));
            },
            Err(error)=>{assert!(request.index>=3);assert_eq!(error,"capacity_refused");
                assert_eq!(broker.store().snapshot().unwrap(),before);
                refused.push(json!({"index":request.index,"error":error,"before_revision":before.revision()}));},
            other=>panic!("unexpected admission outcome: {other:?}"),
        }
        done.send(()).unwrap();
    }
    for worker in workers {worker.join().unwrap();}
    assert_eq!(admitted.len(),3);assert_eq!(refused.len(),13);
    let expected=broker.store().snapshot().unwrap();
    let uid=rustix::process::getuid().as_raw();let gid=rustix::process::getgid().as_raw();
    let floor=climax_ipc::production::load(&state.join("broker-floor.json")).unwrap();
    let receipt=json!({"callers":16,"granted":3,"refused":13,"admitted":admitted,"refusals":refused,"floor":floor,
        "expected_hex":climax_contracts::canonical::hex(&codec::encode(&expected).unwrap())});
    save(&state.join("mixed-admission.json"),&receipt,uid,gid,0o600);
}

fn admitted_state(state:&Path)->(Value,DomainState) {
    let receipt=climax_ipc::production::load(&state.join("mixed-admission.json")).unwrap();
    let expected=codec::decode(&climax_contracts::canonical::unhex(receipt["expected_hex"].as_str().unwrap()).unwrap()).unwrap();
    (receipt,expected)
}

pub(super) fn interrupt_transfer(state:&Path,identity:Record) {
    let (receipt,expected)=admitted_state(state);
    let mut owner=Durable::open_capacity_checked(state,&identity,false,||Ok(())).unwrap();
    assert_eq!(owner.snapshot().unwrap(),expected);
    let operation=&receipt["admitted"][0]["original"]["operation_id"];
    let operation=operation.as_str().unwrap();
    assert_eq!(capacity::original(&expected.operations()[operation]),receipt["admitted"][0]["original"]);
    owner.transaction(expected.revision(),|next|{
        next.operations.get_mut(operation).unwrap().cancel_requested=true;Ok(())
    }).unwrap();
    panic!("required mixed transfer interruption did not fire");
}

pub(super) fn recover_transfer(state:&Path,identity:Record) {
    let (receipt,mut expected)=admitted_state(state);
    let admitted=receipt["admitted"].as_array().unwrap();
    let interrupted=&admitted[0]["original"];
    let operation=interrupted["operation_id"].as_str().unwrap();
    expected.operations.get_mut(operation).unwrap().cancel_requested=true;
    expected.revision+=1;
    let owner=Durable::open_capacity_checked(state,&identity,false,||Ok(())).unwrap();
    assert_eq!(owner.snapshot().unwrap(),expected);
    for row in admitted {
        let now=Client::lookup("broker","operation",row["original"].clone()).unwrap();
        for field in ["key","original","policy_sha256","profile","native_binding","allocation_binding"] {
            assert_eq!(now[field],row["record"][field]);
        }
        assert_eq!(now["state"],"admitted");
        if row["original"]==*interrupted {
            assert!(now["transfer"].is_null());
            assert_eq!(now["reconciliation"]["original"],*interrupted);
            assert_eq!(now["reconciliation"]["outcome"],"pending");
            for (after,before) in now["parts"].as_array().unwrap().iter()
                .zip(row["record"]["parts"].as_array().unwrap()) {
                assert_eq!(after["identity"],before["identity"]);
                assert_eq!(after["bytes"],before["bytes"]);
                if after["store"]=="broker" {
                    assert_eq!(after["remaining"].as_u64().unwrap()+after["consumed"].as_u64().unwrap(),
                        after["bytes"].as_u64().unwrap());
                    assert_eq!(after["consumed_slots"]["events"].as_u64().unwrap(),
                        before["consumed_slots"]["events"].as_u64().unwrap()+1);
                } else {assert_eq!(after,before);}
            }
        } else {assert_eq!(now,row["record"],"another original's credit changed");}
    }
    let selected=climax_ipc::production::load(&state.join("broker-floor.json")).unwrap();
    let floor=crate::production::minimum(&selected).unwrap();
    let measured=owner.storage_observation().unwrap();assert_eq!(measured["files"]["broker.sqlite3-wal"]["bytes"],0);
    drop(owner);
    let inspection=SqliteStore::inspect_legacy_stopped(&state.join("broker"),&identity,&floor,139*1048576+64).unwrap();
    let history=inspection.report["history"].clone();inspection.check().unwrap();drop(inspection);
    assert_eq!(history["history"]["row_count"].as_u64().unwrap(),expected.revision()+1);
    let output=json!({"callers":receipt["callers"],"granted":receipt["granted"],
        "refused":receipt["refused"],"admitted":admitted,"refusals":receipt["refusals"],
        "actual_broker_admission":true,"actual_helper":true,"shared_policy":Runtime::open().unwrap().value()["book"],
        "reconciled_original":interrupted,"failed_transfer_restart":true,
        "expected_hex":climax_contracts::canonical::hex(&codec::encode(&expected).unwrap()),"history":history,
        "measurement":measured,"floor":selected,"reopened_same_originals":true,"conversion_performed":false,
        "migration_eligibility_verified":false,"peer_sql_executed":false});
    let uid=rustix::process::getuid().as_raw();let gid=rustix::process::getgid().as_raw();
    save(&state.join("mixed-result.json"),&output,uid,gid,0o600);
}

pub(super) fn migration_domains(base:&Path,state:&Path,uid:u32,gid:u32,stores:&mut Vec<Value>,profiles:&mut Vec<Value>) {
    let candidate=state.join(".broker-migration-mixed-eligibility");directory(&candidate,uid,gid,0o700);
    for (name,bytes) in [("FORMAT",b"climax.broker-store/2\n".as_slice()),("writer.lock",b""),("broker.sqlite3",b"")] {
        file(&candidate.join(name),bytes,uid,gid,0o600);
    }
    let archive=base.join("archive");directory(&archive,uid,gid,0o700);directory(&archive.join("original"),uid,gid,0o700);
    for (name,bytes) in [("FORMAT",archive_access::FORMAT),("writer.lock",b"".as_slice()),("broker.sqlite3",b""),("broker.sqlite3-journal",b"")] {
        file(&archive.join(name),bytes,uid,gid,0o600);
    }
    let mut archive_files=vec!["FORMAT".to_owned(),"writer.lock".into(),"broker.sqlite3".into(),"broker.sqlite3-journal".into()];
    for name in ["FORMAT","writer.lock","broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm","broker.sqlite3-journal"] {
        archive_files.push(format!("original/{name}"));
    }
    for (name,data,files) in [("candidate",candidate,json!(["FORMAT","writer.lock","broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm","broker.sqlite3-journal","MIGRATION","MIGRATION.pending"])),
        ("archive",archive,json!(archive_files)),("inspection",state.to_path_buf(),json!([]))] {
        let reserve=base.join(format!("{name}-reserve"));directory(&reserve,0,0,0o700);
        let mut store=json!({"name":name,"directory":reserve,"identity":id(&reserve),"mount":allocation_identity(&reserve).unwrap(),
            "allocation_owner":{"uid":uid,"gid":gid},"data":data,"data_identity":id(&data),"files":files,
            "limits":limits(),"protected":{"bytes":4096,"inodes":1}});
        if name=="inspection" {store["directory_only"]=json!(true);}
        stores.push(store);
    }
    profiles.push(json!({"name":"migration-fixture","route":"migration","image_growth_bytes":0,
        "derivation_sha256":"a".repeat(64),"parts":[
            {"store":"candidate","bytes":256*1048576,"inodes":8,"slots":{"events":1,"attempts":1,"exchanges":1}},
            {"store":"archive","bytes":4*1048576,"inodes":1,"slots":{"events":1,"attempts":1,"exchanges":1}},
            {"store":"inspection","bytes":262144,"inodes":2,"slots":{"events":1,"attempts":1,"exchanges":1}}]}));
    // This helper is dormant unless the root/private-mount integration runs.
    let parent=Path::new("/usr/libexec/climax/migration");assert!(!parent.exists());directory(parent,0,0,0o755);
    let transaction=parent.join("mixed-eligibility");directory(&transaction,0,0,0o755);
    file(&transaction.join("climax-workload-launcher"),&fs::read(LAUNCHER).unwrap(),0,0,0o4755);
}
pub(super) fn finalize_archive_placeholders(base:&Path,state:&Path,uid:u32,gid:u32) {
    for entry in fs::read_dir(state.join("broker")).unwrap() {
        let path=entry.unwrap().path();let name=path.file_name().unwrap().to_str().unwrap();
        assert!(["FORMAT","writer.lock","broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm","broker.sqlite3-journal"].contains(&name));
        file(&base.join("archive/original").join(name),b"",uid,gid,0o600);
    }
}
