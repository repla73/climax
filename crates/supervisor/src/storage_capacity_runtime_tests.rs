//! Actual supervisor SQL + protected floor + source-pinned setuid capacity helper.
//! Runs only in the explicit private-mount disposable root runner.
use super::*;
use crate::model::{SyntheticContext,key};
use climax_contracts::{canonical::hex,wire::digest};
use climax_ipc::completion_capacity::{Book,NativeUsage,allocation_identity};
use climax_helper::capacity::{Runtime,Client,LAUNCHER,BROKER_CAPABILITY,SUPERVISOR_CAPABILITY};
use climax_contracts::canonical::{canonical,raw_digest};
use std::{io::Write,os::unix::fs::{DirBuilderExt,PermissionsExt,OpenOptionsExt},process::Command};
use serde_json::{json,Value};
fn guard()->PathBuf {
    let root=PathBuf::from(std::env::var_os("CLIMAX_ROOT_TEST_ROOT").expect("explicit private root fixture"));
    assert_eq!(root.parent(),Some(Path::new("/tmp")));
    assert!(root.file_name().unwrap().to_str().unwrap().starts_with("climax-migration-root-"));
    for (view,relative) in [("/etc","etc"),("/mnt","mnt"),("/usr/libexec","libexec")] {
        let a=fs::metadata(view).unwrap();let b=fs::metadata(root.join(relative)).unwrap();
        assert_eq!((a.dev(),a.ino()),(b.dev(),b.ino()));
    }
    root
}
fn directory(p:&Path,uid:u32,gid:u32,mode:u32) {
    fs::DirBuilder::new().mode(0o700).create(p).unwrap();
    std::os::unix::fs::chown(p,Some(uid),Some(gid)).unwrap();
    fs::set_permissions(p,fs::Permissions::from_mode(mode)).unwrap();
}
fn file(p:&Path,bytes:&[u8],uid:u32,gid:u32,mode:u32) {
    let mut f=fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(p).unwrap();
    f.write_all(bytes).unwrap();std::os::unix::fs::chown(p,Some(uid),Some(gid)).unwrap();
    f.set_permissions(fs::Permissions::from_mode(mode)).unwrap();f.sync_all().unwrap();
    File::open(p.parent().unwrap()).unwrap().sync_all().unwrap();
}
fn id(p:&Path)->Value {let m=fs::metadata(p).unwrap();json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode()})}
fn save(p:&Path,v:&Value,uid:u32,gid:u32,mode:u32)->String {
    let bytes=canonical(v).unwrap();let digest=raw_digest(&bytes);file(p,&bytes,uid,gid,mode);digest
}
fn fixtures()->Value {
    let mut f=serde_json::from_str::<Value>(include_str!("../../../tests/conformance/climax/v2/corpus.json")).unwrap()["fixtures"].clone();
    let p=&mut f["plan"];
    p["invocation"]["cwd"]["path"]=json!("/mnt/capacity/state");
    p["invocation_digest"]=json!(digest("invocation",&p["invocation"]).unwrap());
    p["bounds"]["native_privilege"]=json!("host_user");p["bounds"]["trust"]=json!("trusted_host");
    p["bounds"]["limits"]["memory_bytes"]=json!(67108864);
    p["identity"]["profile"]["ref"]=json!("climax-host-user-verity-v1");
    p["identity"]["profile"]["policy_digest"]=json!(raw_digest(climax_ipc::production::PROFILE));
    p["bounds"]["profile_digest"]=p["identity"]["profile"]["policy_digest"].clone();
    p["authority"]["max_clock_skew_ms"]=json!(10);
    p["authority"]["entitlement"]["bounds"]=p["bounds"].clone();
    for field in ["local_ceiling","workspace_ceiling","run_as_ceiling"] {p["authority"][field]=p["bounds"].clone();}
    let plan=p.clone();
    let mut evidence:Value=serde_json::from_slice(&climax_contracts::canonical::unhex(
        f["supervisor-request"]["authority_evidence_hex"].as_str().unwrap()).unwrap()).unwrap();
    let mut payload:Value=serde_json::from_slice(&climax_contracts::canonical::unhex(
        evidence["payload_hex"].as_str().unwrap()).unwrap()).unwrap();
    payload["entitlement"]=plan["authority"]["entitlement"].clone();
    evidence["payload_hex"]=json!(hex(&canonical(&payload).unwrap()));
    f["authority_evidence_hex"]=json!(hex(&canonical(&evidence).unwrap()));
    for name in ["t0","t1"] {
        f[name]["identity"]=plan["identity"].clone();
        f[name]["authority_evidence_digest"]=json!(digest("authority-evidence",&evidence).unwrap());
        f[name]["plan_digest"]=json!(digest("plan",&plan).unwrap());
        f[name]["invocation_digest"]=plan["invocation_digest"].clone();
    }
    f
}
fn context(f:&Value)->SyntheticContext {
    let p=&f["plan"];
    SyntheticContext::decode_production_online(&canonical(&json!({"schema":"climax.supervisor-online-context/1",
        "writer":p["components"]["supervisor"],"peer":p["components"]["broker"],"identity":p["identity"],
        "root":"/mnt/capacity/state","run_as":p["bounds"]["run_as"],"profile_digest":p["bounds"]["profile_digest"]})).unwrap()).unwrap()
}
fn original(f:&Value)->Value {
    capacity::original(&climax_contracts::wire::record(f["plan"].clone(),"plan").unwrap(),
        &climax_contracts::wire::record(f["t0"].clone(),"t0").unwrap())
}
fn limits()->Value {json!({"events":1000,"attempts":100,"exchanges":100})}
fn child(root:&Path,uid:u32,gid:u32,phase:&str) {
    let result=Command::new("/usr/bin/setpriv").args(["--reuid",&uid.to_string(),"--regid",&gid.to_string(),
        "--clear-groups","--"]).arg(std::env::current_exe().unwrap())
        .args(["storage::capacity_runtime_tests::supervisor_capacity_runtime_child","--exact","--ignored","--nocapture","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("CLIMAX_ROOT_TEST_ROOT",root)
        .env("CLIMAX_SUPERVISOR_RUNTIME_PHASE",phase).output().unwrap();
    println!("{}",String::from_utf8_lossy(&result.stdout));
    assert!(result.status.success(),"{phase}: {}",String::from_utf8_lossy(&result.stderr));
}
#[test]
#[ignore="requires bounded private-mount root runner and exact source-built helper"]
fn root_supervisor_capacity_runtime() {
    let root=guard();assert!(rustix::process::getuid().is_root());
    let uid=std::env::var("CLIMAX_ROOT_TEST_UID").unwrap().parse::<u32>().unwrap();
    let gid=std::env::var("CLIMAX_ROOT_TEST_GID").unwrap().parse::<u32>().unwrap();
    assert!(uid>=1000 && gid>=1000);
    let base=Path::new("/mnt/capacity");directory(base,0,0,0o755);
    let state=base.join("state");directory(&state,uid,gid,0o700);
    child(&root,uid,gid,"seed");
    let mut usage=json!({"supervisor":serde_json::from_slice::<Value>(&fs::read(state.join("seed-usage.json")).unwrap()).unwrap()});
    fs::remove_file(state.join("seed-usage.json")).unwrap();
    let f=fixtures();let broker=f["plan"]["components"]["broker"].clone();
    let supervisor=f["plan"]["components"]["supervisor"].clone();
    let host=json!({"host_ref":f["plan"]["identity"]["host_ref"],"host_generation":f["plan"]["identity"]["host_generation"]});
    let native_sha=raw_digest(&fs::read(std::env::current_exe().unwrap()).unwrap());
    let helper_sha=raw_digest(&fs::read(LAUNCHER).unwrap());
    // Resolve only the fixture executable alias; production custody remains strict.
    let dependency_path=fs::canonicalize("/usr/bin/true").unwrap();
    if fs::symlink_metadata("/usr/bin/true").unwrap().file_type().is_symlink() {
        assert!(climax_helper::workload::protected_host_runtime_path(Path::new("/usr/bin/true")).is_err());
    }
    let dependency=climax_helper::workload::protected_host_runtime_path(&dependency_path).unwrap();
    let dependency_size=usize::try_from(dependency.metadata().unwrap().len()).unwrap();
    assert!(dependency_size<=134_217_728);
    let mut dependency_bytes=vec![0;dependency_size];
    std::os::unix::fs::FileExt::read_exact_at(&dependency,&mut dependency_bytes,0).unwrap();
    let dependency_sha=raw_digest(&dependency_bytes);
    let deps=json!([{"path":dependency_path,"sha256":dependency_sha}]);
    let manifest=json!({"schema":"climax.fixture-supervisor-capacity/1","host_dependencies":deps,
        "files":[{"path":"bin/climax-workload-launcher","sha256":helper_sha},
            {"path":"bin/climax-broker-service","sha256":dependency_sha},
            {"path":"bin/climax-supervisor-service","sha256":native_sha}]});
    let release=raw_digest(&canonical(&manifest).unwrap());
    let releases=base.join("releases");directory(&releases,0,0,0o755);
    directory(&releases.join(&release),0,0,0o755);
    let manifest_path=releases.join(&release).join("manifest.json");save(&manifest_path,&manifest,0,0,0o444);
    let deployment=base.join("deployment");directory(&deployment,uid,gid,0o700);
    directory(&deployment.join("lifecycle"),uid,gid,0o700);
    file(&deployment.join("lifecycle/writer.lock"),b"",uid,gid,0o600);
    let activation=json!({"schema":"climax.production-activation/1","root":deployment,"release_store":releases,
        "mode":"active","current":release,"epoch":1,"requirements":{"domains":{
            "broker":{"enabled_writes":[climax_helper::capacity::OUTPUT_COLLECTION_CAPABILITY,BROKER_CAPABILITY]},"supervisor":{"enabled_writes":[SUPERVISOR_CAPABILITY]}}}});
    let activation_path=deployment.join("lifecycle/activation.json");
    let activation_sha=save(&activation_path,&activation,uid,gid,0o600);
    save(&deployment.join("lifecycle/floor.json"),&json!({"schema":"climax.activation-floor/1",
        "epoch":1,"activation_digest":activation_sha}),uid,gid,0o600);
    save(&deployment.join("installation.json"),&json!({"schema":"climax.installation/3",
        "activation_digest":activation_sha,"activation_epoch":1,"release":release,"release_store":releases}),uid,gid,0o600);
    let ledger=base.join("ledger");directory(&ledger,0,0,0o700);
    let gate=ledger.join("writer.lock");file(&gate,b"",0,0,0o600);
    let cache=base.join("usage");directory(&cache,0,0,0o700);
    let tx="fixture-supervisor-capacity-install";
    let mut cache_ref=NativeUsage::provision(&cache.join("usage.journal"),tx).unwrap();
    let mut stores=vec![];let mut profiles=vec![];let mut ordinary=vec![];
    let mut runtime_stores=json!({});let mut maintenance=vec![];
    for name in ["broker","supervisor"] {
        let reserve=base.join(format!("{name}-reserve"));directory(&reserve,0,0,0o700);
        let data=if name=="supervisor"{state.join("receipts")}else{
            let path=base.join("broker-data");directory(&path,uid,gid,0o700);path};
        let floor=if name=="supervisor"{state.join("supervisor-floor.json")}else{
            let dir=base.join("broker-floors");directory(&dir,uid,gid,0o700);
            let path=dir.join("floor.json");let floor_sha=save(&path,&json!({"sequence":0,"digest":"f".repeat(64)}),uid,gid,0o600);
            usage[name]=json!({"used":{"events":0,"attempts":0,"exchanges":0},"limits":limits(),"head_bytes":0,"floor_sha256":floor_sha});
            path};
        cache_ref["floors"][name]=json!(floor);
        let mut auxiliary=vec![];
        for path in [floor.clone(),floor.with_extension("pending")] {
            auxiliary.push(json!({"path":path,"parent_identity":id(path.parent().unwrap()),"uid":uid,"gid":gid,"mode":0o100600}));
        }
        let mut store=json!({"name":name,"directory":reserve,"identity":id(&reserve),"mount":allocation_identity(&reserve).unwrap(),
            "allocation_owner":{"uid":uid,"gid":gid},"data":data,"data_identity":id(&data),
            "files":if name=="supervisor"{json!(["FORMAT","writer.lock","physical.sqlite3","physical.sqlite3-wal","physical.sqlite3-shm"])}
                else{json!(["broker.sqlite3","broker.sqlite3-wal"])},
            "limits":limits(),"protected":{"bytes":4096,"inodes":1}});
        let owner=if name=="broker"{broker.clone()}else{supervisor.clone()};
        let profile=format!("maintenance-{name}");
        let original=json!({"host":host,"broker":broker,"operation_id":profile,"request_digest":"d".repeat(64),
            "retry_digest":"e".repeat(64),"route":"maintenance","generation":1,"native_owner":owner});
        let mut runtime=json!({"owner":owner,"peer":{"uid":uid,"gid":gid,
            "image_sha256":if name=="supervisor"{&native_sha}else{&dependency_sha},"asset":format!("bin/climax-{name}-service")},
            "limits":limits(),"image_limit_bytes":if name=="broker"{json!(1048576)}else{Value::Null},
            "write_bytes":if name=="supervisor"{4*1048576}else{32768},"write_inodes":if name=="supervisor"{6}else{1},
            "maintenance":{"original":original,"profile":profile}});
        if name=="broker" {store["image_limit_bytes"]=json!(1048576);}
        if name=="supervisor" {
            store["database"]=json!({"file":"physical.sqlite3","identity":id(&data.join("physical.sqlite3")),
                "page_size":4096,"max_bytes":1048576,"write_bytes":65536});
            let scratch=base.join("supervisor-scratch");directory(&scratch,uid,gid,0o700);
            let lock=scratch.join("writer.lock");file(&lock,b"",uid,gid,0o600);
            for name in ["physical.sqlite3","physical.sqlite3-wal","physical.sqlite3-shm","writer.lock"] {
                auxiliary.push(json!({"path":scratch.join(name),"parent_identity":id(&scratch),"uid":uid,"gid":gid,"mode":0o100600}));
            }
            runtime["scratch"]=json!({"source":{"path":data,"identity":id(&data)},
                "directory":{"path":scratch,"identity":id(&scratch)},"gate":{"path":lock,"identity":id(&lock)},
                "database":"physical.sqlite3","filesystem":allocation_identity(&data).unwrap(),
                "source_files":{"FORMAT":64,"writer.lock":0,"physical.sqlite3":1048576,"physical.sqlite3-wal":2097152,"physical.sqlite3-shm":1048576},
                "source_total_bytes":4194368,"files":{"physical.sqlite3":1048576,"physical.sqlite3-wal":2097152,"physical.sqlite3-shm":1048576}});
        }
        store["inode_model"]=json!("native-peak-inodes/1");store["auxiliary_files"]=json!(auxiliary);stores.push(store);runtime_stores[name]=runtime;
        profiles.push(json!({"name":profile,"route":"maintenance","derivation_sha256":"a".repeat(64),
            "image_growth_bytes":if name=="broker"{8192}else{0},
            "parts":[{"store":name,"bytes":if name=="supervisor"{8*1048576}else{131072},"inodes":if name=="supervisor"{12}else{2},
                "slots":{"events":64,"attempts":0,"exchanges":0}}]}));
        ordinary.push(json!({"store":name,"bytes":if name=="supervisor"{32*1048576}else{1048576},
            "inodes":32,"slots":{"events":128,"attempts":8,"exchanges":32}}));
        if name=="supervisor" {
            profiles.last_mut().unwrap()["parts"][0]["database_growth_bytes"]=json!(65536);
            ordinary.last_mut().unwrap()["database_growth_bytes"]=json!(524288);
        }
        maintenance.push((original,profile,name));
    }
    profiles.push(json!({"name":"ordinary-fixture","route":"ordinary","derivation_sha256":"a".repeat(64),
        "image_growth_bytes":131072,"parts":ordinary,"completion_minimum":{"image_growth_bytes":1024,"parts":[
            {"store":"supervisor","bytes":4194304,"inodes":12,"slots":{"events":4,"attempts":0,"exchanges":0}},
            {"store":"broker","bytes":32768,"inodes":2,"slots":{"events":2,"attempts":0,"exchanges":0}}]}}));
    profiles.last_mut().unwrap()["completion_minimum"]["parts"][0]["database_growth_bytes"]=json!(131072);
    let initial_database_bytes=state.join("receipts/physical.sqlite3").metadata().unwrap().len();
    qualify_fixture_databases(&mut stores,&mut profiles);
    let policy=json!({"schema":"climax.completion-capacity/1","host":host,"broker":broker,
        "ledger":{"path":ledger,"identity":id(&ledger),"mount":allocation_identity(&ledger).unwrap(),"protected":{"bytes":4096,"inodes":1}},
        "gate":{"path":gate,"identity":id(&gate)},"stores":stores,"profiles":profiles,"native_usage":cache_ref,
        "qualification":{"source_sha256":"a".repeat(64),"release_sha256":release,"measurement_sha256":"c".repeat(64)},"max_owners":128});
    let policy_path=base.join("book.json");let policy_sha=save(&policy_path,&policy,0,0,0o444);
    let book=Book::open(&policy_path,&policy_sha).unwrap();book.initialize_native_usage(tx,&usage).unwrap();
    for (owner,profile,name) in &maintenance {
        book.begin(owner,profile,&usage).unwrap();book.allocate_part(owner,name).unwrap();book.admit(owner,&usage).unwrap();
    }
    let admitted=original(&f);
    book.begin(&admitted,"ordinary-fixture",&usage).unwrap();
    for name in ["broker","supervisor"] {book.allocate_part(&admitted,name).unwrap();}
    book.admit(&admitted,&usage).unwrap();
    drop(book);
    let runtime=json!({"schema":"climax.completion-runtime/1","book":{"path":policy_path,"sha256":policy_sha},
        "host":host,"broker":broker,"launcher_sha256":helper_sha,
        "activation":{"path":activation_path,"sha256":activation_sha,"uid":uid},
        "release":{"manifest_path":manifest_path,"sha256":release},"host_runtime":deps,
        "stores":runtime_stores,"profiles":{"ordinary":"ordinary-fixture","admin":null}});
    directory(Path::new("/etc/climax"),0,0,0o755);
    save(Path::new(climax_ipc::completion_capacity::RUNTIME_POLICY_PATH),&runtime,0,0,0o444);
    Runtime::open().unwrap().book().unwrap();
    child(&root,uid,gid,"exercise");
    let result:Value=serde_json::from_slice(&fs::read(state.join("fixture-result.json")).unwrap()).unwrap();
    let book=Book::open(&policy_path,&policy_sha).unwrap();
    assert_eq!(book.lookup(&result["original"]).unwrap()["state"],"admitted");
    let current=book.lookup(&result["original"]).unwrap();
    let initial=&result["initial_admission"];
    for field in ["key","original","policy_sha256","profile","native_binding","allocation_binding"] {
        assert_eq!(current[field],initial[field],"{field}");
    }
    for (now,old) in current["parts"].as_array().unwrap().iter().zip(initial["parts"].as_array().unwrap()) {
        for field in ["store","bytes","slots","inodes","identity","inode_identities"] {assert_eq!(now[field],old[field],"{field}");}
    }
    let native=current["parts"].as_array().unwrap().iter().find(|p|p["store"]=="supervisor").unwrap();
    let database_bytes=state.join("receipts/physical.sqlite3").metadata().unwrap().len();
    assert_eq!(native["database_growth_bytes"],524288);
    assert_eq!(native["database_consumed"].as_u64().unwrap(),database_bytes-initial_database_bytes);
    println!("SUPERVISOR_DATABASE_CREDIT initial_bytes={initial_database_bytes} retained_bytes={database_bytes} consumed={} per_write_limit=65536 fixture_ceiling=1048576 native_source_ceiling=134217728",native["database_consumed"]);
    assert!(book.pending_native_transfers("supervisor").unwrap().is_empty());
    assert_eq!(book.native_usage().unwrap().snapshot(&book).unwrap()["supervisor"]["used"]["events"],4);
    assert_eq!(fs::read_dir(base.join("supervisor-scratch")).unwrap().count(),1);
    let receipt = book.admission_receipt(&admitted).unwrap();
    let native_usage = book.native_usage().unwrap().snapshot(&book).unwrap();
    drop(book);
    let floor_bytes = || [
        fs::read(state.join("supervisor-floor.json")).unwrap(),
        fs::read(base.join("broker-floors/floor.json")).unwrap(),
        fs::read(cache.join("usage.journal")).unwrap(),
    ];
    let before = floor_bytes();
    let mut status = Command::new(LAUNCHER).arg("--completion-installer")
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
    status.stdin.take().unwrap().write_all(br#"{"action":"status"}"#).unwrap();
    let reply = status.wait_with_output().unwrap();
    assert!(reply.status.success());
    let status: Value = serde_json::from_slice(&reply.stdout).unwrap();
    assert_eq!(status["schema"], "climax.storage-status/1");
    assert_eq!(status["book_occupancy"], json!({"owner_limit":128, "occupied_owner_slots":3,
        "available_owner_slots":125, "retired_owner_slots":0}));
    assert_eq!(status["usage"], native_usage);
    assert_eq!(status["floors_verified"], true);
    assert_eq!(before, floor_bytes());
    assert_eq!(Book::open(&policy_path,&policy_sha).unwrap().admission_receipt(&admitted).unwrap(), receipt);
    println!("Native status {} with original receipt, usage journal and both floors unchanged", status["book_occupancy"]);
    fs::remove_dir_all(base).unwrap();fs::remove_dir_all("/etc/climax").unwrap();
    println!("ROOT_SUPERVISOR_CAPACITY actual_supervisor_sql=true actual_helper=true reserved_snapshot=true native_original=true grant=true lost_ready=true lost_floor_ack=true sqlite_full_original_recovery=true restart=true no_effect_submitted=true original_pending_preserved=true packaged_qualification=false broker_sql=fixture");
}

#[test]
#[ignore="child of explicit root supervisor runtime fixture"]
fn supervisor_capacity_runtime_child() {
    guard();assert!(!rustix::process::geteuid().is_root());
    let state=Path::new("/mnt/capacity/state");let f=fixtures();let ctx=context(&f);
    let root=state.join("receipts");let floor_path=state.join("supervisor-floor.json");
    let phase=std::env::var("CLIMAX_SUPERVISOR_RUNTIME_PHASE").unwrap();
    if phase=="seed" {
        let mut owner=ReceiptStore::create_historical_fixture(&root,ctx).unwrap();
        owner.attach_production_floor(floor_path,true).unwrap();
        owner.checkpoint().unwrap();
        let usage=capacity::usage(owner.state(),&owner.floor(),&limits()).unwrap();
        save(&state.join("seed-usage.json"),&usage,rustix::process::getuid().as_raw(),rustix::process::getgid().as_raw(),0o600);
        drop(owner);return;
    }
    assert_eq!(phase,"exercise");
    let open=||ReceiptStore::open_capacity_checked(&root,ctx.clone(),
        &Floor::decode(&climax_ipc::production::load(&floor_path).unwrap()).unwrap(),floor_path.clone(),||Ok(())).unwrap();
    let mut owner=open();let original=original(&f);
    let startup_cap:i64=owner.connection.query_row("PRAGMA max_page_count",[],|r|r.get(0)).unwrap();
    assert!(startup_cap<32768,"startup must retain the original database window");
    let admission=Client::lookup("supervisor","operation",original.clone()).unwrap();
    assert_eq!(admission["state"],"admitted");
    owner.append(json!({"kind":"prepare","plan_hex":hex(&canonical(&f["plan"]).unwrap()),
        "t0_hex":hex(&canonical(&f["t0"]).unwrap()),"attempt_id":"attempt-a"})).unwrap();
    let k=key(&f["plan"]["owner"],"attempt-a").unwrap();
    owner.append(json!({"kind":"consume","key":k,"permit_hex":hex(&canonical(&f["t1"]).unwrap()),"now_ms":1000})).unwrap();
    owner.append(json!({"kind":"cancel","key":k})).unwrap();
    let applied:i64=owner.connection.query_row("PRAGMA max_page_count",[],|r|r.get(0)).unwrap();
    assert!(applied<=256);
    let retained=owner.state().attempt(&k).unwrap().receipt.clone();
    drop(owner);let mut owner=open();
    let runtime=Runtime::open().unwrap();
    assert_eq!(owner.append_guarded(json!({"kind":"reconcile","key":k}),
        |p|capacity::Write::prepare(&runtime,p,ctx.writer()),
        |write|{drop(write);Err("capacity_fixture_lost_ack".into())}),Err("capacity_fixture_lost_ack".into()));
    assert_eq!(owner.checkpoint(),Err("quarantined".into()));
    assert!(!root.join("QUARANTINE").exists());
    drop(owner);let mut owner=open();
    assert_eq!(owner.floor().sequence,4);
    assert_eq!(owner.state().attempt(&k).unwrap().receipt,retained);
    let request=json!({"schema":"climax.supervisor-request/2","action":"status","owner":f["plan"]["owner"],
        "attempt_id":"attempt-a","plan_hex":hex(&canonical(&f["plan"]).unwrap()),
        "plan_digest":digest("plan",&f["plan"]).unwrap(),"permit_hex":null,"cursor":0,"request_id":"uncertain-status",
        "authority_evidence_hex":f["authority_evidence_hex"],"lease_derivation_hex":null});
    let status=json!({"kind":"control","request":String::from_utf8(canonical(&request).unwrap()).unwrap(),
        "t0_hex":hex(&canonical(&f["t0"]).unwrap()),"now_ms":1000,"rejected":false});
    assert_eq!(owner.append_guarded(status.clone(),|p| {
        let write=capacity::Write::prepare(&runtime,p,ctx.writer())?;drop(write);
        Err::<(),_>("capacity_prepare_uncertain".into())
    },|()|panic!("no SQL after uncertain preparation")),Err("capacity_prepare_uncertain".into()));
    assert_eq!(owner.checkpoint(),Err("quarantined".into()));drop(owner);
    let mut owner=open();assert_eq!(owner.floor().sequence,4);
    // Constrain only this disposable SQLite connection. The source event is
    // validated and its original reserve prepared before SQLITE_FULL; no host
    // volume, native effect, receipt or original identity is replaced.
    let error=owner.append_guarded(status,|p| {
        let write=capacity::Write::prepare(&runtime,p,ctx.writer())?;
        let pages:i64=p.connection.query_row("PRAGMA page_count",[],|r|r.get(0)).map_err(err)?;
        p.connection.pragma_update(None,"max_page_count",pages).map_err(err)?;
        Ok(write)
    },capacity::Write::complete).unwrap_err();
    assert!(error.contains("database or disk is full"),"{error}");
    assert!(!root.join("QUARANTINE").exists());
    drop(owner);let owner=open();assert_eq!(owner.floor().sequence,4);
    assert_eq!(owner.state().attempt(&k).unwrap().receipt,retained);
    assert!(owner.state().attempt(&k).unwrap().recovery_unknown);
    assert!(!owner.state().attempt(&k).unwrap().finished());
    let current=Client::lookup("supervisor","operation",original.clone()).unwrap();
    assert_eq!(current["native_binding"],admission["native_binding"]);
    save(&state.join("fixture-result.json"),&json!({"original":original,"initial_admission":admission}),
        rustix::process::getuid().as_raw(),rustix::process::getgid().as_raw(),0o600);
}

fn qualify_fixture_databases(stores:&mut[Value],profiles:&mut[Value]) {
    // Disposable fixture SQL only. Unused peer domains still have actual SQLite
    // files, so the production mediator needs no test bypass for page budgets.
    for store in stores.iter_mut() {
        let name=store["name"].as_str().unwrap();
        let database=match name{"broker"=>"broker.sqlite3","supervisor"=>"physical.sqlite3","admin"=>"helper.sqlite3",_=>panic!("native domain")};
        let data=PathBuf::from(store["data"].as_str().unwrap());let p=data.join(database);
        if !p.exists() {
            let db=rusqlite::Connection::open(&p).unwrap();
            db.execute_batch("PRAGMA page_size=4096; CREATE TABLE capacity_fixture(id INTEGER PRIMARY KEY);").unwrap();
            db.close().unwrap();
            std::os::unix::fs::chown(&p,Some(store["data_identity"]["uid"].as_u64().unwrap() as u32),
                Some(store["data_identity"]["gid"].as_u64().unwrap() as u32)).unwrap();
            fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();
            File::open(&p).unwrap().sync_all().unwrap();File::open(&data).unwrap().sync_all().unwrap();
        }
        if !store["files"].as_array().unwrap().contains(&json!(database)) {
            store["files"].as_array_mut().unwrap().push(json!(database));
        }
        if store.get("database").is_none() {
            let m=fs::metadata(&p).unwrap();
            store["database"]=json!({"file":database,"identity":{"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode()},
                "page_size":4096,"max_bytes":1048576,"write_bytes":65536});
        }
    }
    for profile in profiles {
        let maintenance=profile["route"]=="maintenance";
        for part in profile["parts"].as_array_mut().unwrap() {
            if part.get("database_growth_bytes").is_none() {
                part["database_growth_bytes"]=json!(part["bytes"].as_u64().unwrap().min(if maintenance{65536}else{524288}));
            }
        }
        let bounds=profile["parts"].clone();
        if let Some(minimum)=profile.get_mut("completion_minimum") {
            for part in minimum["parts"].as_array_mut().unwrap() {
                if part.get("database_growth_bytes").is_none() {
                    let bound=bounds.as_array().unwrap().iter().find(|b|b["store"]==part["store"]).unwrap();
                    part["database_growth_bytes"]=json!((bound["database_growth_bytes"].as_u64().unwrap()/4/4096*4096).min(131072).min(part["bytes"].as_u64().unwrap()));
                }
            }
        }
    }
}
