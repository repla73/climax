//! Actual administrative journal and local completion ledger in private root
//! mounts. No command executes; broker/supervisor databases are explicit fixtures.
use super::*;
use crate::capacity::{Runtime,BROKER_CAPABILITY,SUPERVISOR_CAPABILITY};
use climax_ipc::completion_capacity::{Book,NativeUsage,allocation_identity};
use std::{fs::File,io::Write,os::unix::fs::{DirBuilderExt,MetadataExt,OpenOptionsExt},process::Command,sync::Arc};
fn guard()->PathBuf {
    let root=PathBuf::from(std::env::var_os("CLIMAX_ROOT_TEST_ROOT").expect("explicit private root fixture"));
    assert_eq!(root.parent(),Some(Path::new("/tmp")));
    assert!(root.file_name().unwrap().to_str().unwrap().starts_with("climax-migration-root-"));
    for (view,relative) in [("/etc","etc"),("/mnt","mnt"),("/usr/libexec","libexec")] {
        let a=fs::metadata(view).unwrap();let b=fs::metadata(root.join(relative)).unwrap();
        assert_eq!((a.dev(),a.ino()),(b.dev(),b.ino()));
    }
    assert!(rustix::process::getuid().is_root());root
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
fn limits()->Value {json!({"events":1000,"attempts":100,"exchanges":100})}
fn original(input:&Inputs)->Value {
    let plan=rec_hex(input.request.value(),"plan_hex","plan").unwrap();let p=plan.value();
    json!({"host":{"host_ref":p["identity"]["host_ref"],"host_generation":p["identity"]["host_generation"]},
        "broker":p["components"]["broker"],"operation_id":p["owner"]["operation_id"],
        "request_digest":p["request_fingerprint"],"retry_digest":input.t0.value()["retry_slot"],
        "route":"admin","generation":1,"native_owner":p["components"]["helper"]})
}
#[test]
#[ignore="requires bounded private-mount root runner"]
fn root_admin_capacity_runtime() {
    let root=guard();
    let uid=std::env::var("CLIMAX_ROOT_TEST_UID").unwrap().parse::<u32>().unwrap();
    let gid=std::env::var("CLIMAX_ROOT_TEST_GID").unwrap().parse::<u32>().unwrap();
    assert!(uid>=1000 && gid>=1000);
    assert!(rustix::process::getegid().is_root());
    let base=Path::new("/mnt/capacity");directory(base,0,0,0o755);
    let state=base.join("admin-state");directory(&state,0,gid,0o700);
    let input=Inputs::new(true);let original=original(&input);
    let plan=rec_hex(input.request.value(),"plan_hex","plan").unwrap();let p=plan.value();
    let broker=p["components"]["broker"].clone();let host=original["host"].clone();
    let native=fs::read(std::env::current_exe().unwrap()).unwrap();
    file(Path::new(launcher::LAUNCHER),&native,0,0,0o4755);
    let native_sha=raw_digest(&native);
    let seed=Command::new("/usr/bin/setpriv").args(["--regid",&gid.to_string(),"--clear-groups","--",launcher::LAUNCHER,
        "admin::tests::capacity_runtime_tests::admin_capacity_runtime_child","--exact","--ignored","--nocapture","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("CLIMAX_ROOT_TEST_ROOT",&root)
        .env("CLIMAX_ADMIN_RUNTIME_SEED","1").output().unwrap();
    assert!(seed.status.success(),"{}",String::from_utf8_lossy(&seed.stderr));
    let floor=state.join("floor.json");
    let mut usage=json!({"admin":serde_json::from_slice::<Value>(&fs::read(state.join("seed-usage.json")).unwrap()).unwrap()});
    fs::remove_file(state.join("seed-usage.json")).unwrap();
    let helper_sha=raw_digest(&fs::read(crate::capacity::LAUNCHER).unwrap());
    // Resolve only the fixture executable alias; production custody remains strict.
    let dependency_path=fs::canonicalize("/usr/bin/true").unwrap();
    if fs::symlink_metadata("/usr/bin/true").unwrap().file_type().is_symlink() {
        assert!(crate::workload::protected_host_runtime_path(Path::new("/usr/bin/true")).is_err());
    }
    let dependency=crate::workload::protected_host_runtime_path(&dependency_path).unwrap();
    let dependency_size=usize::try_from(dependency.metadata().unwrap().len()).unwrap();
    assert!(dependency_size<=134_217_728);
    let mut dependency_bytes=vec![0;dependency_size];
    std::os::unix::fs::FileExt::read_exact_at(&dependency,&mut dependency_bytes,0).unwrap();
    let dependency_sha=raw_digest(&dependency_bytes);
    let deps=json!([{"path":dependency_path,"sha256":dependency_sha}]);
    let manifest=json!({"schema":"climax.fixture-admin-capacity/1","host_dependencies":deps,
        "files":[{"path":"bin/climax-workload-launcher","sha256":helper_sha},
            {"path":"bin/climax-broker-service","sha256":dependency_sha},
            {"path":"bin/climax-supervisor-service","sha256":dependency_sha},
            {"path":"bin/climax-admin-launcher","sha256":native_sha}]});
    let release=raw_digest(&canonical(&manifest).unwrap());
    let releases=base.join("releases");directory(&releases,0,0,0o755);
    directory(&releases.join(&release),0,0,0o755);
    let manifest_path=releases.join(&release).join("manifest.json");save(&manifest_path,&manifest,0,0,0o444);
    let deployment=base.join("deployment");directory(&deployment,uid,gid,0o700);
    directory(&deployment.join("lifecycle"),uid,gid,0o700);
    file(&deployment.join("lifecycle/writer.lock"),b"",uid,gid,0o600);
    let activation=json!({"schema":"climax.production-activation/1","root":deployment,"release_store":releases,
        "mode":"active","current":release,"epoch":1,"requirements":{"domains":{
            "broker":{"enabled_writes":[crate::capacity::OUTPUT_COLLECTION_CAPABILITY,BROKER_CAPABILITY,RESERVATION_CAPABILITY]},
            "supervisor":{"enabled_writes":[SUPERVISOR_CAPABILITY]}}}});
    let activation_path=deployment.join("lifecycle/activation.json");
    let activation_sha=save(&activation_path,&activation,uid,gid,0o600);
    save(&deployment.join("lifecycle/floor.json"),&json!({"schema":"climax.activation-floor/1",
        "epoch":1,"activation_digest":activation_sha}),uid,gid,0o600);
    save(&deployment.join("installation.json"),&json!({"schema":"climax.installation/3",
        "activation_digest":activation_sha,"activation_epoch":1,"release":release,"release_store":releases}),uid,gid,0o600);
    let ledger=base.join("ledger");directory(&ledger,0,0,0o700);
    let gate=ledger.join("writer.lock");file(&gate,b"",0,0,0o600);
    let cache=base.join("usage");directory(&cache,0,0,0o700);
    let tx="fixture-admin-capacity-install";
    let mut cache_ref=NativeUsage::provision(&cache.join("usage.journal"),tx).unwrap();
    let mut stores=vec![];let mut profiles=vec![];let mut ordinary=vec![];let mut admin=vec![];
    let mut runtime_stores=json!({});let mut maintenance=vec![];
    for name in ["broker","supervisor","admin"] {
        let is_admin=name=="admin";let (data_uid,data_gid)=if is_admin{(0,gid)}else{(uid,gid)};
        let reserve=base.join(format!("{name}-reserve"));directory(&reserve,0,0,0o700);
        let data=if is_admin{state.join("store")}else{
            let path=base.join(format!("{name}-data"));directory(&path,uid,gid,0o700);path};
        let floor=if is_admin{floor.clone()}else{
            let dir=base.join(format!("{name}-floors"));directory(&dir,uid,gid,0o700);
            let path=dir.join("floor.json");let sha=save(&path,&json!({"sequence":0,"digest":"f".repeat(64)}),uid,gid,0o600);
            usage[name]=json!({"used":{"events":0,"attempts":0,"exchanges":0},"limits":limits(),"floor_sha256":sha});
            if name=="broker"{usage[name]["head_bytes"]=json!(0);}
            path};
        cache_ref["floors"][name]=json!(floor);
        let floor_name=floor.file_name().unwrap().to_str().unwrap();
        let paths=if is_admin{vec![floor.clone(),floor.with_file_name(format!(".{floor_name}.pending")),
            floor.with_file_name(format!(".{floor_name}.replacement"))]}else{vec![floor.clone(),floor.with_extension("pending")]};
        let mut auxiliary=vec![];
        for path in paths {
            auxiliary.push(json!({"path":path,"parent_identity":id(path.parent().unwrap()),
                "uid":data_uid,"gid":data_gid,"mode":0o100600}));
        }
        let mut store=json!({"name":name,"directory":reserve,"identity":id(&reserve),"mount":allocation_identity(&reserve).unwrap(),
            "allocation_owner":{"uid":data_uid,"gid":data_gid},"data":data,"data_identity":id(&data),
            "files":if is_admin{json!(["writer.lock","helper.sqlite3","helper.sqlite3-wal","helper.sqlite3-shm"])}
                else{json!(["broker.sqlite3","broker.sqlite3-wal"])},
            "limits":limits(),"protected":{"bytes":4096,"inodes":1}});
        let owner=p["components"][if is_admin{"helper"}else{name}].clone();
        let profile=format!("maintenance-{name}");
        let maintenance_owner=json!({"host":host,"broker":broker,"operation_id":profile,"request_digest":"d".repeat(64),
            "retry_digest":"e".repeat(64),"route":"maintenance","generation":1,"native_owner":owner});
        let mut runtime=json!({"owner":owner,"peer":{"uid":data_uid,"gid":data_gid,
            "image_sha256":if is_admin{&native_sha}else{&dependency_sha},
            "asset":if is_admin{"bin/climax-admin-launcher".to_owned()}else{format!("bin/climax-{name}-service")}},
            "limits":limits(),"image_limit_bytes":if name=="broker"{json!(1048576)}else{Value::Null},
            "write_bytes":if is_admin{4*1048576}else{32768},"write_inodes":if is_admin{8}else{1},
            "maintenance":{"original":maintenance_owner,"profile":profile}});
        if name=="broker" {store["image_limit_bytes"]=json!(1048576);}
        if is_admin {
            let scratch=base.join("admin-scratch");directory(&scratch,0,gid,0o700);
            let lock=scratch.join("writer.lock");file(&lock,b"",0,gid,0o600);
            for name in ["helper.sqlite3","helper.sqlite3-wal","helper.sqlite3-shm","writer.lock"] {
                auxiliary.push(json!({"path":scratch.join(name),"parent_identity":id(&scratch),"uid":0,"gid":gid,"mode":0o100600}));
            }
            runtime["scratch"]=json!({"source":{"path":data,"identity":id(&data)},
                "directory":{"path":scratch,"identity":id(&scratch)},"gate":{"path":lock,"identity":id(&lock)},
                "database":"helper.sqlite3","filesystem":allocation_identity(&data).unwrap(),
                "source_files":{"writer.lock":0,"helper.sqlite3":1048576,"helper.sqlite3-wal":2097152,"helper.sqlite3-shm":1048576},
                "source_total_bytes":4194304,"files":{"helper.sqlite3":1048576,"helper.sqlite3-wal":2097152,"helper.sqlite3-shm":1048576}});
        }
        store["inode_model"]=json!("native-peak-inodes/1");store["auxiliary_files"]=json!(auxiliary);stores.push(store);runtime_stores[name]=runtime;
        profiles.push(json!({"name":profile,"route":"maintenance","derivation_sha256":"a".repeat(64),
            "image_growth_bytes":if name=="broker"{8192}else{0},
            "parts":[{"store":name,"bytes":if is_admin{8*1048576}else{131072},"inodes":if is_admin{32}else{2},
                "slots":{"events":128,"attempts":0,"exchanges":0}}]}));
        let part=json!({"store":name,"bytes":if is_admin{32*1048576}else{1048576},
            "inodes":32,"slots":{"events":128,"attempts":8,"exchanges":32}});
        if name!="admin"{ordinary.push(part.clone());}if name!="supervisor"{admin.push(part);}
        maintenance.push((maintenance_owner,profile,name));
    }
    for (route,parts,native) in [("ordinary",ordinary,"supervisor"),("admin",admin,"admin")] {
        profiles.push(json!({"name":format!("{route}-fixture"),"route":route,"derivation_sha256":"a".repeat(64),
            "image_growth_bytes":131072,"parts":parts,"completion_minimum":{"image_growth_bytes":1024,"parts":[
                {"store":native,"bytes":if native=="admin"{4194304}else{32768},"inodes":if native=="admin"{16}else{2},
                    "slots":{"events":4,"attempts":0,"exchanges":0}},
                {"store":"broker","bytes":32768,"inodes":2,"slots":{"events":2,"attempts":0,"exchanges":0}}]}}));
    }
    qualify_fixture_databases(&mut stores,&mut profiles);
    stores.iter_mut().find(|s|s["name"]=="admin").unwrap()["database"]["write_bytes"]=json!(262144);
    for profile in profiles.iter_mut().filter(|p|p["route"]=="admin") {
        profile["parts"].as_array_mut().unwrap().iter_mut().find(|p|p["store"]=="admin").unwrap()["database_growth_bytes"]=json!(786432);
    }
    let policy=json!({"schema":"climax.completion-capacity/1","host":host,"broker":broker,
        "ledger":{"path":ledger,"identity":id(&ledger),"mount":allocation_identity(&ledger).unwrap(),"protected":{"bytes":4096,"inodes":1}},
        "gate":{"path":gate,"identity":id(&gate)},"stores":stores,"profiles":profiles,"native_usage":cache_ref,
        "qualification":{"source_sha256":"a".repeat(64),"release_sha256":release,"measurement_sha256":"c".repeat(64)},"max_owners":128});
    let policy_path=base.join("book.json");let policy_sha=save(&policy_path,&policy,0,0,0o444);
    let book=Book::open(&policy_path,&policy_sha).unwrap();book.initialize_native_usage(tx,&usage).unwrap();
    for (owner,profile,name) in &maintenance {
        book.begin(owner,profile,&usage).unwrap();book.allocate_part(owner,name).unwrap();book.admit(owner,&usage).unwrap();
    }
    book.begin(&original,"admin-fixture",&usage).unwrap();
    for name in ["broker","admin"] {book.allocate_part(&original,name).unwrap();}
    book.admit(&original,&usage).unwrap();
    let initial=book.lookup(&original).unwrap();drop(book);
    let runtime=json!({"schema":"climax.completion-runtime/1","book":{"path":policy_path,"sha256":policy_sha},
        "host":host,"broker":broker,"launcher_sha256":helper_sha,
        "activation":{"path":activation_path,"sha256":activation_sha,"uid":uid},
        "release":{"manifest_path":manifest_path,"sha256":release},"host_runtime":deps,
        "stores":runtime_stores,"profiles":{"ordinary":"ordinary-fixture","admin":"admin-fixture"}});
    directory(Path::new("/etc/climax"),0,0,0o755);
    save(Path::new(climax_ipc::completion_capacity::RUNTIME_POLICY_PATH),&runtime,0,0,0o444);
    file(&state.join("journal.key"),&KEY,0,0,0o600);
    let policy=json!({"schema":"climax.admin-launcher-policy/2","enabled":true,"installation":input.installation.value(),
        "broker_peer":{"uid":uid,"gid":gid,"image_sha256":dependency_sha},"launcher_sha256":native_sha,
        "state_root":state.join("store"),"floor_path":floor,"journal_key_path":state.join("journal.key"),
        "activation":runtime["activation"],"release":runtime["release"],"host_runtime":deps,
        "executables":[{"path":dependency_path,"sha256":dependency_sha,"material":{"ref":"fixture","digest":"a".repeat(64)}}],
        "execution_store":{}});
    save(Path::new(launcher::POLICY),&policy,0,gid,0o640);
    launcher::validate_policy(&policy).unwrap();Runtime::open().unwrap().book().unwrap();
    let result=Command::new("/usr/bin/setpriv").args(["--regid",&gid.to_string(),"--clear-groups","--",launcher::LAUNCHER])
        .args(["admin::tests::capacity_runtime_tests::admin_capacity_runtime_child","--exact","--ignored","--nocapture","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("CLIMAX_ROOT_TEST_ROOT",root).output().unwrap();
    println!("{}",String::from_utf8_lossy(&result.stdout));
    assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
    let book=Book::open(&policy_path,&policy_sha).unwrap();let current=book.lookup(&original).unwrap();
    assert_eq!(current["state"],"admitted");
    for field in ["key","original","policy_sha256","profile","native_binding","allocation_binding"] {
        assert_eq!(current[field],initial[field],"{field}");
    }
    for (now,old) in current["parts"].as_array().unwrap().iter().zip(initial["parts"].as_array().unwrap()) {
        for field in ["store","bytes","slots","inodes","identity","inode_identities"] {assert_eq!(now[field],old[field],"{field}");}
    }
    assert!(book.pending_native_transfers("admin").unwrap().is_empty());
    assert_eq!(book.native_usage().unwrap().snapshot(&book).unwrap()["admin"]["used"]["events"],5);
    assert_eq!(fs::read_dir(base.join("admin-scratch")).unwrap().count(),1);drop(book);
    fs::remove_dir_all(base).unwrap();fs::remove_dir_all("/etc/climax").unwrap();fs::remove_file(launcher::LAUNCHER).unwrap();
    println!("ROOT_ADMIN_CAPACITY actual_admin_sql=true local_engine=true reserved_snapshot=true MAC_floor=true original_bound=true lost_ready=true lost_floor_ack=true restart=true original_unknown_preserved=true no_effect_submitted=true production_entry=false inherited_nonroot_gid=true packaged_qualification=false broker_supervisor_sql=fixtures");
}
#[test]
#[ignore="child of explicit root administrative runtime fixture"]
fn admin_capacity_runtime_child() {
    guard();let input=Inputs::new(true);
    if std::env::var_os("CLIMAX_ADMIN_RUNTIME_SEED").is_some() {
        let state=Path::new("/mnt/capacity/admin-state");
        let mut owner=Owner::create(&state.join("store"),&input.installation,KEY).unwrap();
        let floor=state.join("floor.json");let gid=rustix::process::getegid().as_raw();
        save(&floor,&owner.floor().value(),0,gid,0o600);owner.attach_checkpoint(&floor).unwrap();
        save(&state.join("seed-usage.json"),&json!({"used":{"events":0,"attempts":0,"exchanges":0},
            "limits":limits(),"floor_sha256":raw_digest(&canonical(&owner.floor().value()).unwrap())}),0,gid,0o600);
        return;
    }
    let (pins,policy)=launcher::Pins::capacity_fixture_open().unwrap();
    let capacity=capacity::Capacity::open(Arc::new(pins),&policy).unwrap();
    let root=Path::new(policy["state_root"].as_str().unwrap());
    let floor_path=Path::new(policy["floor_path"].as_str().unwrap());
    let open=||Owner::open_capacity(root,&input.installation,KEY,
        &Floor::decode(&committed(&fs::read(floor_path).unwrap()).unwrap()).unwrap(),floor_path,capacity.clone()).unwrap();
    let mut owner=open();
    let plan=rec_hex(input.request.value(),"plan_hex","plan").unwrap();
    owner.reserve_admission(&plan,&input.t0,&[],string(&input.request.value()["attempt_id"]).unwrap(),
        string(&input.request.value()["nonce"]).unwrap(),1000).unwrap();
    let consume=input.event("consume");
    println!("ADMIN_DATABASE_EVENT reserve_db_bytes={} consume_payload_bytes={} fixture_write_limit=262144 fixture_db_limit=1048576 native_source_limit=268435456",
        fs::metadata(root.join("helper.sqlite3")).unwrap().len(),canonical(&consume).unwrap().len());
    owner.append(consume).unwrap();let token=input.token(&owner);owner.started(&token).unwrap();
    assert_eq!(owner.floor().sequence,3);
    let error=owner.append_guarded(json!({"kind":"output","key":token.key,"stream":"stdout","bytes_hex":hex(b"retained-original-output"),
        "truncated":false}),|_|Ok(()),|()|Err("capacity_fixture_lost_ack".into())).unwrap_err();
    assert_eq!(error.to_string(),"capacity_fixture_lost_ack");assert!(owner.checkpoint_poisoned);
    assert_eq!(owner.floor().sequence,4);drop(owner);
    let owner=open();assert_eq!(owner.floor().sequence,5);
    let e=owner.evidence_for(&input.key()).unwrap().value();
    assert_eq!(e["state"],"unknown");assert_eq!(e["stdout_hex"],hex(b"retained-original-output"));
    assert!(!owner.state.attempts[&input.key()].completed);
    let pending=owner.store.prepare(json!({"kind":"cancel","key":input.key()})).unwrap();
    let mut next=owner.state.clone();next.apply(&pending.event,pending.after.sequence).unwrap();
    let view=PendingAppend{before:&owner.state,after:&next,event:&pending.event,before_floor:&pending.before,after_floor:&pending.after};
    let description=capacity::describe(&view,&capacity.runtime_limits().unwrap()).unwrap();
    assert_eq!(capacity.write_description(description,|_|Err::<(),_>("capacity_fixture_lost_ready".into())).unwrap_err().to_string(),
        "capacity_fixture_lost_ready");
    drop(owner);let owner=open();assert_eq!(owner.floor().sequence,5);
    assert_eq!(owner.evidence_for(&input.key()).unwrap().value(),e);
    assert!(!owner.state.attempts[&input.key()].cancelled);
    assert_eq!(fs::metadata(root.join("helper.sqlite3-wal")).unwrap().len(),0);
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
