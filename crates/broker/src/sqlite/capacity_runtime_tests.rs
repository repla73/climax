//! Actual broker SQL + protected floor + source-pinned setuid capacity helper.
//! Runs only in the explicit private-mount disposable root runner.
use super::*;
#[path = "capacity_mixed_fixture.rs"]
mod mixed;
#[path = "capacity_legacy_modes_fixture.rs"]
mod legacy_modes;
use crate::production::{Durable,capacity};
use climax_ipc::completion_capacity::{Book,NativeUsage,allocation_identity};
use climax_helper::capacity::{Runtime,Client,LAUNCHER,BROKER_CAPABILITY,SUPERVISOR_CAPABILITY};
use climax_contracts::canonical::{canonical,raw_digest};
use std::{io::Write,os::unix::fs::{DirBuilderExt,PermissionsExt},process::Command};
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
    serde_json::from_str::<Value>(include_str!("../../../../tests/conformance/climax/v1/corpus.json")).unwrap()["fixtures"].clone()
}
fn limits()->Value {json!({"events":1000,"attempts":100,"exchanges":100})}
fn child(root:&Path,uid:u32,gid:u32,phase:&str) {
    let image=if matches!(phase,"mixed-admit"|"mixed-interrupt"|"mixed-recover") {
        let value:Value=serde_json::from_slice(&fs::read("/mnt/capacity/mixed-reader.json").unwrap()).unwrap();
        let path=PathBuf::from(value["path"].as_str().unwrap());
        assert_eq!(raw_digest(&fs::read(&path).unwrap()),value["sha256"]);path
    }else{std::env::current_exe().unwrap()};
    let mut command=Command::new("/usr/bin/setpriv");
    command.args(["--reuid",&uid.to_string(),"--regid",&gid.to_string(),
        "--clear-groups","--"]).arg(image)
        .args(["sqlite::capacity_runtime_tests::broker_capacity_runtime_child","--exact","--ignored","--nocapture","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("CLIMAX_ROOT_TEST_ROOT",root)
        .env("CLIMAX_BROKER_RUNTIME_PHASE",phase);
    if phase=="mixed-interrupt" {command.env("CLIMAX_SQLITE_CRASH","after_commit");}
    let result=command.output().unwrap();
    println!("{}",String::from_utf8_lossy(&result.stdout));
    if phase=="mixed-interrupt" {
        assert_eq!(result.status.code(),Some(86),"{phase}: {}",String::from_utf8_lossy(&result.stderr));
        return;
    }
    assert!(result.status.success(),"{phase}: {}",String::from_utf8_lossy(&result.stderr));
}
#[test]
#[ignore="requires bounded private-mount root runner and exact source-built helper"]
fn root_broker_capacity_runtime() {root_broker_capacity_case(false,false);}
#[test]
#[ignore="requires bounded private-mount root runner and exact source-built helper"]
fn root_legacy_broker_physical_credit_refusal_preserves_original() {root_broker_capacity_case(true,false);}
pub(crate) fn prepare_mixed_shared_root()->Value {root_broker_capacity_case(false,true)}
fn root_broker_capacity_case(legacy:bool,mixed:bool)->Value {root_broker_capacity_config(legacy,mixed,false)}
fn root_broker_capacity_config(legacy:bool,mixed:bool,modes:bool)->Value {
    assert!(!modes || legacy && !mixed);
    let legacy_store=legacy||mixed;
    let root=guard();assert!(rustix::process::getuid().is_root());
    let uid=std::env::var("CLIMAX_ROOT_TEST_UID").unwrap().parse::<u32>().unwrap();
    let gid=std::env::var("CLIMAX_ROOT_TEST_GID").unwrap().parse::<u32>().unwrap();
    assert!(uid>=1000 && gid>=1000);
    let base=Path::new("/mnt/capacity");directory(base,0,0,0o755);
    let peer=if mixed {
        // The existing private runner must supply an empty, owned mount
        // beneath its already authenticated /mnt before policy sealing.
        let peer=Path::new("/mnt/capacity-peer");
        let original=root.join("mnt/capacity-peer");
        let info=fs::symlink_metadata(peer).unwrap();
        assert!(info.is_dir() && !info.file_type().is_symlink());
        assert_eq!((info.uid(),info.gid(),info.mode()&0o7777),(0,0,0o700));
        assert_eq!(id(peer),id(&original));
        assert_eq!(fs::canonicalize(peer).unwrap(),peer);
        assert!(fs::read_dir(peer).unwrap().next().is_none());
        let mount=allocation_identity(peer).unwrap();
        assert_eq!(mount,allocation_identity(Path::new("/dev/shm")).unwrap());
        let primary=allocation_identity(base).unwrap();
        assert_ne!(mount["device"],primary["device"]);
        assert_ne!(mount["filesystem_uuid"],primary["filesystem_uuid"]);
        assert_eq!(mount["allocation_unit"],4096);
        let room=rustix::fs::statvfs(peer).unwrap();
        assert!(room.f_bavail as u128*room.f_frsize as u128>=8*1048576);
        assert!(room.f_favail>=128);
        Some(peer)
    } else {None};
    let host_root=if mixed {let host=base.join("host");directory(&host,uid,gid,0o700);
        directory(&host.join("run"),uid,gid,0o700);file(&host.join("run/launcher.lock"),b"",uid,gid,0o600);host
    }else{base.to_path_buf()};
    let state=host_root.join("state");directory(&state,uid,gid,0o700);
    child(&root,uid,gid,if mixed {"mixed-seed"} else if legacy {"legacy-seed"} else {"seed"});
    let mut usage=json!({"broker":serde_json::from_slice::<Value>(&fs::read(state.join("seed-usage.json")).unwrap()).unwrap()});
    fs::remove_file(state.join("seed-usage.json")).unwrap();
    let legacy_seed:Value=if legacy_store {serde_json::from_slice(&fs::read(state.join("legacy-seed.json")).unwrap()).unwrap()} else {Value::Null};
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
    let mut manifest=json!({"schema":"climax.fixture-broker-capacity/1","host_dependencies":deps,
        "files":[{"path":"bin/climax-workload-launcher","sha256":helper_sha},
            {"path":"bin/climax-broker-service","sha256":native_sha},
            {"path":"bin/climax-supervisor-service","sha256":dependency_sha}]});
    if mixed {manifest["files"].as_array_mut().unwrap().push(json!({"path":"bin/climax-admin-launcher","sha256":helper_sha}));}
    let release=raw_digest(&canonical(&manifest).unwrap());
    let releases=base.join("releases");directory(&releases,0,0,0o755);
    directory(&releases.join(&release),0,0,0o755);
    let manifest_path=releases.join(&release).join("manifest.json");save(&manifest_path,&manifest,0,0,0o444);
    if mixed {
        let bin=releases.join(&release).join("bin");directory(&bin,0,0,0o755);
        let image=bin.join("climax-broker-service");
        file(&image,&fs::read(std::env::current_exe().unwrap()).unwrap(),0,0,0o555);
        file(&bin.join("climax-workload-launcher"),&fs::read(LAUNCHER).unwrap(),0,0,0o555);
        save(&base.join("mixed-reader.json"),&json!({"path":image,"sha256":native_sha}),0,0,0o444);
    }
    let deployment=if mixed {host_root.clone()}else{base.join("deployment")};if !mixed {directory(&deployment,uid,gid,0o700);}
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
    let tx="fixture-broker-capacity-install";
    let mut cache_ref=NativeUsage::provision(&cache.join("usage.journal"),tx).unwrap();
    let mut stores=vec![];let mut profiles=vec![];let mut ordinary=vec![];let mut admin=vec![];
    let mut runtime_stores=json!({});let mut maintenance=vec![];
    for name in if mixed {vec!["broker","supervisor","admin"]}else{vec!["broker","supervisor"]} {
        let data_uid=if name=="admin"{0}else{uid};
        let store_root=if name=="supervisor" {peer.unwrap_or(base)} else {base};
        let reserve=store_root.join(format!("{name}-reserve"));directory(&reserve,0,0,0o700);
        let data=if name=="broker"{state.join("broker")}else{
            let path=store_root.join(format!("{name}-data"));directory(&path,data_uid,gid,0o700);path};
        let floor=if name=="broker"{state.join("broker-floor.json")}else{
            let dir=store_root.join(format!("{name}-floors"));directory(&dir,data_uid,gid,0o700);
            let path=dir.join("floor.json");let floor_sha=save(&path,&json!({"sequence":0,"digest":"f".repeat(64)}),data_uid,gid,0o600);
            usage[name]=json!({"used":{"events":0,"attempts":0,"exchanges":0},"limits":limits(),"floor_sha256":floor_sha});
            path};
        cache_ref["floors"][name]=json!(floor);
        let mut auxiliary=vec![];
        for path in [floor.clone(),floor.with_extension("pending")] {
            auxiliary.push(json!({"path":path,"parent_identity":id(path.parent().unwrap()),"uid":data_uid,"gid":gid,"mode":0o100600}));
        }
        let mut store=json!({"name":name,"directory":reserve,"identity":id(&reserve),"mount":allocation_identity(&reserve).unwrap(),
            "allocation_owner":{"uid":data_uid,"gid":gid},"data":data,"data_identity":id(&data),
            "files":if name=="broker"{json!(["FORMAT","writer.lock","broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm","offline-lease.json","offline-lease.pending"])}
                else if name=="admin"{json!(["helper.sqlite3","helper.sqlite3-wal","helper.sqlite3-shm"])}else{json!(["physical.sqlite3","physical.sqlite3-wal"])},
            "limits":limits(),"protected":{"bytes":4096,"inodes":1}});
        let owner=if name=="broker"{broker.clone()}else if name=="admin"{f["admin-plan"]["components"]["helper"].clone()}else{supervisor.clone()};
        let profile=format!("maintenance-{name}");
        let original=json!({"host":host,"broker":broker,"operation_id":profile,"request_digest":"d".repeat(64),
            "retry_digest":"e".repeat(64),"route":"maintenance","generation":1,"native_owner":owner});
        let mut runtime=json!({"owner":owner,"peer":{"uid":data_uid,"gid":gid,
            "image_sha256":if name=="broker"{&native_sha}else if name=="admin"{&helper_sha}else{&dependency_sha},"asset":if name=="admin"{"bin/climax-admin-launcher".to_owned()}else{format!("bin/climax-{name}-service")}},
            "limits":limits(),"image_limit_bytes":if name=="broker"{json!(1048576)}else{Value::Null},
            "write_bytes":if name=="broker"{256*1048576}else{32768},"write_inodes":if name=="broker"{6}else{1},
            "maintenance":{"original":original,"profile":profile}});
        if name=="broker" {
            store["image_limit_bytes"]=json!(1048576);
            let scratch=base.join("broker-scratch");directory(&scratch,uid,gid,0o700);
            let lock=scratch.join("writer.lock");file(&lock,b"",uid,gid,0o600);
            for name in ["broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm","writer.lock"] {
                auxiliary.push(json!({"path":scratch.join(name),"parent_identity":id(&scratch),"uid":uid,"gid":gid,"mode":0o100600}));
            }
            runtime["scratch"]=json!({"source":{"path":data,"identity":id(&data)},
                "directory":{"path":scratch,"identity":id(&scratch)},"gate":{"path":lock,"identity":id(&lock)},
                "database":"broker.sqlite3","filesystem":allocation_identity(&data).unwrap(),
                "source_files":{"FORMAT":64,"writer.lock":0,"broker.sqlite3":64*1048576,"broker.sqlite3-wal":72*1048576,"broker.sqlite3-shm":1048576,"offline-lease.json":1048576,"offline-lease.pending":1048576},
                "source_total_bytes":139*1048576+64,"files":{"broker.sqlite3":64*1048576,"broker.sqlite3-wal":72*1048576,"broker.sqlite3-shm":1048576}});
        }
        store["inode_model"]=json!("native-peak-inodes/1");store["auxiliary_files"]=json!(auxiliary);stores.push(store);runtime_stores[name]=runtime;
        profiles.push(json!({"name":profile,"route":"maintenance","derivation_sha256":"a".repeat(64),
            "image_growth_bytes":if name=="broker"{8192}else{0},
            "parts":[{"store":name,"bytes":if name=="broker"{320*1048576}else{131072},"inodes":if name=="broker"{12}else{2},
                "slots":{"events":64,"attempts":0,"exchanges":0}}]}));
        let part=json!({"store":name,"bytes":if name=="broker"{320*1048576}else{1048576},
            "inodes":32,"slots":{"events":128,"attempts":8,"exchanges":32}});
        if name!="admin" {ordinary.push(part.clone());}if name!="supervisor" {admin.push(part);}
        maintenance.push((original,profile,name));
    }
    profiles.push(json!({"name":"ordinary-fixture","route":"ordinary","derivation_sha256":"a".repeat(64),
        "image_growth_bytes":131072,"parts":ordinary,"completion_minimum":{"image_growth_bytes":1024,"parts":[
            {"store":"broker","bytes":4194304,"inodes":12,"slots":{"events":4,"attempts":0,"exchanges":0}},
            {"store":"supervisor","bytes":32768,"inodes":2,"slots":{"events":2,"attempts":0,"exchanges":0}}]}}));
    if mixed {
        let mut profile=profiles.iter().find(|p|p["name"]=="ordinary-fixture").unwrap().clone();
        profile["name"]=json!("admin-fixture");profile["route"]=json!("admin");profile["parts"]=json!(admin);
        profile["completion_minimum"]["parts"][1]["store"]=json!("admin");profiles.push(profile);
    }
    qualify_fixture_databases(&mut stores,&mut profiles);
    if mixed {
        // Reserve database headroom for the full three-admission prefix:
        // one 64 KiB maintenance obligation and up to three 512 KiB
        // original obligations, plus the already allocated fixture DB.
        for store in stores.iter_mut().filter(|s|s["name"]!="broker") {
            store["database"]["max_bytes"]=json!(2*1048576);
        }
    }
    let broker_db=&mut stores.iter_mut().find(|s|s["name"]=="broker").unwrap()["database"];
    broker_db["max_bytes"]=json!(64*1048576);broker_db["write_bytes"]=json!(0);
    broker_db["allocation_model"]=json!(climax_ipc::completion_capacity::CHECKPOINT_POOL_MODEL);
    for profile in &mut profiles {
        for list in ["parts","completion_minimum"] {
            let rows=if list=="parts"{profile.get_mut("parts")}else{profile.get_mut(list).and_then(|m|m.get_mut("parts"))};
            if let Some(rows)=rows.and_then(Value::as_array_mut) {
                for part in rows.iter_mut().filter(|p|p["store"]=="broker") {part["database_growth_bytes"]=json!(0);}
            }
        }
    }
    if legacy_store {
        let store=stores.iter_mut().find(|s|s["name"]=="broker").unwrap();
        store["database"]["allocation_model"]=json!(climax_ipc::completion_capacity::LEGACY_DATABASE_MODEL);
        store["database"]["max_bytes"]=json!(64*1048576);
        store["database"]["write_bytes"]=json!(65536);
        for profile in &mut profiles {
            for list in ["parts","completion_minimum"] {
                let rows=if list=="parts" {profile.get_mut("parts")} else {profile.get_mut(list).and_then(|m|m.get_mut("parts"))};
                if let Some(rows)=rows.and_then(Value::as_array_mut) {
                    for part in rows.iter_mut().filter(|p|p["store"]=="broker") {part["database_growth_bytes"]=json!(if list=="parts" {524288} else {131072});}
                }
            }
        }
        if legacy && !modes {
        let unit=store["mount"]["allocation_unit"].as_u64().unwrap();
        let window=runtime_stores["broker"]["write_bytes"].as_u64().unwrap();
        let profile=profiles.iter_mut().find(|p|p["name"]=="ordinary-fixture").unwrap();
        let minimum=profile["completion_minimum"]["parts"][0]["bytes"].as_u64().unwrap();
        assert!(minimum>unit && window%unit==0);
        profile["parts"][0]["bytes"]=json!(window+minimum-unit);
        }
    }
    if mixed {mixed::migration_domains(base,&state,uid,gid,&mut stores,&mut profiles);}
    let mut policy=json!({"schema":"climax.completion-capacity/1","host":host,"broker":broker,
        "ledger":{"path":ledger,"identity":id(&ledger),"mount":allocation_identity(&ledger).unwrap(),"protected":{"bytes":4096,"inodes":1}},
        "gate":{"path":gate,"identity":id(&gate)},"stores":stores,"profiles":profiles,"native_usage":cache_ref,
        "qualification":{"source_sha256":"a".repeat(64),"release_sha256":release,"measurement_sha256":"c".repeat(64)},"max_owners":if mixed{6}else{128}});
    if legacy_store {
        let marker=state.join("broker/FORMAT");
        let measured=&legacy_seed["measurement"];
        policy["legacy"]=json!({"schema":"climax.legacy-storage-qualification/1","initial_mode":"legacy_controlled",
            "format":{"path":marker,"identity":id(&marker),"sha256":raw_digest(&fs::read(&marker).unwrap())},
            "initial_floor_sha256":usage["broker"]["floor_sha256"],"history_sha256":legacy_seed["history_sha256"],
            "measurement_sha256":raw_digest(&canonical(measured).unwrap()),
            "bounds":{"image_bytes":1048576,"wal_bytes":72*1048576,"inspection_bytes":139*1048576+64,
                "write_bytes":256*1048576,"checkpoint_bytes":72*1048576,"settlement_bytes":4194304,"new_margin_bytes":4096}});
    }
    let policy_path=base.join("book.json");let policy_sha=save(&policy_path,&policy,0,0,0o444);
    let book=Book::open(&policy_path,&policy_sha).unwrap();book.initialize_native_usage(tx,&usage).unwrap();
    for (owner,profile,name) in &maintenance {
        book.begin(owner,profile,&usage).unwrap();book.allocate_part(owner,name).unwrap();book.admit(owner,&usage).unwrap();
    }
    if legacy {
        // Authenticate retained historical credit through real allocation/admission,
        // never by manufacturing or editing a ledger record.
        let original=&legacy_seed["original"];
        book.begin(original,"ordinary-fixture",&usage).unwrap();
        for name in ["broker","supervisor"] {book.allocate_part(original,name).unwrap();}
        book.admit(original,&usage).unwrap();
        let record=book.lookup(original).unwrap();
        let part=record["parts"].as_array().unwrap().iter().find(|p|p["store"]=="broker").unwrap();
        let window=runtime_stores["broker"]["write_bytes"].as_u64().unwrap();
        let minimum=profiles.iter().find(|p|p["name"]=="ordinary-fixture").unwrap()["completion_minimum"]["parts"][0]["bytes"].as_u64().unwrap();
        let remaining=part["remaining"].as_u64().unwrap();
        if modes {assert!(remaining>=window+minimum);}else{assert!(remaining>=window && remaining-window<minimum);}
        let extent=PathBuf::from(stores.iter().find(|s|s["name"]=="broker").unwrap()["directory"].as_str().unwrap())
            .join(format!("{}.extent",record["key"].as_str().unwrap()));
        let allocated=fs::metadata(&extent).unwrap();assert_eq!(allocated.len(),remaining);assert!(allocated.blocks()*512>=remaining);
        assert!(part["inodes"].as_u64().unwrap()>=6+12);
        assert!(part["slots"]["attempts"].as_u64().unwrap()>=1);
        assert!(part["slots"]["events"].as_u64().unwrap()>=5);
        let proposal=&legacy_seed["grant"];
        if modes {book.check_grant_remaining(original,"broker",window,6,&proposal["before"],&proposal["after"]).unwrap();}else{assert_eq!(book.check_grant_remaining(original,"broker",window,6,&proposal["before"],&proposal["after"]).unwrap_err(),"capacity_grant_completion_minimum");}
        save(&state.join("legacy-admission.json"),&record,uid,gid,0o600);
        save(&state.join("legacy-credit.json"),&json!({"window_bound":window,"completion_minimum":minimum,
            "remaining":remaining,"extent_bytes":allocated.len(),"extent_allocated_bytes":allocated.blocks()*512,
            "allocation_unit":stores.iter().find(|s|s["name"]=="broker").unwrap()["mount"]["allocation_unit"],
            "inodes":part["inodes"],"slots":part["slots"],"exact_refusal":if modes {Value::Null}else{json!("capacity_grant_completion_minimum")}}),uid,gid,0o600);
    }
    drop(book);
    let runtime=json!({"schema":"climax.completion-runtime/1","book":{"path":policy_path,"sha256":policy_sha},
        "host":host,"broker":broker,"launcher_sha256":helper_sha,
        "activation":{"path":activation_path,"sha256":activation_sha,"uid":uid},
        "release":{"manifest_path":manifest_path,"sha256":release},"host_runtime":deps,
        "stores":runtime_stores,"profiles":{"ordinary":"ordinary-fixture","admin":if mixed{json!("admin-fixture")}else{Value::Null}}});
    directory(Path::new("/etc/climax"),0,0,0o755);
    save(Path::new(climax_ipc::completion_capacity::RUNTIME_POLICY_PATH),&runtime,0,0,0o444);
    Runtime::open().unwrap().book().unwrap();
    if modes {return json!({"root":root,"base":base,"state":state,"policy_path":policy_path,
        "policy_sha256":policy_sha,"runtime":runtime,"broker":broker,"seed":legacy_seed,"legacy_image_bytes":policy["legacy"]["bounds"]["image_bytes"],"uid":uid,"gid":gid});}
    if mixed {
        child(&root,uid,gid,"mixed-admit");
        let admission:Value=serde_json::from_slice(&fs::read(state.join("mixed-admission.json")).unwrap()).unwrap();
        let original=&admission["admitted"][0]["original"];
        let floor_path=state.join("broker-floor.json");
        let floor=&admission["floor"];
        child(&root,uid,gid,"mixed-interrupt");
        child(&root,uid,gid,"mixed-observe-interrupted");
        let observed:Value=serde_json::from_slice(&fs::read(state.join("mixed-floor-observation.json")).unwrap()).unwrap();
        let floor_meta=fs::symlink_metadata(&floor_path).unwrap();
        assert!(floor_meta.is_file()&&!floor_meta.file_type().is_symlink());
        assert_eq!(observed["uid"],uid);
        assert_eq!(observed["device"],floor_meta.dev());assert_eq!(observed["inode"],floor_meta.ino());
        assert_eq!(observed["sha256"],raw_digest(&fs::read(&floor_path).unwrap()));
        assert_eq!(observed["floor"],*floor);
        let wal_bytes=fs::metadata(state.join("broker/broker.sqlite3-wal")).unwrap().len();
        assert!(wal_bytes>0);
        let book=Book::open(&policy_path,&policy_sha).unwrap();
        let pending=book.pending_native_transfers("broker").unwrap();
        assert_eq!(pending.len(),1);
        assert_eq!(pending[0]["original"],*original);
        assert_eq!(pending[0]["transfer"]["logical"]["before"]["floor_sha256"],raw_digest(&canonical(floor).unwrap()));
        let mut stranger=(*original).clone();
        stranger["operation_id"]=json!("mixed-fenced-probe");
        stranger["retry_digest"]=json!(raw_digest(b"mixed-fenced-probe"));
        stranger["route"]=json!("migration");
        let retained=book.native_usage().unwrap().retained_for_recovery(&book).unwrap();
        assert_eq!(book.begin(&stranger,"migration-fixture",&retained).unwrap_err(),"capacity_reconciliation_required");
        assert!(book.lookup(&stranger).is_err());
        assert!(book.recover_storage_write::<()>(&stranger,"broker",|_|panic!("unbound recovery")).is_err());
        assert_eq!(book.pending_native_transfers("broker").unwrap(),pending);
        drop(book);
        child(&root,uid,gid,"mixed-recover");
        let result:Value=serde_json::from_slice(&fs::read(state.join("mixed-result.json")).unwrap()).unwrap();
        let floor_after=&result["floor"];
        assert_eq!(floor_after["revision"].as_u64().unwrap(),floor["revision"].as_u64().unwrap()+1);
        assert_eq!(raw_digest(&canonical(floor_after).unwrap()),pending[0]["transfer"]["logical"]["after"]["floor_sha256"]);
        assert_eq!(fs::read(&floor_path).unwrap(),canonical(floor_after).unwrap());
        assert_eq!(result["callers"],16);assert_eq!(result["granted"],3);assert_eq!(result["refused"],13);
        let book=Book::open(&policy_path,&policy_sha).unwrap();
        assert!(book.pending_native_transfers("broker").unwrap().is_empty());
        for row in result["admitted"].as_array().unwrap() {
            let current=book.lookup(&row["original"]).unwrap();
            assert_eq!(current["state"],"admitted");
            for field in ["key","original","policy_sha256","profile","native_binding","allocation_binding"] {
                assert_eq!(current[field],row["record"][field]);
            }
        }
        drop(book);
        mixed::finalize_archive_placeholders(base,&state,uid,gid);
        return json!({"root":root,"base":base,"state":state,"policy_path":policy_path,"policy_sha256":policy_sha,
            "runtime":runtime,"proof":{"recovery":result,"peer_allocator":allocation_identity(peer.unwrap()).unwrap(),"interrupted":{"exit_code":86,"wal_bytes":wal_bytes,
                "original":original,"transfer":pending[0]["transfer"],"floor":floor,"new_migration_admission_fenced":true}},
            "uid":uid,"gid":gid,"broker":broker,
            "expected_hex":result["expected_hex"],"history":result["history"],"release_manifest":manifest_path,
            "reader":releases.join(&release).join("bin/climax-broker-service")});
    }
    if legacy {
        let outcome=Command::new("/usr/bin/setpriv").args(["--reuid",&uid.to_string(),"--regid",&gid.to_string(),"--clear-groups","--"])
            .arg(std::env::current_exe().unwrap()).args(["sqlite::capacity_runtime_tests::broker_capacity_runtime_child","--exact","--ignored","--nocapture","--test-threads=1"])
            .env_clear().env("PATH","/usr/bin:/bin").env("CLIMAX_ROOT_TEST_ROOT",&root)
            .env("CLIMAX_BROKER_RUNTIME_PHASE","legacy-refuse-crash").env("CLIMAX_SQLITE_CRASH","after_commit").output().unwrap();
        assert_eq!(outcome.status.code(),Some(86),"{}",String::from_utf8_lossy(&outcome.stderr));
        let before_crash:Value=serde_json::from_slice(&fs::read(state.join("legacy-before-crash.json")).unwrap()).unwrap();
        assert_eq!(before_crash["grant_refused_before_sql"],true);assert_eq!(before_crash["revision"],1);
        assert_eq!(before_crash["original"],legacy_seed["original"]);
        let wal=fs::metadata(state.join("broker/broker.sqlite3-wal")).unwrap();assert!(wal.len()>0);
        let book=Book::open(&policy_path,&policy_sha).unwrap();
        let pending=book.pending_native_transfers("broker").unwrap();assert_eq!(pending.len(),1);
        assert_eq!(pending[0]["original"],legacy_seed["original"]);
        assert_eq!(book.native_usage().unwrap().legacy_status(&book).unwrap()["mode"],"legacy_degraded");
        child(&root,uid,gid,"legacy-observe-interrupted");
        let observed:Value=serde_json::from_slice(&fs::read(state.join("legacy-floor-observation.json")).unwrap()).unwrap();
        assert_eq!(observed["uid"],uid);
        assert_eq!(observed["floor"],before_crash["floor"]);
        let floor_path=state.join("broker-floor.json");let floor_meta=fs::symlink_metadata(&floor_path).unwrap();
        assert!(floor_meta.is_file()&&!floor_meta.file_type().is_symlink());
        assert_eq!(observed["device"],floor_meta.dev());assert_eq!(observed["inode"],floor_meta.ino());
        assert_eq!(observed["sha256"],raw_digest(&fs::read(&floor_path).unwrap()));
        let interrupted=json!({"exit_code":86,"hook":"after_commit","wal_bytes":wal.len(),"wal_allocated_bytes":wal.blocks()*512,
            "pending":pending,"floor":observed["floor"],"floor_observation":observed});
        save(&state.join("legacy-interrupted.json"),&interrupted,uid,gid,0o600);drop(book);
        child(&root,uid,gid,"legacy-recover");
    } else {child(&root,uid,gid,"exercise");}
    if legacy {
        let result:Value=serde_json::from_slice(&fs::read(state.join("legacy-result.json")).unwrap()).unwrap();
        let book=Book::open(&policy_path,&policy_sha).unwrap();
        let mode=book.native_usage().unwrap().legacy_status(&book).unwrap();
        assert_eq!(mode["mode"],"legacy_degraded");
        assert_eq!(mode["reason"],"reservation_refused");
        assert!(book.native_usage().unwrap().restrict_legacy(&book,"legacy_controlled","unqualified_restart",&Value::Null).is_err());
        let current=book.lookup(&legacy_seed["original"]).unwrap();
        assert_eq!(current["original"],legacy_seed["original"]);
        assert_eq!(current["state"],"admitted");
        assert!(book.pending_native_transfers("broker").unwrap().is_empty());
        let saved=mode.clone();drop(book);
        let reopened=Book::open(&policy_path,&policy_sha).unwrap();
        assert_eq!(reopened.native_usage().unwrap().legacy_status(&reopened).unwrap(),saved);
        println!("ROOT_LEGACY_PHYSICAL_CREDIT {}",json!({"result":result,"mode":mode,"measurement":legacy_seed["measurement"],
            "configured_bounds":policy["legacy"]["bounds"],"actual_helper":true,"same_original":true,
            "no_automatic_requalification":true,"host_enospc":false,"terminal_completion_proven":false,"packaged_qualification":false}));
        drop(reopened);fs::remove_dir_all(base).unwrap();fs::remove_dir_all("/etc/climax").unwrap();return Value::Null;
    }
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
    assert!(book.pending_native_transfers("broker").unwrap().is_empty());
    let part=current["parts"].as_array().unwrap().iter().find(|p|p["store"]=="broker").unwrap();
    assert_eq!(part["database_consumed"],0);
    assert!(part["inode_generation"].as_u64().unwrap()>0);
    assert!(fs::metadata(state.join("broker/broker.sqlite3")).unwrap().len()>=climax_ipc::completion_capacity::CHECKPOINT_POOL_MIN_BYTES);
    // Format 2 counts the retained T0, permit and consumption. The policy
    // change advances the durable revision without creating an execution event.
    let floor=&result["floor"];
    assert_eq!(floor["format"],"climax.broker-store/2");
    assert_eq!(floor["revision"],4);
    let usage=book.native_usage().unwrap().snapshot(&book).unwrap();
    assert_eq!(usage["broker"]["floor_sha256"],raw_digest(&canonical(floor).unwrap()));
    assert_eq!(usage["broker"]["used"]["events"],3);
    assert_eq!(usage["broker"]["used"]["attempts"],1);
    assert_eq!(fs::read_dir(base.join("broker-scratch")).unwrap().count(),1);
    drop(book);
    fs::remove_dir_all(base).unwrap();fs::remove_dir_all("/etc/climax").unwrap();
    println!("ROOT_BROKER_CAPACITY funded_checkpoint_pool=true reusable_inode_pool=true actual_broker_sql=true actual_helper=true reserved_snapshot=true native_original=true grant=true lost_ready=true lost_floor_ack=true restart=true no_effect_resubmitted=true original_pending_preserved=true offline_lease_capacity=true identical_lease_noops=50 packaged_qualification=false supervisor_sql=fixture");
    Value::Null
}
#[test]
#[ignore="child of explicit root broker runtime fixture"]
fn broker_capacity_runtime_child() {
    guard();assert!(!rustix::process::geteuid().is_root());
    let phase=std::env::var("CLIMAX_BROKER_RUNTIME_PHASE").unwrap();
    let state=Path::new(if phase.starts_with("mixed-"){"/mnt/capacity/host/state"}else{"/mnt/capacity/state"});let f=fixtures();
    let broker=Record::from_value(f["plan"]["components"]["broker"].clone(),"component").unwrap();
    if phase=="mixed-seed" {mixed::seed(state,broker);return;}
    if phase=="mixed-admit" {mixed::native_admit(state,broker);return;}
    if phase=="mixed-interrupt" {mixed::interrupt_transfer(state,broker);return;}
    if phase=="mixed-recover" {mixed::recover_transfer(state,broker);return;}
    if phase=="legacy-seed" {legacy_seed(state,broker);return;}
    if phase=="legacy-modes-inspector" {legacy_modes::inspector(state,broker);return;}
    if phase=="legacy-modes-prepare" {legacy_modes::prepare_owner(state,broker);return;}
    if phase=="legacy-modes-authority" {legacy_modes::authority(state,broker);return;}
    if phase=="legacy-refuse-crash" {legacy_refuse_crash(state,broker);panic!("required after_commit hook did not fire");}
    if matches!(phase.as_str(),"legacy-observe-interrupted"|"mixed-observe-interrupted") {
        let uid=rustix::process::getuid().as_raw();assert_ne!(uid,0);
        assert_eq!(rustix::process::geteuid().as_raw(),uid);
        let path=state.join("broker-floor.json");
        let floor=climax_ipc::production::load(&path).unwrap();
        let meta=fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_file()&&!meta.file_type().is_symlink());assert_eq!(meta.uid(),uid);
        let receipt=json!({"uid":uid,"floor":floor,"device":meta.dev(),"inode":meta.ino(),
            "sha256":raw_digest(&fs::read(&path).unwrap())});
        let receipt_name=if phase=="legacy-observe-interrupted" {
            "legacy-floor-observation.json"
        } else {"mixed-floor-observation.json"};
        save(&state.join(receipt_name),&receipt,uid,rustix::process::getgid().as_raw(),0o600);
        return;
    }
    if phase=="legacy-recover" {legacy_recover(state,broker);return;}
    if phase=="seed" {
        let initial=MemoryStore::new(broker,vec![],true).unwrap().snapshot().unwrap();
        let mut inner=checkpoint::create(&state.join("broker"),initial.clone(),true).unwrap();
        let report=inner.prepare_checkpoint_capacity().unwrap();
        assert!(report["database_bytes"].as_u64().unwrap()>=climax_ipc::completion_capacity::CHECKPOINT_POOL_MIN_BYTES);
        let owner=crate::production::checkpoint_test_owner(inner,state.join("broker-floor.json")).unwrap();
        let floor=climax_ipc::production::load(&state.join("broker-floor.json")).unwrap();
        let usage=capacity::usage(&initial,&floor,codec::encode(&initial).unwrap().len(),&limits()).unwrap();
        save(&state.join("seed-usage.json"),&usage,rustix::process::getuid().as_raw(),rustix::process::getgid().as_raw(),0o600);
        drop(owner);return;
    }
    assert_eq!(phase,"exercise");
    let open=||{
        let owner=Durable::open_capacity_checked(state,&broker,false,||Ok(())).unwrap();
        let measured=owner.storage_observation().unwrap();
        assert_eq!(measured["database_max_pages"],measured["database_pages"],"funded page cap survives startup/recovery");
        owner
    };
    let mut owner=open();
    owner.transaction(0,checkpoint::tests::reserve).unwrap();
    let original=capacity::original(&owner.snapshot().unwrap().operations()["operation-a"]);
    let admission=Client::lookup("broker","operation",original.clone()).unwrap();
    assert_eq!(admission["state"],"admitted");
    owner.transaction(1,checkpoint::tests::issue).unwrap();
    let cancel=|s:&mut DomainState|{s.operations.get_mut("operation-a").unwrap().cancel_requested=true;Ok(())};
    owner.transaction(2,cancel).unwrap();owner.transaction(3,cancel).unwrap();
    assert_eq!(owner.snapshot().unwrap().revision(),3);
    let retained=owner.snapshot().unwrap().operations()["operation-a"].clone();
    drop(owner);let mut owner=open();
    let runtime=Runtime::open().unwrap();
    assert_eq!(owner.transaction_guarded(3,|s|s.select_policy(1,&"7".repeat(64)),
        |p|capacity::Write::prepare(&runtime,p,None),
        |write|{drop(write);Err("capacity_fixture_lost_ack")}),Err("capacity_fixture_lost_ack"));
    assert_eq!(owner.snapshot(),Err("quarantined"));
    drop(owner);let mut owner=open();
    assert_eq!(owner.snapshot().unwrap().revision(),4);
    assert_eq!(owner.snapshot().unwrap().operations()["operation-a"],retained);
    assert_eq!(owner.transaction_guarded(4,|s|s.select_policy(2,&"8".repeat(64)),|p| {
        let write=capacity::Write::prepare(&runtime,p,None)?;drop(write);
        Err::<(),_>("capacity_prepare_uncertain")
    },|()|panic!("no SQL after uncertain preparation")),Err("capacity_prepare_uncertain"));
    assert_eq!(owner.snapshot(),Err("quarantined"));drop(owner);
    let owner=open();let snapshot=owner.snapshot().unwrap();
    assert_eq!(snapshot.revision(),4);assert_eq!(snapshot.operations()["operation-a"],retained);
    let corpus:Value=serde_json::from_str(include_str!("../../../../tests/conformance/climax/v2/corpus.json")).unwrap();
    let payload=&corpus["fixtures"]["policy-lease"];
    let signed=json!({"schema":"climax.signed-evidence/1","kind":"policy-lease","key_ref":payload["key_ref"],
        "payload_hex":climax_contracts::canonical::hex(&canonical(payload).unwrap()),"signature_hex":"00".repeat(64)});
    let lease=climax_contracts::native::Record::from_value(signed,"signed-evidence").unwrap();
    let mut owner=owner;
    owner.retain_offline_lease(4,&lease).unwrap();
    let maintenance=Client::lookup("broker","maintenance",Value::Null).unwrap();
    let before=fs::metadata(state.join("broker/offline-lease.json")).unwrap();
    for _ in 0..50 {owner.retain_offline_lease(4,&lease).unwrap();}
    assert_eq!(Client::lookup("broker","maintenance",Value::Null).unwrap(),maintenance);
    assert_eq!(fs::metadata(state.join("broker/offline-lease.json")).unwrap().ino(),before.ino());
    drop(owner);let owner=open();
    assert_eq!(owner.snapshot().unwrap().operations()["operation-a"],retained);
    assert_eq!(climax_ipc::production::load(&state.join("broker/offline-lease.json")).unwrap(),*lease.value());
    let current=Client::lookup("broker","operation",original.clone()).unwrap();
    assert_eq!(current["native_binding"],admission["native_binding"]);
    let floor=climax_ipc::production::load(&state.join("broker-floor.json")).unwrap();
    save(&state.join("fixture-result.json"),&json!({"original":original,"initial_admission":admission,"floor":floor}),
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

// A genuine historical /1 database, not a checkpoint file with a rewritten marker.
fn legacy_seed(state:&Path,broker:Record) {
    let path=state.join("broker");let mut store=SqliteStore::create_historical_fixture(&path,broker).unwrap();
    let initial=store.snapshot().unwrap();store.transaction(0,checkpoint::tests::reserve).unwrap();
    let before=store.snapshot().unwrap();assert!(!migration_import::activation_quiescent(&before));
    let native=store.floor().unwrap();
    let floor=json!({"revision":native.revision,"sequence":native.sequence,"claims":native.claims,"attempts":native.attempts,"digest":native.digest});
    let history=store.legacy_history_proof(&native).unwrap();
    let measurement=store.storage_observation().unwrap();
    let mut grant=Value::Null;
    assert_eq!(store.transaction_guarded(1,checkpoint::tests::issue,|pending| {
        let p=capacity::describe(pending,&limits(),None)?;assert_eq!(p.charge,"grant");
        grant=json!({"before":p.before,"after":p.after});Err::<(),_>("fixture_measurement_only")
    }),Err("fixture_measurement_only"));
    assert_eq!(store.snapshot().unwrap(),before);assert_eq!(store.floor().unwrap(),native);
    let original=capacity::original(&before.operations()["operation-a"]);
    let usage=capacity::usage(&before,&floor,codec::encode(&before).unwrap().len(),&limits()).unwrap();
    let uid=rustix::process::getuid().as_raw();let gid=rustix::process::getgid().as_raw();
    save(&state.join("broker-floor.json"),&floor,uid,gid,0o600);
    save(&state.join("seed-usage.json"),&usage,uid,gid,0o600);
    save(&state.join("legacy-seed.json"),&json!({"original":original,"grant":grant,"measurement":measurement,
        "history_sha256":raw_digest(&canonical(&history).unwrap()),
        "history_prefix":[climax_contracts::canonical::hex(&codec::encode(&initial).unwrap()),climax_contracts::canonical::hex(&codec::encode(&before).unwrap())]}),uid,gid,0o600);
}
fn legacy_refuse_crash(state:&Path,broker:Record) {
    let open=||Durable::open_capacity_checked(state,&broker,false,||Ok(())).unwrap();
    let mut owner=open();let before=owner.snapshot().unwrap();
    assert!(!migration_import::activation_quiescent(&before));
    let original=capacity::original(&before.operations()["operation-a"]);
    let admission=Client::lookup("broker","operation",original.clone()).unwrap();
    let floor=climax_ipc::production::load(&state.join("broker-floor.json")).unwrap();
    let names=["broker.sqlite3","broker.sqlite3-wal","FORMAT"];
    let bytes:Vec<_>=names.iter().map(|n|fs::read(state.join("broker").join(n)).unwrap()).collect();
    assert_eq!(owner.transaction(1,checkpoint::tests::issue),Err("capacity_refused"));
    assert_eq!(owner.snapshot().unwrap(),before);assert_eq!(climax_ipc::production::load(&state.join("broker-floor.json")).unwrap(),floor);
    for (name,old) in names.iter().zip(&bytes) {assert_eq!(fs::read(state.join("broker").join(name)).unwrap(),*old);}
    assert_eq!(Client::lookup("broker","operation",original.clone()).unwrap(),admission);
    let reader=Connection::open_with_flags(state.join("broker/broker.sqlite3"),OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    reader.busy_timeout(Duration::from_millis(20)).unwrap();
    assert!(reader.execute_batch("BEGIN; SELECT count(*) FROM history;").is_err(),"exclusive qualified owner refuses competing reader");drop(reader);
    let uid=rustix::process::getuid().as_raw();let gid=rustix::process::getgid().as_raw();
    save(&state.join("legacy-before-crash.json"),&json!({"original":original,"admission":admission,"revision":before.revision(),
        "state_hex":climax_contracts::canonical::hex(&codec::encode(&before).unwrap()),"floor":floor,"grant_refused_before_sql":true,
        "reader_refused":true}),uid,gid,0o600);
    // Existing-original progress is not a fresh grant. The existing test hook
    // exits after real SQL commit and BEFORE protected-floor/WAL drain.
    owner.transaction(1,|s|{s.operations.get_mut("operation-a").unwrap().cancel_requested=true;Ok(())}).unwrap();
    panic!("required after_commit hook did not fire");
}
fn legacy_recover(state:&Path,broker:Record) {
    let retained:Value=serde_json::from_slice(&fs::read(state.join("legacy-before-crash.json")).unwrap()).unwrap();
    let interrupted:Value=serde_json::from_slice(&fs::read(state.join("legacy-interrupted.json")).unwrap()).unwrap();
    assert_eq!(interrupted["exit_code"],86);assert!(interrupted["wal_bytes"].as_u64().unwrap()>0);
    let open=||Durable::open_capacity_checked(state,&broker,false,||Ok(())).unwrap();
    let mut owner=open();let expected=owner.snapshot().unwrap();
    let mut exact_before=codec::decode(&climax_contracts::canonical::unhex(retained["state_hex"].as_str().unwrap()).unwrap()).unwrap();
    exact_before.revision=2;exact_before.operations.get_mut("operation-a").unwrap().cancel_requested=true;
    assert_eq!(expected,exact_before,"only the interrupted original cancellation committed, no replay or history replacement");
    assert_eq!(expected.revision(),2);assert!(expected.operations()["operation-a"].cancel_requested);
    assert_eq!(expected.operations()["operation-a"].attempts.len(),0);
    let original=capacity::original(&expected.operations()["operation-a"]);assert_eq!(original,retained["original"]);
    let expected_floor=climax_ipc::production::load(&state.join("broker-floor.json")).unwrap();
    assert_eq!(expected_floor["revision"],2);
    let observation=owner.storage_observation().unwrap();
    assert_eq!(observation["history_rows"],3);assert_eq!(observation["files"]["broker.sqlite3-wal"]["bytes"],0);
    let report=owner.maintain_legacy(||Ok(())).unwrap();
    assert_eq!(report["checkpoint"]["wal_after"],0);assert_eq!(climax_ipc::production::load(&state.join("broker-floor.json")).unwrap(),expected_floor);
    assert_eq!(owner.snapshot().unwrap(),expected);drop(owner);
    let reopened=open();assert_eq!(reopened.snapshot().unwrap(),expected);
    assert_eq!(climax_ipc::production::load(&state.join("broker-floor.json")).unwrap(),expected_floor);
    let after=Client::lookup("broker","operation",original.clone()).unwrap();
    for field in ["key","original","policy_sha256","profile","native_binding","allocation_binding"] {assert_eq!(after[field],retained["admission"][field]);}
    assert_eq!(reopened.storage_observation().unwrap()["history_rows"],3);drop(reopened);
    let independent=crate::production::minimum(&expected_floor).unwrap();
    let inspection=SqliteStore::inspect_legacy_stopped(&state.join("broker"),&broker,&independent,139*1048576+64).unwrap();
    let mut connection=Connection::open_with_flags("file:/mnt/capacity/state/broker/broker.sqlite3?immutable=1",
        OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_URI|OpenFlags::SQLITE_OPEN_NOFOLLOW).unwrap();
    connection.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;").unwrap();
    let seed:Value=serde_json::from_slice(&fs::read(state.join("legacy-seed.json")).unwrap()).unwrap();
    for (i,old) in seed["history_prefix"].as_array().unwrap().iter().enumerate() {
        let actual=history_archive::revision(&mut connection,&broker,&independent,&inspection.report["history"],i as u64).unwrap();
        assert_eq!(climax_contracts::canonical::hex(&codec::encode(&actual).unwrap()),old.as_str().unwrap());
    }
    assert_eq!(history_archive::revision(&mut connection,&broker,&independent,&inspection.report["history"],2).unwrap(),expected);
    inspection.check().unwrap();drop(connection);
    let credit:Value=serde_json::from_slice(&fs::read(state.join("legacy-credit.json")).unwrap()).unwrap();
    let result=json!({"original":original,"grant_refused_before_sql":true,"history_rows":3,
        "all_prior_revisions_equal":true,"original_history_sha256":seed["history_sha256"],"credit":credit,
        "configured_physical_credit_refused":true,"original_cancel_progress":true,"reader_refused":true,
        "observation_after_recovery":observation,"interrupted":interrupted,"maintenance":report,"restart_preserved":true});
    save(&state.join("legacy-result.json"),&result,rustix::process::getuid().as_raw(),rustix::process::getgid().as_raw(),0o600);
}
