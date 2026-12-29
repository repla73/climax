use super::*;
use std::os::unix::fs::{MetadataExt,PermissionsExt,OpenOptionsExt,DirBuilderExt};

fn fixture_guard()->PathBuf {
    let root=PathBuf::from(std::env::var_os("CLIMAX_ROOT_TEST_ROOT").expect("explicit bounded root runner"));
    assert_eq!(root.parent(),Some(Path::new("/tmp")));
    assert!(root.file_name().unwrap().to_str().unwrap().starts_with("climax-migration-root-"));
    for (view,relative) in [("/etc","etc"),("/mnt","mnt"),("/usr/libexec","libexec")] {
        let a=fs::metadata(view).unwrap();let b=fs::metadata(root.join(relative)).unwrap();
        assert_eq!((a.dev(),a.ino()),(b.dev(),b.ino()),"private fixture mount required");
    }
    root
}
fn file(path:&Path,bytes:&[u8],uid:u32,gid:u32,mode:u32) {
    let mut f=fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(path).unwrap();
    f.write_all(bytes).unwrap();
    std::os::unix::fs::chown(path,Some(uid),Some(gid)).unwrap();
    f.set_permissions(fs::Permissions::from_mode(mode)).unwrap();f.sync_all().unwrap();
    File::open(path.parent().unwrap()).unwrap().sync_all().unwrap();
}
#[test]
fn capacity_client_distinguishes_no_send_from_bound_refusal_and_partial_response() {
    assert!(matches!(Client::prepare_write(Err("capacity_runtime_helper".into())), Err(PrepareError::NotSent)));
    for response_case in ["refused","partial","lost","mismatch","wrong-detail","wrong-stage"] {
        let (stream, mut peer) = UnixStream::pair().unwrap();
        timeout(&stream).unwrap();
        let request=json!({"action":"write","domain":"broker","schema":SCHEMA});
        let client=Client{stream, child:Some(Command::new("/bin/true").spawn().unwrap()),
            request:request.clone(), ready:Value::Null,
            #[cfg(feature="test-observation")] phase:"request_send"};
        let responder=std::thread::spawn(move || {
            let frame=receive(&mut peer).unwrap();
            assert_eq!(frame,request);
            match response_case {
                "partial"=>peer.write_all(&[0,0]).unwrap(),
                "lost"=>(),
                "mismatch"=>send(&mut peer,&response(&json!({}),"refused",Value::Null).unwrap()).unwrap(),
                "wrong-detail"=>send(&mut peer,&response(&frame,"refused",json!({})).unwrap()).unwrap(),
                "wrong-stage"=>send(&mut peer,&response(&frame,"complete",Value::Null).unwrap()).unwrap(),
                _=>send(&mut peer,&response(&frame,"refused",Value::Null).unwrap()).unwrap(),
            }
        });
        let result=Client::prepare_write(Ok(client));
        responder.join().unwrap();
        if response_case=="refused" {
            assert!(matches!(result,Err(PrepareError::Refused)));
        } else {
            assert!(matches!(result,Err(PrepareError::Uncertain)),"{response_case}");
        }
    }
}

#[test]
fn capacity_frame_fragments_share_one_deadline_for_header_and_payload() {
    let (mut reader,mut writer)=UnixStream::pair().unwrap();
    let deadline=std::time::Instant::now()+Duration::from_millis(80);
    let sender=std::thread::spawn(move || {
        for byte in [0,0,0,4,b'n',b'u',b'l',b'l'] {
            if writer.write_all(&[byte]).is_err(){break;}
            std::thread::sleep(Duration::from_millis(25));
        }
    });
    assert!(receive_by(&mut reader,deadline).is_err());
    drop(reader);
    sender.join().unwrap();
}

#[test]
fn capacity_child_deadline_preserves_uncertainty_and_reaps_only_the_original() {
    let mut child=Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let start=std::time::Instant::now();
    assert_eq!(bounded_exit(&mut child,Duration::from_millis(10)).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut);
    assert!(child.try_wait().unwrap().is_none());
    let id=child.id();
    finish_child(child);
    check_reapers().unwrap();
    assert!(!Path::new(&format!("/proc/{id}")).exists());
    assert!(start.elapsed()<Duration::from_secs(1));
}

fn directory(path:&Path,uid:u32,gid:u32,mode:u32) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    std::os::unix::fs::chown(path,Some(uid),Some(gid)).unwrap();
    fs::set_permissions(path,fs::Permissions::from_mode(mode)).unwrap();
}
fn identity(path:&Path)->Value {let m=fs::metadata(path).unwrap();json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode()})}
fn mount(p:&Path)->Value {climax_ipc::completion_capacity::allocation_identity(p).unwrap()}
fn json_file(path:&Path,value:&Value,uid:u32,gid:u32,mode:u32)->String {
    let raw=canonical(value).unwrap();let digest=raw_digest(&raw);file(path,&raw,uid,gid,mode);digest
}
fn observation(job:&Value)->Value {
    let floor:Value=serde_json::from_slice(&fs::read("/mnt/capacity/broker-floors/floor.json").unwrap()).unwrap();
    let sequence=floor["sequence"].as_u64().unwrap();
    json!({"used":{"events":sequence,"attempts":0,"exchanges":0},"limits":job["limits"],
        "floor_sha256":raw_digest(&canonical(&floor).unwrap()),"head_bytes":1024+16*sequence})
}
fn next(before:&Value)->(Value,Value) {
    let seq=before["used"]["events"].as_u64().unwrap()+1;
    let floor=json!({"sequence":seq,"digest":format!("{seq:064x}")});
    let mut after=before.clone();after["floor_sha256"]=json!(raw_digest(&canonical(&floor).unwrap()));
    after["used"]["events"]=json!(seq);after["head_bytes"]=json!(1024+16*seq);
    (after,floor)
}
fn publish_floor(floor:&Value) {
    let dir=Path::new("/mnt/capacity/broker-floors");
    file(&dir.join("floor.pending"),&canonical(floor).unwrap(),
        rustix::process::getuid().as_raw(),rustix::process::getgid().as_raw(),0o600);
    fs::rename(dir.join("floor.pending"),dir.join("floor.json")).unwrap();
    File::open(dir).unwrap().sync_all().unwrap();
}
fn proof(owner:&Value,actual:&Value)->Value {
    json!({"original":owner,"floor_sha256":actual["floor_sha256"],
        "receipt_sha256":"9".repeat(64),"outcome":"pending"})
}

#[test]
#[ignore="requires explicit bounded root runner with private /etc /mnt /usr/libexec"]
fn root_native_capacity_transport() {
    root_transport_case(false);
    root_transport_case(true);
}
fn root_transport_case(legacy_modes:bool) {
    let root=fixture_guard();assert!(rustix::process::getuid().is_root());
    let uid=std::env::var("CLIMAX_ROOT_TEST_UID").unwrap().parse::<u32>().unwrap();
    let gid=std::env::var("CLIMAX_ROOT_TEST_GID").unwrap().parse::<u32>().unwrap();
    assert!(uid>=1000 && gid>=1000);
    let base=Path::new("/mnt/capacity");directory(base,0,0,0o755);
    let fixture:Value=serde_json::from_str(include_str!("../../../tests/conformance/climax/v1/corpus.json")).unwrap();
    let broker=fixture["fixtures"]["plan"]["components"]["broker"].clone();
    let supervisor=fixture["fixtures"]["plan"]["components"]["supervisor"].clone();
    let host=json!({"host_ref":"host-a","host_generation":"3"});
    let original=json!({"host":host,"broker":broker,"operation_id":"original-transport","request_digest":"d".repeat(64),
        "retry_digest":"e".repeat(64),"route":"ordinary","generation":1,"native_owner":supervisor});
    let native_sha=actual(&File::open("/proc/self/exe").unwrap()).unwrap();
    let helper_sha=actual(&File::open(LAUNCHER).unwrap()).unwrap();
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
    let manifest=json!({"schema":"climax.fixture-capacity-manifest/1","host_dependencies":deps,
        "files":[{"path":"bin/climax-workload-launcher","sha256":helper_sha},
                 {"path":"bin/climax-broker-service","sha256":native_sha},
                 {"path":"bin/climax-supervisor-service","sha256":dependency_sha}]});
    let release=raw_digest(&canonical(&manifest).unwrap());
    let releases=base.join("releases");directory(&releases,0,0,0o755);
    directory(&releases.join(&release),0,0,0o755);
    let manifest_path=releases.join(&release).join("manifest.json");json_file(&manifest_path,&manifest,0,0,0o444);
    let deployment=base.join("deployment");directory(&deployment,uid,gid,0o700);
    directory(&deployment.join("lifecycle"),uid,gid,0o700);
    file(&deployment.join("lifecycle/writer.lock"),b"",uid,gid,0o600);
    let epoch=13;
    let activation=json!({"schema":"climax.production-activation/1","root":deployment,"release_store":releases,
        "mode":"active","current":release,"epoch":epoch,"requirements":{"domains":{
            "broker":{"enabled_writes":[crate::capacity::OUTPUT_COLLECTION_CAPABILITY,BROKER_CAPABILITY]},
            "supervisor":{"enabled_writes":[SUPERVISOR_CAPABILITY]}}}});
    let activation_path=deployment.join("lifecycle/activation.json");
    let activation_sha=json_file(&activation_path,&activation,uid,gid,0o600);
    json_file(&deployment.join("lifecycle/floor.json"),&json!({"schema":"climax.activation-floor/1",
        "epoch":epoch,"activation_digest":activation_sha}),uid,gid,0o600);
    json_file(&deployment.join("installation.json"),&json!({"schema":"climax.installation/3",
        "activation_digest":activation_sha,"activation_epoch":epoch,"release":release,"release_store":releases}),uid,gid,0o600);
    let ledger=base.join("ledger");directory(&ledger,0,0,0o700);
    let gate=ledger.join("writer.lock");file(&gate,b"",0,0,0o600);
    let cache=base.join("usage");directory(&cache,0,0,0o700);
    let tx="fixture-original-install";
    let mut usage_reference=climax_ipc::completion_capacity::NativeUsage::provision(&cache.join("usage.journal"),tx).unwrap();
    let limits=json!({"events":1000,"attempts":100,"exchanges":100});
    let mut stores=vec![];let mut parts=vec![];let mut runtime_stores=json!({});let mut usage=json!({});
    let mut profiles=vec![];let mut maintenance=vec![];
    for name in ["broker","supervisor"] {
        let reserve=base.join(format!("{name}-reserve"));directory(&reserve,0,0,0o700);
        let data=base.join(format!("{name}-data"));directory(&data,uid,gid,0o700);
        let floors=base.join(format!("{name}-floors"));directory(&floors,uid,gid,0o700);
        let floor=floors.join("floor.json");
        let floor_sha=json_file(&floor,&json!({"sequence":0,"digest":"f".repeat(64)}),uid,gid,0o600);
        usage_reference["floors"][name]=json!(floor);
        let mut store=json!({"name":name,"directory":reserve,"identity":identity(&reserve),"mount":mount(&reserve),
            "allocation_owner":{"uid":uid,"gid":gid},"data":data,"data_identity":identity(&data),
            "files":["native.db","native.wal"],"limits":limits,"protected":{"bytes":4096,"inodes":1},
            "auxiliary_files":(["floor.json","floor.pending"].iter().map(|p|json!({"path":floors.join(p),
                "parent_identity":identity(&floors),"uid":uid,"gid":gid,"mode":0o100600})).collect::<Vec<_>>())});
        if name=="broker" {store["image_limit_bytes"]=json!(1_048_576);store["inode_model"]=json!("native-peak-inodes/1");}
        stores.push(store);
        parts.push(json!({"store":name,"bytes":1_048_576,"inodes":16,"slots":{"events":16,"attempts":4,"exchanges":16}}));
        usage[name]=json!({"used":{"events":0,"attempts":0,"exchanges":0},"limits":limits,"floor_sha256":floor_sha});
        if name=="broker" {usage[name]["head_bytes"]=json!(1024);}
        let profile=format!("maintenance-{name}");
        let mut maint=original.clone();maint["operation_id"]=json!(profile);maint["route"]=json!("maintenance");
        maint["native_owner"]=if name=="broker"{broker.clone()}else{supervisor.clone()};
        profiles.push(json!({"name":profile,"route":"maintenance","image_growth_bytes":if name=="broker"{4096}else{0},
            "derivation_sha256":"a".repeat(64),"parts":[{"store":name,"bytes":131072,"inodes":2,
                "slots":{"events":2,"attempts":0,"exchanges":0}}]}));
        maintenance.push((maint.clone(),profile.clone()));
        runtime_stores[name]=json!({"owner":maint["native_owner"],
            "peer":{"uid":uid,"gid":gid,"image_sha256":if name=="broker"{&native_sha}else{&dependency_sha},
                "asset":format!("bin/climax-{name}-service")},
            "limits":limits,"image_limit_bytes":if name=="broker"{json!(1_048_576)}else{Value::Null},
            "write_bytes":32768,"write_inodes":1,"maintenance":{"original":maint,"profile":profile}});
    }
    profiles.push(json!({"name":"operation","route":"ordinary","image_growth_bytes":4096,
        "derivation_sha256":"a".repeat(64),"parts":parts,
        "completion_minimum":{"image_growth_bytes":512,"parts":(["broker","supervisor"].iter().map(|name|
            json!({"store":name,"bytes":65536,"inodes":2,"slots":{"events":2,"attempts":0,"exchanges":2}})).collect::<Vec<_>>())}}));
    qualify_fixture_databases(&mut stores,&mut profiles);
    // Two independently admitted fixture owners each keep 512 KiB, plus
    // maintenance and existing pages. The earlier 1 MiB cap correctly refused
    // the second owner; this bounded fixture needs a 2 MiB database envelope.
    for store in &mut stores {store["database"]["max_bytes"]=json!(2*1048576);}
    if legacy_modes {
        let store=stores.iter_mut().find(|s|s["name"]=="broker").unwrap();
        store["database"]["allocation_model"]=json!(climax_ipc::completion_capacity::LEGACY_DATABASE_MODEL);
        store["database"]["max_bytes"]=json!(512*1024*1024);
        let header=File::options().write(true).open(base.join("broker-data/broker.sqlite3")).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&header,&1u32.to_be_bytes(),60).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&header,&1129073972u32.to_be_bytes(),68).unwrap();header.sync_all().unwrap();
    }
    let marker=base.join("broker-data/FORMAT");file(&marker,b"climax.broker-store/1\n",uid,gid,0o600);
    stores.iter_mut().find(|s|s["name"]=="broker").unwrap()["files"].as_array_mut().unwrap().push(json!("FORMAT"));
    let legacy=json!({"schema":"climax.legacy-storage-qualification/1","initial_mode":"legacy_controlled",
        "format":{"path":marker,"identity":identity(&marker),"sha256":raw_digest(b"climax.broker-store/1\n")},
        "initial_floor_sha256":usage["broker"]["floor_sha256"],"history_sha256":"2".repeat(64),
        "measurement_sha256":"3".repeat(64),"bounds":{"image_bytes":1048576,"wal_bytes":32768,"inspection_bytes":2097152,
            "write_bytes":32768,"checkpoint_bytes":32768,"settlement_bytes":65536,"new_margin_bytes":4096}});
    let mut policy=json!({"schema":"climax.completion-capacity/1","host":host,"broker":broker,"legacy":legacy,
        "ledger":{"path":ledger,"identity":identity(&ledger),"mount":mount(&ledger),"protected":{"bytes":4096,"inodes":1}},
        "gate":{"path":gate,"identity":identity(&gate)},"stores":stores,"profiles":profiles,"native_usage":usage_reference,
        "qualification":{"source_sha256":"a".repeat(64),"release_sha256":"0".repeat(64),"measurement_sha256":"c".repeat(64)},"max_owners":128});
    if !legacy_modes {policy.as_object_mut().unwrap().remove("legacy");}
    let policy_path=base.join("book.json");let policy_sha=json_file(&policy_path,&policy,0,0,0o444);
    let book=Book::open(&policy_path,&policy_sha).unwrap();book.initialize_native_usage(tx,&usage).unwrap();
    for (owner,profile) in &maintenance {
        book.begin(owner,profile,&usage).unwrap();
        let name=if owner["native_owner"]==broker{"broker"}else{"supervisor"};
        book.allocate_part(owner,name).unwrap();book.admit(owner,&usage).unwrap();
    }
    drop(book);
    let mut runtime=json!({"schema":"climax.completion-runtime/1","book":{"path":policy_path,"sha256":policy_sha},
        "host":host,"broker":broker,"launcher_sha256":helper_sha,
        "activation":{"path":activation_path,"sha256":activation_sha,"uid":uid},
        "release":{"manifest_path":manifest_path,"sha256":release},"host_runtime":deps,
        "stores":runtime_stores,"profiles":{"ordinary":"operation","admin":null}});
    directory(Path::new("/etc/climax"),0,0,0o755);
    // The new source-pinned fixture runtime reuses the exact original Book.
    // Its old release qualification is not silently changed or ignored.
    assert!(super::super::requalification::verify(&runtime,&policy["qualification"],None).is_err());
    let q=json!({"schema":"climax.completion-requalification/1","book":runtime["book"],
        "original_qualification":policy["qualification"],"runtime_sha256":raw_digest(&canonical(&runtime).unwrap()),
        "coverage":"unchanged-reservation-contract/1",
        "qualification":{"source_sha256":"f".repeat(64),"release_sha256":release,"measurement_sha256":"1".repeat(64)}});
    let qpath=base.join("requalification.json");let qsha=json_file(&qpath,&q,0,0,0o444);
    runtime["requalification"]=json!({"path":qpath,"sha256":qsha});
    json_file(Path::new(climax_ipc::completion_capacity::RUNTIME_POLICY_PATH),&runtime,0,0,0o444);
    validate_policy(&runtime).unwrap();
    let pinned=Runtime::open().unwrap();drop(pinned.book().unwrap());
    // The stopped lifecycle uses the selected predecessor's actual read-only
    // status command. Compare both compiled readers when the retained binary
    // is staged by the isolated root runner.
    let predecessor=Path::new("/fixture/predecessor-launcher");
    if predecessor.exists() {
        let status=|launcher:&Path|{
            let mut child=Command::new(launcher).arg("--completion-installer")
                .env_clear().stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
            child.stdin.take().unwrap().write_all(br#"{"action":"status"}"#).unwrap();
            let reply=child.wait_with_output().unwrap();assert!(reply.status.success());
            serde_json::from_slice::<Value>(&reply.stdout).unwrap()
        };
        let before=status(predecessor);let after=status(Path::new(LAUNCHER));
        assert_eq!(before,after);assert_eq!(before["floors_verified"],true);
        assert_eq!(before["book"]["sha256"],policy_sha);
        eprintln!("retained/current stopped status equal; floors verified; {} occupied originals",
            before["book_occupancy"]["occupied_owner_slots"]);
    }
    let old_qpath=base.join("requalification-original.json");
    fs::rename(&qpath,&old_qpath).unwrap();json_file(&qpath,&q,0,0,0o444);
    assert!(pinned.check().is_err(),"byte-identical replacement inode invalidates held root proof");
    fs::remove_file(&qpath).unwrap();fs::rename(&old_qpath,&qpath).unwrap();
    File::open(base).unwrap().sync_all().unwrap();drop(pinned);
    assert_eq!(raw_digest(&fs::read(&policy_path).unwrap()),policy_sha);
    if legacy_modes {
        use climax_ipc::completion_capacity::{RuntimePolicy,LegacyRequalification};
        let book=Book::open(&policy_path,&policy_sha).unwrap();
        for field in ["stores","profiles","write_window","maintenance"] {
            let mut invalid=runtime.clone();
            match field {
                "stores"=>invalid["stores"]=json!({}),
                "profiles"=>invalid["profiles"]["ordinary"]=Value::Null,
                "write_window"=>invalid["stores"]["broker"]["write_bytes"]=json!(4096),
                "maintenance"=>invalid["stores"]["broker"]["maintenance"]["profile"]=json!("operation"),
                _=>unreachable!(),
            }
            assert!(book.verify_runtime_policy(&invalid).is_err(),"{field}");
        }
        let before=book.native_usage().unwrap().restrict_legacy(&book,"legacy_degraded","fixture_pressure",
            &json!({"fixture":true})).unwrap();
        let selected=RuntimePolicy::open_fixed().unwrap();
        let snapshot=book.legacy_requalification_snapshot(&selected,"legacy_controlled").unwrap();
        let proof=json!({"transaction_id":"fixture-controlled-requalification","book":snapshot["book"],
            "runtime":snapshot["runtime"],"floor_sha256":snapshot["usage"]["broker"]["floor_sha256"],
            "usage_sha256":raw_digest(&canonical(&snapshot["usage"]).unwrap()),
            "originals_sha256":snapshot["originals_sha256"],"bounds_sha256":snapshot["bounds_sha256"],
            "history_sha256":"b".repeat(64),"measurement_sha256":"c".repeat(64),"checkpoint_verified":true});
        let record=json!({"schema":"climax.legacy-requalification/1","transaction_id":proof["transaction_id"],
            "expected_state_sha256":raw_digest(&canonical(&before).unwrap()),"expected_generation":before["generation"],
            "mode":"legacy_controlled","snapshot_sha256":raw_digest(&canonical(&snapshot).unwrap()),"native_proof":proof});
        let path=base.join("legacy-controlled-requalification.json");let sha=json_file(&path,&record,0,0,0o444);
        let certificate=LegacyRequalification::open(&path,&sha).unwrap();
        let state=book.native_usage().unwrap().requalify_legacy(&book,&selected,&certificate,|_|Ok(proof.clone())).unwrap();
        assert_eq!(state["mode"],"legacy_controlled");
        assert_eq!(book.legacy_requalification_snapshot(&selected,"legacy_controlled").unwrap(),snapshot);
        assert_eq!(raw_digest(&fs::read(&policy_path).unwrap()),policy_sha);
    }
    let mut settlement_original=original.clone();settlement_original["operation_id"]=json!("original-interrupted-inode-ack");
    json_file(&base.join("job.json"),&json!({"original":original,"limits":limits,"settlement_original":settlement_original,"legacy_modes":legacy_modes}),0,0,0o444);
    // Fixture-only root interruption after native acknowledgement and before
    // an inode allocation can be bound. No effect or native SQL is dispatched.
    let book=Book::open(&policy_path,&policy_sha).unwrap();
    book.begin(&settlement_original,"operation",&usage).unwrap();
    for name in ["broker","supervisor"] {book.allocate_part(&settlement_original,name).unwrap();}
    book.admit(&settlement_original,&usage).unwrap();
    let original_admission=book.admission_receipt(&settlement_original).unwrap();
    let original_key=book.lookup(&settlement_original).unwrap()["key"].as_str().unwrap().to_string();
    let unknown=base.join("broker-reserve").join(format!("{original_key}.rearm-1-0"));
    let guard=book.start_accounted_storage(&settlement_original,"broker",32768,1,&"7".repeat(64),&usage["broker"]).unwrap();
    guard.book().native_usage().unwrap().reconcile_transfer(guard.book(),&settlement_original,&usage["broker"]).unwrap();
    file(&unknown,b"",uid,gid,0o600);let unknown_identity=identity(&unknown);
    assert!(guard.finish_accounted(&usage["broker"]).is_err());
    let held=Command::new("/usr/bin/setpriv").args(["--reuid",&uid.to_string(),"--regid",&gid.to_string(),
        "--clear-groups","--"]).arg(std::env::current_exe().unwrap())
        .args(["capacity::transport::tests::capacity_native_transport_child","--exact","--ignored","--nocapture","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("CLIMAX_ROOT_TEST_ROOT",&root)
        .env("CLIMAX_INODE_HELD_QUERY","1").output().unwrap();
    assert!(held.status.success(),"{}",String::from_utf8_lossy(&held.stderr));
    let book=Book::open(&policy_path,&policy_sha).unwrap();
    let pending=book.lookup(&settlement_original).unwrap();
    assert!(pending["transfer"].get("settlement").is_some());
    assert_eq!(book.admission_receipt(&settlement_original).unwrap(),original_admission);
    let selected_floor=base.join("broker-floors/floor.json");let floor_bytes=fs::read(&selected_floor).unwrap();
    let rewrite=|raw:&[u8]| {
        let mut file=fs::OpenOptions::new().write(true).truncate(true).open(&selected_floor).unwrap();
        file.write_all(raw).unwrap();file.sync_all().unwrap();
    };
    rewrite(br#"{"untrusted":true}"#);
    assert_eq!(book.native_usage().unwrap().finish_inode_settlements(&book).unwrap_err(),"capacity_inode_settlement_floor");
    assert_eq!(book.lookup(&settlement_original).unwrap(),pending);
    rewrite(&floor_bytes);
    assert_eq!(identity(&unknown),unknown_identity);
    // Retire only the empty fault-injection file this fixture created. The
    // production path preserved it and refused adoption; all originals remain.
    fs::remove_file(&unknown).unwrap();File::open(unknown.parent().unwrap()).unwrap().sync_all().unwrap();
    drop(book);
    let result=Command::new("/usr/bin/setpriv").args(["--reuid",&uid.to_string(),"--regid",&gid.to_string(),
        "--clear-groups","--"]).arg(std::env::current_exe().unwrap())
        .args(["capacity::transport::tests::capacity_native_transport_child","--exact","--ignored","--nocapture","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("CLIMAX_ROOT_TEST_ROOT",&root)
        .output().unwrap();
    println!("{}",String::from_utf8_lossy(&result.stdout));
    assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
    let book=Book::open(&policy_path,&policy_sha).unwrap();
    // The broker child proved settlement and received "reclaimed". Other
    // originals, including interrupted settlement, still own their entries.
    let completed_key=raw_digest(&canonical(&json!([original["host"],original["broker"],original["operation_id"]])).unwrap());
    assert_eq!(fs::symlink_metadata(ledger.join(format!("{completed_key}.entry"))).unwrap_err().kind(),
        std::io::ErrorKind::NotFound);
    assert_eq!(fs::read_dir(&ledger).unwrap().count(),4);
    let recovered=book.lookup(&settlement_original).unwrap();
    assert_eq!(recovered["state"],"admitted");
    assert_eq!(recovered["parts"][0]["inode_generation"],1);
    assert_eq!(recovered["parts"][0]["inode_consumed"],0);
    assert_eq!(book.admission_receipt(&settlement_original).unwrap(),original_admission);
    assert_eq!(fs::metadata(base.join("broker-data/native.db")).unwrap().len(),8192);
    assert_eq!(book.native_usage().unwrap().snapshot(&book).unwrap()["broker"]["used"]["events"],9);
    assert_eq!(book.lookup(&maintenance[0].0).unwrap()["parts"][0]["inode_generation"],5);
    remount_child(&root,true);drop(book);remount_child(&root,false);
    // The exhausted maintenance lane already persisted a restriction. Each
    // later mode survives opening a fresh helper process; no owner is rebased.
    if legacy_modes { for mode in ["legacy_degraded","legacy_recovery_only","legacy_operator_action_required"] {
        let book=Book::open(&policy_path,&policy_sha).unwrap();
        let mut usage=book.native_usage().unwrap();
        let prior=usage.legacy_status(&book).unwrap();
        if mode=="legacy_degraded" && prior["mode"]=="legacy_recovery_only" {
            let bytes=fs::read(cache.join("usage.journal")).unwrap();
            assert_eq!(usage.restrict_legacy(&book,mode,"fixture_pressure",&json!({"bounded":true})).unwrap_err(),
                "legacy_requalification_required");
            assert_eq!(fs::read(cache.join("usage.journal")).unwrap(),bytes);
            assert_eq!(book.admission_receipt(&settlement_original).unwrap(),original_admission);
            continue;
        }
        let state=usage.restrict_legacy(&book,mode,"fixture_pressure",&json!({"bounded":true})).unwrap();
        let bytes=fs::read(cache.join("usage.journal")).unwrap();
        assert_eq!(book.native_usage().unwrap().restrict_legacy(&book,mode,"fixture_pressure",&json!({"bounded":true})).unwrap(),state);
        assert_eq!(fs::read(cache.join("usage.journal")).unwrap(),bytes,"repeated restriction is non-persisting");
        assert!(book.native_usage().unwrap().restrict_legacy(&book,"legacy_controlled","unqualified_restart",&Value::Null).is_err());
        assert_eq!(book.admission_receipt(&settlement_original).unwrap(),original_admission);drop(book);
        let result=Command::new("/usr/bin/setpriv").args(["--reuid",&uid.to_string(),"--regid",&gid.to_string(),
            "--clear-groups","--"]).arg(std::env::current_exe().unwrap())
            .args(["capacity::transport::tests::capacity_native_transport_child","--exact","--ignored","--nocapture","--test-threads=1"])
            .env_clear().env("PATH","/usr/bin:/bin").env("CLIMAX_ROOT_TEST_ROOT",&root)
            .env("CLIMAX_LEGACY_MODE_QUERY",mode).output().unwrap();
        assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
        let book=Book::open(&policy_path,&policy_sha).unwrap();
        assert_eq!(book.native_usage().unwrap().legacy_status(&book).unwrap(),state);
        assert_eq!(book.admission_receipt(&settlement_original).unwrap(),original_admission);
        assert_eq!(fs::read_dir(&ledger).unwrap().count(),4);
    }}
    if legacy_modes {
        use climax_ipc::completion_capacity::{RuntimePolicy,LegacyRequalification};
        let book=Book::open(&policy_path,&policy_sha).unwrap();
        let runtime=RuntimePolicy::open_fixed().unwrap();
        let before=book.native_usage().unwrap().legacy_status(&book).unwrap();
        assert_eq!(before["mode"],"legacy_operator_action_required");
        // Exhausted maintenance cannot be reopened as controlled service.
        assert!(book.legacy_requalification_snapshot(&runtime,"legacy_controlled").is_err());
        let snapshot=book.legacy_requalification_snapshot(&runtime,"legacy_degraded").unwrap();
        let native=json!({"transaction_id":"fixture-explicit-requalification","book":snapshot["book"],
            "runtime":snapshot["runtime"],"floor_sha256":snapshot["usage"]["broker"]["floor_sha256"],
            "usage_sha256":raw_digest(&canonical(&snapshot["usage"]).unwrap()),
            "originals_sha256":snapshot["originals_sha256"],"bounds_sha256":snapshot["bounds_sha256"],
            "history_sha256":"b".repeat(64),"measurement_sha256":"c".repeat(64),"checkpoint_verified":true});
        let record=json!({"schema":"climax.legacy-requalification/1","transaction_id":native["transaction_id"],
            "expected_state_sha256":raw_digest(&canonical(&before).unwrap()),"expected_generation":before["generation"],
            "mode":"legacy_degraded","snapshot_sha256":raw_digest(&canonical(&snapshot).unwrap()),"native_proof":native});
        let certificate_path=base.join("legacy-requalification.json");
        let certificate_sha=json_file(&certificate_path,&record,0,0,0o444);
        let certificate=LegacyRequalification::open(&certificate_path,&certificate_sha).unwrap();
        let journal=fs::read(cache.join("usage.journal")).unwrap();
        // Mechanism-only fixture: the real installer callback must replay SQL
        // history and own stopped leases; these stores have synthetic floors.
        assert!(book.native_usage().unwrap().requalify_legacy(&book,&runtime,&certificate,
            |_|Err("fixture_original_lease_lost".into())).is_err());
        assert_eq!(fs::read(cache.join("usage.journal")).unwrap(),journal);
        for (i,field) in ["expected_state_sha256","expected_generation","snapshot_sha256"].iter().enumerate() {
            let mut bad=record.clone();bad[*field]=if *field=="expected_generation"{json!(999)}else{json!("0".repeat(64))};
            let path=base.join(format!("legacy-bad-{i}.json"));let sha=json_file(&path,&bad,0,0,0o444);
            let bad=LegacyRequalification::open(&path,&sha).unwrap();
            assert!(book.native_usage().unwrap().requalify_legacy(&book,&runtime,&bad,|_|Ok(native.clone())).is_err());
            assert_eq!(fs::read(cache.join("usage.journal")).unwrap(),journal);
        }
        let mut callbacks=0;
        let after=book.native_usage().unwrap().requalify_legacy(&book,&runtime,&certificate,|seen|{
            assert_eq!(*seen,snapshot);callbacks+=1;Ok(native.clone())
        }).unwrap();
        assert_eq!(callbacks,3);assert_eq!(after["mode"],"legacy_degraded");
        assert_eq!(after["generation"].as_u64().unwrap(),before["generation"].as_u64().unwrap()+1);
        assert_eq!(book.admission_receipt(&settlement_original).unwrap(),original_admission);
        let journal=fs::read(cache.join("usage.journal")).unwrap();
        assert_eq!(book.native_usage().unwrap().requalify_legacy(&book,&runtime,&certificate,
            |_|Ok(native.clone())).unwrap(),after);
        assert_eq!(fs::read(cache.join("usage.journal")).unwrap(),journal,"ack-loss retry does not publish twice");
        assert_eq!(book.legacy_requalification_snapshot(&runtime,"legacy_degraded").unwrap(),snapshot);
        let worsened=book.native_usage().unwrap().restrict_legacy(&book,"legacy_operator_action_required",
            "fixture_new_pressure",&json!({"fixture":true})).unwrap();
        assert!(book.native_usage().unwrap().requalify_legacy(&book,&runtime,&certificate,|_|Ok(native.clone())).is_err());
        let mut record=record.clone();record["expected_state_sha256"]=json!(raw_digest(&canonical(&worsened).unwrap()));
        record["expected_generation"]=worsened["generation"].clone();
        let path=base.join("legacy-new-requalification.json");let sha=json_file(&path,&record,0,0,0o444);
        let certificate=LegacyRequalification::open(&path,&sha).unwrap();
        let mut callbacks=0;
        assert!(book.native_usage().unwrap().requalify_legacy(&book,&runtime,&certificate,|_|{
            callbacks+=1;if callbacks==3{Err("fixture_original_lease_lost".into())}else{Ok(native.clone())}
        }).is_err());
        assert_eq!(book.native_usage().unwrap().legacy_status(&book).unwrap()["mode"],"legacy_operator_action_required");
        assert_eq!(book.admission_receipt(&settlement_original).unwrap(),original_admission);
        assert_eq!(raw_digest(&fs::read(&policy_path).unwrap()),policy_sha);
    }
    fs::remove_dir_all(base).unwrap();fs::remove_dir_all("/etc/climax").unwrap();
    println!("ROOT_CAPACITY_TRANSPORT legacy_explicit_requalification={legacy_modes} legacy_modes_persist={legacy_modes} legacy_no_automatic_reopen={legacy_modes} legacy_original_queries_preserved={legacy_modes} unchanged_book_upgrade=true qualification_inode_replacement_refused=true inode_settlement_restart=true changed_floor_refused=true pending_lookup_readonly=true actual_setuid_helper=true source_pinned_parent=true private_socket=true fixed_root_policy=true common_gate=true native_floor=true native_cache=true lost_ready=true lost_native_ack=true lost_complete_ack=true same_original_recovery=true startup_inventory=true unchanged_floor_maintenance=true grant_completion_minimum={} maintenance_exhausted_original_startup=true namespace_remount_preserves_binding=true shared_gate_across_namespaces=true maintenance_rearm=true retained_bytes=true installed_stores_untouched=true native_sql_replay=fixture packaged_qualification=false",!legacy_modes);
}

#[test]
#[ignore="child of the explicit root/native transport fixture"]
fn capacity_native_transport_child() {
    fixture_guard();assert!(!rustix::process::geteuid().is_root());
    assert!(fs::read_dir("/mnt/capacity/ledger").is_err());
    let job:Value=serde_json::from_slice(&fs::read("/mnt/capacity/job.json").unwrap()).unwrap();
    let owner=job["original"].clone();let write_sha="a".repeat(64);
    if let Ok(mode)=std::env::var("CLIMAX_LEGACY_MODE_QUERY") {
        let original=job["settlement_original"].clone();
        let saved=Client::lookup("broker","operation",original.clone()).unwrap();
        let before=observation(&job);let (after,_)=next(&before);
        let mut fresh=original.clone();fresh["operation_id"]=json!("must-not-be-admitted");
        for (charge,binding) in [("admit",fresh),("grant",original.clone())] {
            assert!(matches!(Client::write("broker",charge,binding,&write_sha,before.clone(),after.clone()),Err(PrepareError::Refused)));
        }
        assert_eq!(Client::lookup("broker","operation",original.clone()).unwrap(),saved);
        let completion=Client::write("broker","storage",original.clone(),&write_sha,before.clone(),before.clone());
        if mode=="legacy_operator_action_required" {assert!(matches!(completion,Err(PrepareError::Refused)));}
        else {completion.unwrap().finish(before).unwrap();}
        let retained=Client::lookup("broker","operation",original).unwrap();
        assert_eq!(retained["admission"],saved["admission"]);
        assert_eq!(retained["parts"][0]["consumed_slots"],saved["parts"][0]["consumed_slots"]);
        return;
    }
    if std::env::var_os("CLIMAX_INODE_HELD_QUERY").is_some() {
        let original=job["settlement_original"].clone();
        let first=Client::lookup("broker","operation",original.clone()).unwrap();
        assert_eq!(first["state"],"consuming");
        assert!(first["transfer"].get("settlement").is_some());
        assert!(Client::startup("broker").is_err());
        assert_eq!(Client::lookup("broker","operation",original).unwrap(),first);
        return;
    }
    let startup=Client::startup("broker").unwrap();
    assert_eq!(startup["usage"],observation(&job));assert!(startup["pending"].as_array().unwrap().is_empty());
    let before=observation(&job);let (after,floor)=next(&before);
    assert!(Client::write("supervisor","operation",owner.clone(),&write_sha,before.clone(),after.clone()).is_err());
    let client=Client::write("broker","admit",owner.clone(),&write_sha,before.clone(),after.clone()).unwrap();
    let receipt=client.ready()["admission"].clone();
    let mut other=owner.clone();other["operation_id"]=json!("concurrent-unadmitted");
    // The first ready writer holds the real Book gate. Neither competing
    // request may receive credit or leave us uncertain about an unsent write.
    let started=std::time::Instant::now();
    let competing_proof=json!({"original":other,"terminal":true,"stdout_eof":true,"stderr_eof":true,
        "cleanup_complete":true,"floor_published":true,"uncertain":false,"receipts_sha256":"8".repeat(64)});
    std::thread::scope(|scope|{
        let retirement=scope.spawn(||Client::retire(other.clone(),competing_proof));
        assert!(matches!(Client::write("broker","admit",other.clone(),&write_sha,before.clone(),after.clone()),
            Err(PrepareError::Refused)));
        let error=retirement.join().unwrap().unwrap_err();
        assert!(matches!(error.downcast_ref(),Some(PrepareError::Refused)));
    });
    assert!(started.elapsed()>=Duration::from_secs(10));
    println!("contended write and retirement both refused before effect in {} ms",started.elapsed().as_millis());
    let data=Path::new("/mnt/capacity/broker-data/native.db");
    let f=fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(data).unwrap();
    rustix::fs::fallocate(&f,rustix::fs::FallocateFlags::empty(),0,8192).unwrap();f.sync_all().unwrap();
    File::open(data.parent().unwrap()).unwrap().sync_all().unwrap();
    publish_floor(&floor);client.finish(after).unwrap();
    assert!(Client::lookup("broker","operation",other).is_err());
    // Legacy refusal persists admission closure, so it must not be followed
    // by this case's fresh-grant recovery sequence. The nonlegacy case tests
    // these malformed/oversized writes; the legacy case tests persistent
    // closure after the maintenance limit below.
    if job["legacy_modes"]==false {
    // Exact independent before-floor refusal never releases a native write.
    let before=observation(&job);let (after,_)=next(&before);let mut wrong=before.clone();
    wrong["floor_sha256"]=json!("0".repeat(64));
    assert!(matches!(Client::write("broker","operation",owner.clone(),&write_sha,wrong,after),Err(PrepareError::Refused)));
    // A source-classified new grant must leave the original's final credit.
    // The same transition is still a legal completion charge; refusal here is
    // specifically the remaining-completion gate and leaves the ledger intact.
    let retained=Client::lookup("broker","operation",owner.clone()).unwrap();
    let before=observation(&job);let (mut after,_)=next(&before);
    after["used"]["events"]=json!(15);
    assert!(matches!(Client::write("broker","grant",owner.clone(),&write_sha,before,after),Err(PrepareError::Refused)));
    assert_eq!(Client::lookup("broker","operation",owner.clone()).unwrap(),retained);
    }
    // A ready message can be lost before the native SQL has begun. Recovery
    // proves only this storage write's before-floor; no effect is resubmitted.
    let before=observation(&job);let (after,_)=next(&before);
    let client=Client::write("broker","grant",owner.clone(),&write_sha,before.clone(),after).unwrap();
    let binding=client.ready()["write_binding"].as_str().unwrap().to_string();drop(client);
    assert_eq!(Client::lookup("broker","operation",owner.clone()).unwrap()["state"],"consuming");
    let startup=Client::startup("broker").unwrap();assert_eq!(startup["pending"][0]["original"],owner);
    assert_eq!(startup["pending"][0]["transfer"]["write_digest"],binding);assert_eq!(startup["usage"],before);
    let recovery=Client::recovery("broker","operation",owner.clone(),&binding).unwrap();
    recovery.finish_recovery(before.clone(),proof(&owner,&before)).unwrap();
    // Actual floor publication with no helper acknowledgment is recovered once
    // under the original write binding and original allocation identities.
    let before=observation(&job);let (after,floor)=next(&before);
    let client=Client::write("broker","operation",owner.clone(),&write_sha,before,after.clone()).unwrap();
    assert_eq!(client.ready()["admission"],receipt);
    let binding=client.ready()["write_binding"].as_str().unwrap().to_string();
    publish_floor(&floor);drop(client);
    let recovery=Client::recovery("broker","operation",owner.clone(),&binding).unwrap();
    recovery.finish_recovery(after.clone(),proof(&owner,&after)).unwrap();
    // Send a valid commit, then abandon its acknowledgment. A fresh original
    // lookup observes committed bookkeeping without allocating a second owner.
    let before=observation(&job);let (after,floor)=next(&before);
    let mut client=Client::write("broker","operation",owner.clone(),&write_sha,before,after.clone()).unwrap();
    publish_floor(&floor);
    send(&mut client.stream,&json!({"schema":"climax.completion-commit/1",
        "request_sha256":raw_digest(&canonical(&client.request).unwrap()),"actual":after})).unwrap();
    client.stream.shutdown(std::net::Shutdown::Read).unwrap();
    let _=client.child.as_mut().unwrap().wait().unwrap();drop(client);
    let current=Client::lookup("broker","operation",owner.clone()).unwrap();assert_eq!(current["state"],"admitted");
    for _ in 0..6 {
        let before=observation(&job);let (after,floor)=next(&before);
        let client=Client::write("broker","maintenance",Value::Null,&write_sha,before,after.clone()).unwrap();
        publish_floor(&floor);client.finish(after).unwrap();
    }
    // Mutable SQLite startup/checkpoint work may retain the exact same floor.
    // Pay from the fixed maintenance lane; no fictitious native event is added.
    let before=observation(&job);
    let client=Client::write("broker","maintenance",Value::Null,&write_sha,before.clone(),before.clone()).unwrap();
    let wal=fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open("/mnt/capacity/broker-data/native.wal").unwrap();
    rustix::fs::fallocate(&wal,rustix::fs::FallocateFlags::empty(),0,8192).unwrap();wal.sync_all().unwrap();
    wal.set_len(0).unwrap();wal.sync_all().unwrap();drop(wal);
    File::open("/mnt/capacity/broker-data").unwrap().sync_all().unwrap();
    client.finish(before.clone()).unwrap();assert_eq!(observation(&job),before);
    assert_eq!(Client::startup("broker").unwrap()["usage"],before);
    // Exhaust only the maintenance lane using a bounded 128 KiB retained
    // fixture file. Existing original startup/completion credit remains usable.
    for index in 1..=4 {
        let before=observation(&job);
        let client=Client::write("broker","maintenance",Value::Null,&write_sha,before.clone(),before.clone()).unwrap();
        let wal=fs::OpenOptions::new().write(true).open("/mnt/capacity/broker-data/native.wal").unwrap();
        rustix::fs::fallocate(&wal,rustix::fs::FallocateFlags::empty(),0,index*32768).unwrap();
        wal.sync_all().unwrap();client.finish(before).unwrap();
    }
    let before=observation(&job);
    assert!(matches!(Client::write("broker","maintenance",Value::Null,&write_sha,before.clone(),before.clone()),
        Err(PrepareError::Refused)));
    let startup=Client::startup("broker").unwrap();
    assert!([owner.clone(),job["settlement_original"].clone()].contains(&startup["completion_original"]));
    let retained=Client::lookup("broker","operation",owner.clone()).unwrap();
    // st_blocks includes actual filesystem allocation (including extent-tree
    // metadata), which need not equal the requested length increase.
    let physical=|| ["/mnt/capacity/broker-data", "/mnt/capacity/broker-data/native.db",
        "/mnt/capacity/broker-data/native.wal", "/mnt/capacity/broker-data/FORMAT", "/mnt/capacity/broker-floors",
        "/mnt/capacity/broker-floors/floor.json"].iter().map(|p|
            fs::metadata(p).unwrap().blocks()*512).sum::<u64>();
    let allocated_before=physical();
    let client=Client::write("broker","storage",owner.clone(),&write_sha,
        before.clone(),before.clone()).unwrap();
    let binding=client.ready()["write_binding"].as_str().unwrap().to_string();
    let wal=fs::OpenOptions::new().write(true).open("/mnt/capacity/broker-data/native.wal").unwrap();
    rustix::fs::fallocate(&wal,rustix::fs::FallocateFlags::empty(),0,139264).unwrap();wal.sync_all().unwrap();
    drop(client);
    let recovery=Client::recovery("broker","operation",owner.clone(),&binding).unwrap();
    assert_eq!(recovery.ready()["transfer"]["logical"]["storage_only"],true);
    recovery.finish_recovery(before.clone(),proof(&owner,&before)).unwrap();
    let current=Client::lookup("broker","operation",owner.clone()).unwrap();
    assert_eq!(current["parts"][0]["consumed_slots"],retained["parts"][0]["consumed_slots"]);
    assert_eq!(current["image_consumed"],retained["image_consumed"]);
    assert_eq!(current["parts"][0]["consumed"].as_u64().unwrap(),
        retained["parts"][0]["consumed"].as_u64().unwrap()+physical().saturating_sub(allocated_before));
    assert!(physical().saturating_sub(allocated_before)>=8192);
    assert_eq!(current["admission"],retained["admission"]);
    let retirement=json!({"original":owner,"terminal":true,"stdout_eof":true,"stderr_eof":true,
        "cleanup_complete":true,"floor_published":true,"uncertain":false,"receipts_sha256":"8".repeat(64)});
    assert_eq!(Client::retire(owner.clone(),retirement).unwrap()["state"],"reclaimed");
    let before=observation(&job);let (after,_)=next(&before);
    assert!(matches!(Client::write("broker","operation",owner,&write_sha,before,after),Err(PrepareError::Refused)));
}

#[test]
#[ignore="child of the explicit private-mount root/native fixture"]
fn capacity_remount_identity_child() {
    fixture_guard();assert!(rustix::process::getuid().is_root());
    let base=Path::new("/mnt/capacity");
    let before=climax_ipc::completion_capacity::allocation_identity(base).unwrap();
    let id=|p:&Path| {
        let f=File::open(p).unwrap();
        rustix::fs::statx(&f,"",rustix::fs::AtFlags::EMPTY_PATH,rustix::fs::StatxFlags::MNT_ID).unwrap().stx_mnt_id
    };
    let old=id(base);
    assert!(Command::new("/usr/bin/mount").args(["--bind","/mnt/capacity","/mnt/capacity"])
        .env_clear().env("PATH","/usr/bin:/bin").status().unwrap().success());
    assert_ne!(old,id(base),"the child actually changed the namespace mount identity");
    assert_eq!(before,climax_ipc::completion_capacity::allocation_identity(base).unwrap());
    let runtime=Runtime::open().unwrap();
    if std::env::var("CLIMAX_REMOUNT_EXPECT_BUSY").as_deref()==Ok("1") {
        assert!(runtime.book().is_err(),"the same global gate must remain held across a bind mount");
    } else {
        let book=runtime.book().unwrap();
        let job:Value=serde_json::from_slice(&fs::read(base.join("job.json")).unwrap()).unwrap();
        assert!(book.lookup(&job["settlement_original"]).is_ok());
        assert!(book.pending_native_transfers("broker").unwrap().is_empty());
        book.native_usage().unwrap().snapshot(&book).unwrap();
    }
}
fn remount_child(root:&Path,busy:bool) {
    let result=Command::new("/usr/bin/unshare").args(["--mount","--propagation","private","--"])
        .arg(std::env::current_exe().unwrap())
        .args(["capacity::transport::tests::capacity_remount_identity_child","--exact","--ignored","--nocapture","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("CLIMAX_ROOT_TEST_ROOT",root)
        .env("CLIMAX_REMOUNT_EXPECT_BUSY",if busy{"1"}else{"0"}).output().unwrap();
    assert!(result.status.success(),"{} {}",String::from_utf8_lossy(&result.stdout),String::from_utf8_lossy(&result.stderr));
}

#[test]
fn capacity_database_native_sqlite_limit_refuses_growth_without_losing_prior_rows() {
    let connection=rusqlite::Connection::open_in_memory().unwrap();
    connection.execute_batch("PRAGMA page_size=4096; CREATE TABLE retained(id INTEGER PRIMARY KEY,body BLOB); INSERT INTO retained VALUES(1,x'010203');").unwrap();
    super::super::limit_database(&connection,Some(3*4096)).unwrap();
    let error=connection.execute("INSERT INTO retained VALUES(2,zeroblob(65536))",[]).unwrap_err();
    assert_eq!(error.sqlite_error_code(),Some(rusqlite::ErrorCode::DiskFull));
    assert_eq!(connection.query_row("SELECT body FROM retained WHERE id=1",[],|r|r.get::<_,Vec<u8>>(0)).unwrap(),vec![1,2,3]);
    assert_eq!(connection.query_row("SELECT count(*) FROM retained",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    assert!(connection.query_row("PRAGMA page_count",[],|r|r.get::<_,i64>(0)).unwrap()<=3);
    super::super::limit_database(&connection,Some(8*4096)).unwrap();
    connection.execute("INSERT INTO retained VALUES(2,zeroblob(8192))",[]).unwrap();
    assert_eq!(connection.query_row("SELECT length(body) FROM retained WHERE id=2",[],|r|r.get::<_,i64>(0)).unwrap(),8192);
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
#[test]
fn capacity_legacy_database_limit_is_explicit_and_does_not_allocate_its_ceiling() {
    let connection=rusqlite::Connection::open_in_memory().unwrap();
    connection.execute_batch("PRAGMA page_size=4096; CREATE TABLE original(value TEXT); INSERT INTO original VALUES('preserved'); PRAGMA application_id=1129073972; PRAGMA user_version=1;").unwrap();
    let before:i64=connection.query_row("PRAGMA page_count",[],|r|r.get(0)).unwrap();
    assert!(super::super::limit_database(&connection,Some(512*1024*1024)).is_err());
    super::super::limit_broker_legacy_database(&connection,Some(512*1024*1024)).unwrap();
    assert_eq!(connection.query_row("PRAGMA max_page_count",[],|r|r.get::<_,i64>(0)).unwrap(),131072);
    assert_eq!(connection.query_row("PRAGMA page_count",[],|r|r.get::<_,i64>(0)).unwrap(),before);
    connection.execute_batch("PRAGMA user_version=3;").unwrap();
    assert!(super::super::limit_broker_legacy_database(&connection,Some(512*1024*1024)).is_err());
    connection.execute_batch("PRAGMA user_version=2; PRAGMA application_id=1;").unwrap();
    assert!(super::super::limit_broker_legacy_database(&connection,Some(512*1024*1024)).is_err());
    assert_eq!(connection.query_row("SELECT value FROM original",[],|r|r.get::<_,String>(0)).unwrap(),"preserved");
}

#[test]
fn capacity_gate_waits_before_effect() {
    let path=std::env::temp_dir().join(format!("climax-capacity-gate-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    let gate=fs::OpenOptions::new().create_new(true).read(true).write(true).open(&path).unwrap();
    gate.lock().unwrap();
    let (tx,rx)=std::sync::mpsc::channel();
    let holder=std::thread::spawn(move|| {rx.recv().unwrap();std::thread::sleep(Duration::from_millis(20));drop(gate);});
    let mut attempts=0;
    let acquired=acquire_before_effect(||Ok(()),|| {
        attempts+=1;if attempts==1 {tx.send(()).unwrap();}
        let candidate=fs::OpenOptions::new().read(true).write(true).open(&path)?;
        candidate.try_lock().map_err(|_|"capacity_admission_busy")?;
        Ok(candidate)
    },Duration::from_secs(2)).unwrap();
    assert!(attempts>1);drop(acquired);holder.join().unwrap();fs::remove_file(path).unwrap();
}
#[test]
fn capacity_gate_deadline_and_other_errors_do_not_retry() {
    let mut attempts=0;
    let result:Result<()>=acquire_before_effect(||Ok(()),|| {attempts+=1;Err("capacity_admission_busy".into())},Duration::ZERO);
    assert_eq!(result.unwrap_err().to_string(),"capacity_admission_busy");assert_eq!(attempts,1);
    attempts=0;
    let result:Result<()>=acquire_before_effect(||Ok(()),|| {attempts+=1;Err("capacity_runtime_inode_changed".into())},Duration::from_secs(2));
    assert_eq!(result.unwrap_err().to_string(),"capacity_runtime_inode_changed");assert_eq!(attempts,1);
}
#[test]
fn capacity_gate_rechecks_custody_before_retry() {
    let mut checks=0;let mut attempts=0;
    let result:Result<()>=acquire_before_effect(|| {checks+=1;if checks==1 {Ok(())}else{Err("capacity_runtime_inode_changed".into())}},|| {attempts+=1;Err("capacity_admission_busy".into())},Duration::from_secs(2));
    assert_eq!(result.unwrap_err().to_string(),"capacity_runtime_inode_changed");assert_eq!(checks,2);assert_eq!(attempts,1);
}

#[test]
fn capacity_gate_checks_custody_after_acquisition_before_caller_effects() {
    let mut checks=0;let mut effects=0;
    let result:Result<()>=acquire_before_effect(|| {checks+=1;if checks==1 {Ok(())}else{Err("capacity_runtime_peer_changed".into())}},||Ok(()),Duration::from_secs(2));
    if result.is_ok() {effects+=1;}
    assert_eq!(result.unwrap_err().to_string(),"capacity_runtime_peer_changed");assert_eq!(checks,2);assert_eq!(effects,0);
}
