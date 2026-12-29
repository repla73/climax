use super::*;
use std::os::unix::fs::DirBuilderExt;
use std::io::Write;
struct Fixture {root:PathBuf,policy:Value,usage:Value,owner:Value}
impl Fixture {
    fn new()->Self {
        static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
        let root=std::env::temp_dir().join(format!("completion-book-{}-{}",std::process::id(),NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        for name in ["ledger","broker-reserve","broker-data","supervisor-reserve","supervisor-data"] {fs::DirBuilder::new().mode(0o700).create(root.join(name)).unwrap();}
        let ledger=root.join("ledger");let gate=ledger.join("writer.lock");
        drop(OpenOptions::new().write(true).create_new(true).mode(0o600).open(&gate).unwrap());
        let corpus:Value=serde_json::from_str(include_str!("../../../tests/conformance/climax/v1/corpus.json")).unwrap();
        let broker=corpus["fixtures"]["plan"]["components"]["broker"].clone();
        let host=json!({"host_ref":"host-a","host_generation":"3"});
        let limits=json!({"events":100,"attempts":100,"exchanges":100});
        let mut stores=Vec::new();let mut parts=Vec::new();let mut usage=json!({});
        for name in ["broker","supervisor"] {
            let dir=root.join(format!("{name}-reserve"));let data=root.join(format!("{name}-data"));
            stores.push(json!({"name":name,"directory":dir,"identity":Identity::of(&dir.metadata().unwrap()).value(),"mount":mount(&dir).unwrap(),
                "data":data,"data_identity":Identity::of(&data.metadata().unwrap()).value(),"files":["native.db"],"limits":limits,"protected":{"bytes":4096,"inodes":1}}));
            parts.push(json!({"store":name,"bytes":65536,"inodes":2,"slots":{"events":1,"attempts":1,"exchanges":1}}));
            usage[name]=json!({"used":{"events":0,"attempts":0,"exchanges":0},"limits":limits,"floor_sha256":"f".repeat(64)});
        }
        let policy=json!({"schema":SCHEMA,"host":host,"broker":broker,"ledger":{"path":ledger,"identity":Identity::of(&ledger.metadata().unwrap()).value(),"mount":mount(&ledger).unwrap(),"protected":{"bytes":4096,"inodes":1}},
            "gate":{"path":gate,"identity":Identity::of(&gate.metadata().unwrap()).value()},"stores":stores,
            "profiles":[{"name":"fixture","route":"ordinary","image_growth_bytes":4096,"derivation_sha256":"b".repeat(64),"parts":parts}],
            "qualification":{"source_sha256":"a".repeat(64),"release_sha256":"b".repeat(64),"measurement_sha256":"c".repeat(64)},"max_owners":128});
        let owner=json!({"host":host,"broker":broker,"operation_id":"original","request_digest":"d".repeat(64),"retry_digest":"e".repeat(64),
            "route":"ordinary","generation":1,"native_owner":broker});
        Self{root,policy,usage,owner}
    }
    fn book(&self)->Book {Book::open_value(self.policy.clone(),None).unwrap()}
    fn admitted(&self,book:&Book) {
        book.begin(&self.owner,"fixture",&self.usage).unwrap();
        for name in ["broker","supervisor"] {book.allocate_part(&self.owner,name).unwrap();}
        book.admit(&self.owner,&self.usage).unwrap();
    }
    fn other(&self)->Value {let mut v=self.owner.clone();v["operation_id"]=json!("another");v}
    fn native_write(&self,bytes:u64)->Result<()> {
        let file=OpenOptions::new().write(true).create_new(true).mode(0o600).open(self.root.join("broker-data/native.db")).map_err(err)?;
        rustix::fs::fallocate(&file,rustix::fs::FallocateFlags::empty(),0,bytes).map_err(err)?;
        file.sync_all().map_err(err)?;File::open(self.root.join("broker-data")).map_err(err)?.sync_all().map_err(err)
    }
    fn recovered(&self)->Value {json!({"original":self.owner,"floor_sha256":"a".repeat(64),"receipt_sha256":"b".repeat(64),"outcome":"pending"})}
    fn settled(&self)->Value {json!({"original":self.owner,"terminal":true,"stdout_eof":true,"stderr_eof":true,"cleanup_complete":true,"floor_published":true,"uncertain":false,"receipts_sha256":"c".repeat(64)})}
}
impl Drop for Fixture {fn drop(&mut self){fs::remove_dir_all(&self.root).unwrap();}}

fn initial_history(f:&Fixture)->(Value,Value,Vec<Value>) {
    let mut closed=f.owner.clone();closed["operation_id"]=json!("closed-one");
    let mut older=f.owner.clone();older["operation_id"]=json!("closed-two");
    let pending=f.other();
    let originals=vec![pending,closed.clone(),older.clone()];
    let retirements=[closed,older].iter().map(|original|{
        let mut proof=f.settled();proof["original"]=original.clone();proof
    }).collect::<Vec<_>>();
    let runtime=json!({"stores":{"supervisor":{"owner":f.owner["native_owner"]}},
        "profiles":{"ordinary":"fixture"}});
    let proof=json!({"usage":f.usage,"originals":originals,"retirements":retirements});
    (runtime,proof,originals)
}

fn single_original_limit(f:&mut Fixture) {
    // Exactly one full ordinary obligation fits. Two closed originals plus
    // unfinished work therefore proves that native retirement precedes the
    // next admission; simultaneous admission must fail.
    for name in ["broker","supervisor"] {
        f.usage[name]["limits"]=json!({"events":1,"attempts":1,"exchanges":1});
    }
    for store in f.policy["stores"].as_array_mut().unwrap() {
        store["limits"]=json!({"events":1,"attempts":1,"exchanges":1});
    }
}

#[test]
fn initial_closed_history_retires_sequentially_before_unfinished_admission() {
    let mut f=Fixture::new();single_original_limit(&mut f);
    let (runtime,proof,originals)=initial_history(&f);let book=f.book();
    f.native_write(4096).unwrap();let path=f.root.join("broker-data/native.db");
    let before=fs::read(&path).unwrap();let pin=fs::metadata(&path).unwrap();
    let result=installer::admit_initial_originals(&book,&runtime,&proof,||Ok(())).unwrap();
    assert_eq!(result["originals"],3);assert_eq!(result["retired_originals"],2);
    assert_eq!(result["native_grants_created"],false);assert_eq!(result["native_settlements_created"],false);
    assert_eq!(book.lookup(&originals[0]).unwrap()["state"],"admitted");
    for original in &originals[1..] {
        let value=book.lookup(original).unwrap();assert_eq!(value["state"],"retired");
        assert_eq!(value["original"],*original);
        assert!(value["parts"].as_array().unwrap().iter().all(|part|part["released"]==true));
    }
    assert_eq!(installer::admit_initial_originals(&book,&runtime,&proof,||Ok(())).unwrap(),result);
    assert_eq!(fs::read(&path).unwrap(),before);
    let after=fs::metadata(&path).unwrap();assert_eq!((pin.dev(),pin.ino(),pin.len()),(after.dev(),after.ino(),after.len()));
    assert_eq!(fs::read_dir(f.root.join("ledger")).unwrap().count(),4);
}

#[test]
fn initial_closed_history_resumes_original_allocation_retirement_and_release_cuts() {
    for cut in 0..18 {
        let mut f=Fixture::new();single_original_limit(&mut f);
        let (runtime,proof,originals)=initial_history(&f);let book=f.book();let mut calls=0;
        let first=installer::admit_initial_originals(&book,&runtime,&proof,||{
            let current=calls;calls+=1;
            if current==cut {Err("injected_original_checkpoint_cut".into())}else{Ok(())}
        });
        assert!(first.is_err());drop(book);
        let book=f.book();let result=installer::admit_initial_originals(&book,&runtime,&proof,||Ok(())).unwrap();
        assert_eq!(result["retired_originals"],2);
        assert_eq!(book.lookup(&originals[0]).unwrap()["state"],"admitted");
        for original in &originals[1..] {
            let value=book.lookup(original).unwrap();assert_eq!(value["state"],"retired");
            assert_eq!(value["retirement"]["original"],*original);
            assert!(value["parts"].as_array().unwrap().iter().all(|part|part["released"]==true));
        }
        assert_eq!(fs::read_dir(f.root.join("ledger")).unwrap().count(),4);
    }
}

#[test]
fn initial_retirement_rejects_foreign_original_and_replacement_receipt() {
    let f=Fixture::new();let (runtime,proof,originals)=initial_history(&f);let book=f.book();
    let mut foreign=proof.clone();foreign["retirements"][0]["original"]["request_digest"]=json!("9".repeat(64));
    assert!(installer::admit_initial_originals(&book,&runtime,&foreign,||Ok(())).is_err());
    assert_eq!(fs::read_dir(f.root.join("ledger")).unwrap().count(),1);
    let result=installer::admit_initial_originals(&book,&runtime,&proof,||Ok(())).unwrap();
    let mut replacement=proof.clone();replacement["retirements"][0]["receipts_sha256"]=json!("8".repeat(64));
    assert!(matches!(installer::admit_initial_originals(&book,&runtime,&replacement,||Ok(())),
        Err(error) if error=="capacity_retirement_proof_changed"));
    assert_eq!(book.lookup(&originals[1]).unwrap()["retirement"],proof["retirements"][0]);
    assert_eq!(installer::admit_initial_originals(&book,&runtime,&proof,||Ok(())).unwrap(),result);
}

#[test]
fn supervisor_maintenance_admits_only_its_own_usage_with_a_broker_image_limit() {
    let mut f=Fixture::new();
    f.policy["stores"][0]["image_limit_bytes"]=json!(8192);
    f.usage["broker"]["head_bytes"]=json!(8192);
    let supervisor=f.policy["profiles"][0]["parts"][1].clone();
    f.policy["profiles"].as_array_mut().unwrap().push(json!({
        "name":"supervisor-maintenance","route":"maintenance","derivation_sha256":"b".repeat(64),
        "image_growth_bytes":0,"parts":[supervisor]
    }));
    let book=f.book();
    let mut maintenance=f.other();
    maintenance["route"]=json!("maintenance");
    let selected=json!({"supervisor":f.usage["supervisor"]});
    book.begin(&maintenance,"supervisor-maintenance",&selected).unwrap();
    book.allocate_part(&maintenance,"supervisor").unwrap();
    assert_eq!(book.admit(&maintenance,&selected).unwrap()["state"],"admitted");
    assert!(matches!(book.begin(&f.owner,"fixture",&f.usage),Err(e) if e=="capacity_image_headroom"));
}

#[test]
fn reservation_is_original_bound_persistent_and_requires_every_allocation() {
    let f=Fixture::new();let book=f.book();book.begin(&f.owner,"fixture",&f.usage).unwrap();
    assert!(book.admit(&f.owner,&f.usage).is_err());
    book.allocate_part(&f.owner,"broker").unwrap();assert!(book.admit(&f.owner,&f.usage).is_err());drop(book);
    let book=f.book();book.allocate_part(&f.owner,"supervisor").unwrap();let admitted=book.admit(&f.owner,&f.usage).unwrap();
    assert_eq!(book.begin(&f.owner,"fixture",&f.usage).unwrap(),admitted);
    for field in ["request_digest","retry_digest","route","generation"] {
        let mut wrong=f.owner.clone();wrong[field]=match field {"route"=>json!("admin"),"generation"=>json!(2),_=>json!("0".repeat(64))};
        assert!(book.begin(&wrong,"fixture",&f.usage).is_err());
    }
    assert_eq!(fs::read_dir(f.root.join("ledger")).unwrap().count(),2);
    for store in ["broker","supervisor"] {assert_eq!(fs::read_dir(f.root.join(format!("{store}-reserve"))).unwrap().count(),3);}
}
#[test]
fn failed_native_write_holds_credit_and_restart_requires_original_reconciliation() {
    let f=Fixture::new();let book=f.book();f.admitted(&book);
    let admission=book.admission_receipt(&f.owner).unwrap();
    assert!(book.write::<()>(&f.owner,"broker",32768,||{f.native_write(16384)?;Err("injected_lost_floor_ack".into())}).is_err());
    assert_eq!(book.lookup(&f.owner).unwrap()["state"],"consuming");
    assert!(book.begin(&f.other(),"fixture",&f.usage).is_err());drop(book);
    let book=f.book();assert!(book.write(&f.owner,"broker",4096,||Ok(())).is_err());
    assert!(book.reconcile_write(&f.owner,|_|Err("original_receipt_unverified".into())).is_err());
    assert_eq!(book.lookup(&f.owner).unwrap()["state"],"recovery_held");
    let recovered=book.reconcile_write(&f.owner,|_|Ok(f.recovered())).unwrap();
    assert_eq!(recovered["state"],"admitted");assert_eq!(recovered["parts"][0]["remaining"],49152);
    assert_eq!(recovered["parts"][0]["consumed"],16384);assert_eq!(recovered["original"],f.owner);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),admission);
    assert_eq!(recovered["native_binding"],f.usage);assert_eq!(recovered["reconciliation"],f.recovered());
    book.begin(&f.other(),"fixture",&f.usage).unwrap();
}
#[test]
fn completion_reserve_survives_new_admission_refusal_and_only_unused_slack_retires() {
    let f=Fixture::new();let book=f.book();f.admitted(&book);
    let mut full=f.usage.clone();for name in ["broker","supervisor"] {full[name]["used"]["events"]=json!(100);}
    assert!(book.begin(&f.other(),"fixture",&full).is_err());
    book.write(&f.owner,"broker",32768,||f.native_write(16384)).unwrap();
    let original_native=fs::metadata(f.root.join("broker-data/native.db")).unwrap();
    for field in ["terminal","stdout_eof","stderr_eof","cleanup_complete","floor_published"] {
        let mut proof=f.settled();proof[field]=json!(false);assert!(book.retire(&f.owner,||Ok(proof)).is_err());
    }
    let mut proof=f.settled();proof["uncertain"]=json!(true);assert!(book.retire(&f.owner,||Ok(proof)).is_err());
    let retired=book.retire(&f.owner,||Ok(f.settled())).unwrap();drop(book);
    let book=f.book();for name in ["broker","supervisor"] {book.release_retired_part(&f.owner,name).unwrap();book.release_retired_part(&f.owner,name).unwrap();}
    let released=book.lookup(&f.owner).unwrap();
    assert_eq!(released["original"],retired["original"]);
    assert!(released["parts"].as_array().unwrap().iter().all(|p|p["released"]==true));
    assert_eq!(book.begin(&f.owner,"fixture",&f.usage).unwrap(),released);
    let mut files=Vec::new();
    for path in [f.root.join("ledger"),f.root.join("broker-reserve"),f.root.join("supervisor-reserve")] {
        for entry in fs::read_dir(path).unwrap() {
            let entry=entry.unwrap();let m=entry.metadata().unwrap();
            files.push((entry.path(),(m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())));
        }
    }
    for _ in 0..50 {
        book.retire(&f.owner,||panic!("retired original must not require a replacement proof")).unwrap();
        for name in ["broker","supervisor"] {book.release_retired_part(&f.owner,name).unwrap();}
    }
    for (path,stamp) in files {
        let m=fs::metadata(path).unwrap();
        assert_eq!((m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()),stamp);
    }
    assert_eq!(book.lookup(&f.owner).unwrap(),released);
    let retained=fs::metadata(f.root.join("broker-data/native.db")).unwrap();
    assert_eq!((retained.dev(),retained.ino(),retained.len(),retained.blocks()),(original_native.dev(),original_native.ino(),original_native.len(),original_native.blocks()));
}
#[test]
fn owned_write_holds_gate_until_floor_ack_and_drop_preserves_original() {
    let f=Fixture::new();let book=f.book();f.admitted(&book);
    let digest="8".repeat(64);
    let write=book.start_write(&f.owner,"broker",32768,1,Some(&digest)).unwrap();
    assert!(matches!(Book::open_value(f.policy.clone(),None),Err(e) if e=="capacity_admission_busy"));
    f.native_write(16384).unwrap();
    // A committed native file without its external floor is still uncertain.
    assert!(matches!(Book::open_value(f.policy.clone(),None),Err(e) if e=="capacity_admission_busy"));
    drop(write);
    let book=f.book();
    assert_eq!(book.lookup(&f.owner).unwrap()["state"],"consuming");
    assert_eq!(book.lookup(&f.owner).unwrap()["transfer"]["write_digest"],digest);
    assert!(book.begin(&f.other(),"fixture",&f.usage).is_err());
    book.recover_storage_write_bound(&f.owner,"broker",Some(&digest),|pending| {
        assert_eq!(pending["state"],"recovery_held");
        assert_eq!(fs::metadata(f.root.join("broker-data/native.db")).unwrap().len(),16384);
        Ok(((),f.recovered()))
    }).unwrap();
    let write=book.start_write(&f.owner,"broker",16384,0,Some(&"9".repeat(64))).unwrap();
    let book=write.finish().unwrap();
    assert_eq!(book.lookup(&f.owner).unwrap()["state"],"admitted");
    assert_eq!(book.lookup(&f.owner).unwrap()["parts"][0]["remaining"],49152);
    assert!(matches!(Book::open_value(f.policy.clone(),None),Err(e) if e=="capacity_admission_busy"));
    drop(book);
    assert_eq!(f.book().lookup(&f.owner).unwrap()["original"],f.owner);
}
#[test]
fn inode_mount_unknown_extent_and_optimistic_limit_substitution_block_admission() {
    let f=Fixture::new();let book=f.book();let mut usage=f.usage.clone();usage["broker"]["limits"]["events"]=json!(101);
    assert!(book.begin(&f.owner,"fixture",&usage).is_err());drop(book);
    let mut changed=f.policy.clone();changed["stores"][0]["mount"]["filesystem_uuid"]=json!("0".repeat(32));
    assert!(Book::open_value(changed,None).is_err());
    let book=f.book();let mut unknown=OpenOptions::new().create_new(true).write(true).mode(0o600).open(f.root.join("broker-reserve/unknown.extent")).unwrap();
    unknown.write_all(b"preserve unknown evidence").unwrap();
    assert!(book.begin(&f.owner,"fixture",&f.usage).is_err());assert_eq!(fs::read(f.root.join("broker-reserve/unknown.extent")).unwrap(),b"preserve unknown evidence");
}
#[test]
fn sixteen_concurrent_originals_share_one_gate_without_duplicate_credit() {
    let f=Fixture::new();let barrier=std::sync::Arc::new(std::sync::Barrier::new(16));
    let mut handles=Vec::new();
    for n in 0..16 {
        let policy=f.policy.clone();let usage=f.usage.clone();let mut owner=f.owner.clone();owner["operation_id"]=json!(format!("original-{n}"));
        let barrier=barrier.clone();
        handles.push(std::thread::spawn(move||{
            barrier.wait();let end=std::time::Instant::now()+std::time::Duration::from_secs(20);
            loop {
                match Book::open_value(policy.clone(),None) {
                    Ok(book)=>{
                        book.begin(&owner,"fixture",&usage).unwrap();
                        for name in ["broker","supervisor"] {book.allocate_part(&owner,name).unwrap();}
                        book.admit(&owner,&usage).unwrap();book.begin(&owner,"fixture",&usage).unwrap();break;
                    },
                    Err(e) if e=="capacity_admission_busy"=>{assert!(std::time::Instant::now()<end);std::thread::sleep(std::time::Duration::from_millis(2));},
                    Err(e)=>panic!("{e}"),
                }
            }
        }));
    }
    for handle in handles {handle.join().unwrap();}
    assert_eq!(fs::read_dir(f.root.join("ledger")).unwrap().count(),17);
    for name in ["broker","supervisor"] {
        let entries:Vec<_>=fs::read_dir(f.root.join(format!("{name}-reserve"))).unwrap().map(|e|e.unwrap().metadata().unwrap()).collect();
        assert_eq!(entries.len(),48);assert_eq!(entries.iter().filter(|m|m.len()==65536 && m.blocks()*512>=65536).count(),16);assert_eq!(entries.iter().filter(|m|m.len()==0).count(),32);
    }
}


#[test]
#[ignore="child-only bounded reservation interruption fixture"]
fn capacity_boundary_child() {
    let root=PathBuf::from(std::env::var_os("CLIMAX_CAPACITY_FAULT_ROOT").unwrap());
    let job:Value=serde_json::from_slice(&fs::read(root.join("job.json")).unwrap()).unwrap();
    let f=std::mem::ManuallyDrop::new(Fixture{root,policy:job["policy"].clone(),usage:job["usage"].clone(),owner:job["owner"].clone()});
    let run=(||->Result<()> {
        let book=Book::open_value(f.policy.clone(),None)?;
        if job["maintenance_rearm"]==true && job["admission_only"]==true {
            return database_tests::recover_refill(&book,&f.owner,&f.usage["broker"]);
        }
        if job["maintenance_rearm"]==true {
            book.rearm_maintenance(&f.owner,"broker",&f.usage["broker"])?;
            return Ok(());
        }
        book.begin(&f.owner,"fixture",&f.usage)?;
        for name in ["broker","supervisor"] {book.allocate_part(&f.owner,name)?;}
        book.admit(&f.owner,&f.usage)?;
        if job["admission_only"]==true {return Ok(());}
        book.write_with_inodes(&f.owner,"broker",32768,1,||{
            f.native_write(16384)?;
            crate::capacity_extent::edge(&f.root.join("broker-data/native.db"),"native_write.completed")
        })?;
        book.retire(&f.owner,||Ok(f.settled()))?;
        for name in ["broker","supervisor"] {book.release_retired_part(&f.owner,name)?;}
        Ok(())
    })();
    if let Err(error)=run {eprintln!("expected fixture interruption: {error}");std::process::exit(75);}
}
fn child(f:&Fixture,index:u64,mode:&str)->std::process::Output {child_admission(f,index,mode,false)}
fn child_admission(f:&Fixture,index:u64,mode:&str,admission_only:bool)->std::process::Output {
    capacity_child_job(f,index,mode,admission_only,false)
}
fn capacity_child_job(f:&Fixture,index:u64,mode:&str,admission_only:bool,maintenance_rearm:bool)->std::process::Output {
    let raw=canonical(&json!({"policy":f.policy,"usage":f.usage,"owner":f.owner,
        "admission_only":admission_only,"maintenance_rearm":maintenance_rearm})).unwrap();
    let mut file=OpenOptions::new().create_new(true).write(true).mode(0o600).open(f.root.join("job.json")).unwrap();file.write_all(&raw).unwrap();drop(file);
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact","completion_capacity::tests::capacity_boundary_child","--ignored","--nocapture","--test-threads=1"])
        .env("CLIMAX_CAPACITY_FAULT_ROOT",&f.root).env("CLIMAX_CAPACITY_FAULT_INDEX",index.to_string())
        .env("CLIMAX_CAPACITY_FAULT_MODE",mode).output().unwrap()
}
#[test]
fn every_reservation_boundary_retains_original_credit_under_kill_and_io_faults() {
    use std::os::unix::process::ExitStatusExt;
    let baseline=Fixture::new();let output=child(&baseline,0,"trace");assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
    let trace=fs::read_to_string(baseline.root.join("edges.jsonl")).unwrap();
    let count=trace.lines().count();assert!(count>=40);
    let mut tested=0;let mut reconciled=0;let mut quarantined=0;
    for mode in ["kill","eio","enospc","edquot"] {
        for index in 1..=count {
            let f=Fixture::new();let result=child(&f,index as u64,mode);
            if mode=="kill" {assert_eq!(result.status.signal(),Some(9),"{index}: {}",String::from_utf8_lossy(&result.stderr));}
            else {assert_eq!(result.status.code(),Some(75),"{mode}/{index}: {}",String::from_utf8_lossy(&result.stderr));}
            assert_eq!(fs::read_to_string(f.root.join("edges.jsonl")).unwrap().lines().count(),index);
            let native=f.root.join("broker-data/native.db");let before=fs::read(&native).ok();
            let book=f.book();let old=book.lookup(&f.owner);
            let admitted=old.as_ref().is_ok_and(|v|["allocated","admitted","retired"].contains(&v["state"].as_str().unwrap()));
            let published=fs::read_dir(f.root.join("ledger")).unwrap()
                .any(|entry|entry.unwrap().file_name()!="writer.lock");
            if !admitted && published {
                assert!(book.begin(&f.other(),"fixture",&f.usage).is_err(),"{mode}/{index}: released uncertain credit");
            } else if old.is_err() {
                // An anonymous first-record failure never published intent,
                // allocation identity or admission. Retry the same requested
                // original; no other owner's blocks or receipt can be reused.
                assert!(!published);assert_eq!(book.begin(&f.owner,"fixture",&f.usage).unwrap()["original"],f.owner);
            }
            if let Ok(v)=old {
                assert_eq!(v["original"],f.owner);
                if v["state"]=="consuming" || v["state"]=="recovery_held" {
                    let restored=book.reconcile_write(&f.owner,|_|Ok(f.recovered())).unwrap();
                    assert_eq!(restored["state"],"admitted");assert_eq!(restored["original"],f.owner);reconciled+=1;
                } else if v["state"]=="intent" {
                    // Resume only already-bound inodes. A crash between inode
                    // creation and its ledger binding stays operator-required.
                    let resume=(||->Result<()> {for name in ["broker","supervisor"] {book.allocate_part(&f.owner,name)?;}book.admit(&f.owner,&f.usage)?;Ok(())})();
                    if resume.is_err() {quarantined+=1;} else {reconciled+=1;}
                }
            } else {quarantined+=1;}
            assert_eq!(fs::read(&native).ok(),before,"{mode}/{index}: native evidence changed during bookkeeping recovery");
            tested+=1;
        }
    }
    println!("CAPACITY_BOUNDARY_MATRIX {}",json!({"boundaries":count,"cases":tested,"original_reconciliations":reconciled,"preserved_operator_required":quarantined,
        "modes":["SIGKILL","injected_EIO","injected_ENOSPC","injected_EDQUOT"],"native_proof":"explicit unit fixture only; production owner integration not exercised"}));
}

#[test]
fn native_inode_creations_consume_only_original_finite_credit() {
    let f=Fixture::new();let book=f.book();f.admitted(&book);
    book.write_with_inodes(&f.owner,"broker",32768,1,||f.native_write(16384)).unwrap();
    let first=book.lookup(&f.owner).unwrap();assert_eq!(first["parts"][0]["inode_consumed"],1);
    assert_eq!(first["parts"][1]["inode_consumed"],0);
    let key=original(&f.owner).unwrap();assert!(!f.root.join(format!("broker-reserve/{key}.inode-0")).exists());
    assert!(f.root.join(format!("broker-reserve/{key}.inode-1")).exists());
    let mut called=false;
    assert!(book.write_with_inodes(&f.owner,"broker",4096,2,||{called=true;Ok(())}).is_err());assert!(!called);
    book.write_with_inodes(&f.owner,"broker",4096,1,||Ok(())).unwrap();
    // Native file disappearance is not a credit-replenishment predicate.
    fs::remove_file(f.root.join("broker-data/native.db")).unwrap();
    assert!(book.write_with_inodes(&f.owner,"broker",4096,1,||Ok(())).is_err());
    book.write_with_inodes(&f.owner,"supervisor",4096,1,||Ok(())).unwrap();
    assert_eq!(book.lookup(&f.owner).unwrap()["parts"][0]["inode_consumed"],2);
}
#[test]
fn qualified_free_margin_refuses_new_owners_without_spending_old_extent() {
    let mut f=Fixture::new();
    // A deterministic administrative pressure fixture; no host disk is filled.
    f.policy["stores"][0]["protected"]["bytes"]=json!(9_007_199_254_740_991u64);
    let book=f.book();assert!(book.begin(&f.owner,"fixture",&f.usage).is_err());
    assert_eq!(fs::read_dir(f.root.join("ledger")).unwrap().count(),1);
    assert_eq!(fs::read_dir(f.root.join("broker-reserve")).unwrap().count(),0);drop(book);
    f.policy["stores"][0]["protected"]["bytes"]=json!(4096);
    let book=f.book();f.admitted(&book);let before=book.lookup(&f.owner).unwrap();
    let mut wrong=f.owner.clone();wrong["host"]["host_generation"]=json!("4");
    assert!(book.begin(&wrong,"fixture",&f.usage).is_err());
    let mut wrong=f.owner.clone();wrong["host"]=f.owner["broker"].clone();assert!(book.begin(&wrong,"fixture",&f.usage).is_err());
    assert_eq!(book.lookup(&f.owner).unwrap(),before);
}

#[test]
fn actual_second_filesystem_credit_cannot_be_borrowed_by_first_mount() {
    let mut f=Fixture::new();
    // A tiny private tmpfs fixture, bounded to two 64 KiB allocations. No
    // filesystem is filled, mounted, reconfigured or cleaned outside this root.
    let other=Path::new("/dev/shm").join(format!("completion-book-second-{}",std::process::id()));
    let capacity=rustix::fs::statvfs(Path::new("/dev/shm")).unwrap();
    assert!(capacity.f_bavail as u128*capacity.f_frsize as u128>4*1024*1024,"fixture_requires_four_MiB_free_tmpfs");
    fs::DirBuilder::new().mode(0o700).create(&other).unwrap();
    struct Owned(PathBuf);impl Drop for Owned {fn drop(&mut self){fs::remove_dir_all(&self.0).unwrap();}}
    let _owned=Owned(other.clone());
    let reserve=other.join("reserve");let data=other.join("data");
    for p in [&reserve,&data] {fs::DirBuilder::new().mode(0o700).create(p).unwrap();}
    assert_ne!(mount(&reserve).unwrap()["device"],f.policy["stores"][0]["mount"]["device"]);
    let s=&mut f.policy["stores"][1];s["directory"]=json!(reserve);s["identity"]=Identity::of(&reserve.metadata().unwrap()).value();
    s["data"]=json!(data);s["data_identity"]=Identity::of(&data.metadata().unwrap()).value();s["mount"]=mount(&reserve).unwrap();
    let book=f.book();f.admitted(&book);
    assert!(book.write_with_inodes::<()>(&f.owner,"broker",32768,1,||{f.native_write(16384)?;Err("lost_floor_ack".into())}).is_err());
    assert!(book.begin(&f.other(),"fixture",&f.usage).is_err());
    // Same original remains recovery-held globally: an unverified first-mount
    // write cannot be turned into permission to resume another native effect.
    assert!(book.write(&f.owner,"supervisor",4096,||Ok(())).is_err());
    let second=book.lookup(&f.owner).unwrap()["parts"][1].clone();assert_eq!(second["remaining"],65536);
    let key=original(&f.owner).unwrap();assert_eq!(reserve.join(format!("{key}.extent")).metadata().unwrap().len(),65536);
    book.reconcile_write(&f.owner,|_|Ok(f.recovered())).unwrap();
    book.write_with_inodes(&f.owner,"supervisor",32768,1,||{
        let file=OpenOptions::new().write(true).create_new(true).mode(0o600).open(data.join("native.db")).map_err(err)?;
        rustix::fs::fallocate(&file,rustix::fs::FallocateFlags::empty(),0,16384).map_err(err)?;
        file.sync_all().map_err(err)?;File::open(&data).map_err(err)?.sync_all().map_err(err)
    }).unwrap();
    let current=book.lookup(&f.owner).unwrap();assert_eq!(current["parts"][0]["consumed"],16384);assert_eq!(current["parts"][1]["consumed"],16384);
    println!("CAPACITY_TWO_FILESYSTEMS {}",json!({"first":f.policy["stores"][0]["mount"],"second":f.policy["stores"][1]["mount"],
        "physical_reserved_per_mount":65536,"native_retained_per_mount":16384,"original":current["original"]["operation_id"]}));
}

#[test]
fn interrupted_storage_recovery_uses_only_the_original_transfer_and_stable_admission() {
    let f=Fixture::new();let book=f.book();f.admitted(&book);
    let admission=book.admission_receipt(&f.owner).unwrap();
    assert!(book.write_with_inodes::<()>(&f.owner,"broker",32768,1,||Err("before_native_commit".into())).is_err());
    let held=book.lookup(&f.owner).unwrap();let mut called=false;
    assert!(book.recover_storage_write(&f.owner,"supervisor",|_|{called=true;Ok(((),f.recovered()))}).is_err());assert!(!called);
    assert!(book.recover_storage_write::<()>(&f.owner,"broker",|v|{
        assert_eq!(v["transfer"],held["transfer"]);f.native_write(16384)?;
        Err("lost_native_recovery_ack".into())
    }).is_err());
    assert_eq!(book.lookup(&f.owner).unwrap()["state"],"recovery_held");
    assert!(book.begin(&f.other(),"fixture",&f.usage).is_err());drop(book);
    let book=f.book();let result=book.recover_storage_write(&f.owner,"broker",|v|{
        assert_eq!(v["transfer"],held["transfer"]);
        assert_eq!(fs::metadata(f.root.join("broker-data/native.db")).unwrap().len(),16384);
        Ok(("original-recovered",f.recovered()))
    }).unwrap();
    assert_eq!(result,"original-recovered");
    let after=book.lookup(&f.owner).unwrap();assert_eq!(after["state"],"admitted");
    assert_eq!(after["parts"][0]["remaining"],49152);assert_eq!(after["parts"][0]["inode_consumed"],1);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),admission);
    assert!(book.recover_storage_write(&f.owner,"broker",|_|Ok(((),f.recovered()))).is_err());
}

#[test]
fn an_original_transfer_cannot_be_reused_for_another_native_write() {
    let f=Fixture::new();let book=f.book();f.admitted(&book);
    let digest=raw_digest(b"native-write-M3");
    assert!(book.write_bound::<()>(&f.owner,"broker",32768,1,Some(&digest),
        ||Err("original_write_interrupted".into())).is_err());
    let retained=book.lookup(&f.owner).unwrap();let mut invoked=false;
    for other in [None,Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")] {
        assert!(book.recover_storage_write_bound(&f.owner,"broker",other,|_|{
            invoked=true;Ok(((),f.recovered()))
        }).is_err());
        assert!(!invoked);assert_eq!(book.lookup(&f.owner).unwrap(),retained);
    }
    book.recover_storage_write_bound(&f.owner,"broker",Some(&digest),|_|{
        f.native_write(16384)?;Ok(((),f.recovered()))
    }).unwrap();
    assert_eq!(book.lookup(&f.owner).unwrap()["state"],"admitted");
}

#[test]
fn root_qualified_data_transition_preserves_credit_and_refuses_unlisted_inodes() {
    let mut f=Fixture::new();let original_path=f.root.join("broker-data");let candidate=f.root.join("candidate-data");
    fs::DirBuilder::new().mode(0o700).create(&candidate).unwrap();
    f.policy["stores"][0]["data_alternatives"]=json!([{"path":original_path,"identity":Identity::of(&candidate.metadata().unwrap()).value()}]);
    let book=f.book();f.admitted(&book);let receipt=book.admission_receipt(&f.owner).unwrap();
    let retained=f.root.join("retained-original");fs::rename(&original_path,&retained).unwrap();
    assert!(book.lookup(&f.owner).is_err(),"M4 rename gap has no selected broker");
    fs::rename(&candidate,&original_path).unwrap();
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    book.verify_native_store(&f.owner,"broker",&original_path,&f.owner["broker"]).unwrap();
    book.write_with_inodes(&f.owner,"broker",32768,1,||f.native_write(16384)).unwrap();
    fs::rename(&original_path,&candidate).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&original_path).unwrap();
    assert!(book.lookup(&f.owner).is_err(),"same path is not the authenticated candidate inode");
    drop(book);assert!(Book::open_value(f.policy.clone(),None).is_err());
    fs::remove_dir(&original_path).unwrap();fs::rename(&candidate,&original_path).unwrap();
    let book=f.book();assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
}

#[test]
fn qualified_m4_gap_keeps_original_transfer_and_refuses_all_fresh_admission() {
    let mut f=Fixture::new();let live=f.root.join("broker-data");let retained=f.root.join("retained-original");
    let candidate=f.root.join("candidate-data");
    fs::DirBuilder::new().mode(0o700).create(&candidate).unwrap();
    f.policy["stores"][0]["data_alternatives"]=json!([{"path":live,"identity":Identity::of(&candidate.metadata().unwrap()).value()}]);
    f.policy["stores"][0]["publication_gap"]=json!({"path":retained,"identity":f.policy["stores"][0]["data_identity"]});
    let book=f.book();f.admitted(&book);let receipt=book.admission_receipt(&f.owner).unwrap();
    let digest=raw_digest(b"original M4");
    assert!(book.write_bound::<()>(&f.owner,"supervisor",32768,0,Some(&digest),||{
        fs::rename(&live,&retained).map_err(err)?;
        File::open(&f.root).map_err(err)?.sync_all().map_err(err)?;
        Err("lost_original_rename_reply".into())
    }).is_err());
    assert_eq!(book.lookup(&f.owner).unwrap()["state"],"consuming");drop(book);
    let book=f.book();
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    assert!(matches!(book.begin(&f.other(),"fixture",&f.usage),Err(e) if e=="capacity_migration_path_publication"));
    let mut called=false;
    assert!(book.recover_storage_write_bound(&f.owner,"supervisor",Some(&"0".repeat(64)),|_|{
        called=true;Ok(((),f.recovered()))
    }).is_err());assert!(!called);
    // An unexpected occupied live name is never the missing-path recovery case.
    fs::DirBuilder::new().mode(0o700).create(&live).unwrap();
    assert!(book.lookup(&f.owner).is_err());fs::remove_dir(&live).unwrap();
    book.recover_storage_write_bound(&f.owner,"supervisor",Some(&digest),|_|{
        fs::rename(&candidate,&live).map_err(err)?;
        File::open(&f.root).map_err(err)?.sync_all().map_err(err)?;
        Ok(((),f.recovered()))
    }).unwrap();
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    book.verify_native_store(&f.owner,"broker",&live,&f.owner["broker"]).unwrap();
    book.begin(&f.other(),"fixture",&f.usage).unwrap();
    assert!(retained.is_dir());
}

#[test]
fn publication_gap_rejects_foreign_store_identity_and_unsafe_paths() {
    let f=Fixture::new();let live=f.root.join("broker-data");
    let original=f.policy["stores"][0]["data_identity"].clone();
    for (index,path,identity) in [
        (1,f.root.join("retained-original"),f.policy["stores"][1]["data_identity"].clone()),
        (0,f.root.join("retained-original"),f.policy["stores"][1]["data_identity"].clone()),
        (0,live.clone(),original.clone()),
        (0,f.root.join("outside/retained-original"),original.clone()),
        (0,f.root.join("../retained-original"),original.clone()),
        (0,PathBuf::from("retained-original"),original.clone()),
    ] {
        let mut policy=f.policy.clone();
        policy["stores"][index]["publication_gap"]=json!({"path":path,"identity":identity});
        assert!(matches!(Book::open_value(policy,None),Err(e) if e=="capacity_publication_gap"));
        assert_eq!(fs::read_dir(f.root.join("ledger")).unwrap().count(),1);
        assert!(live.is_dir(),"invalid recovery qualification cannot rename the original");
    }
}


#[test]
fn logical_completion_slots_remain_exclusive_and_reconcile_only_the_original_floor() {
    let mut f=Fixture::new();
    f.policy["stores"][0]["limits"]["events"]=json!(4);
    f.usage["broker"]["limits"]["events"]=json!(4);
    f.policy["profiles"][0]["parts"][0]["slots"]["events"]=json!(2);
    let book=f.book();f.admitted(&book);
    let other=f.other();book.begin(&other,"fixture",&f.usage).unwrap();
    for name in ["broker","supervisor"] {book.allocate_part(&other,name).unwrap();}
    book.admit(&other,&f.usage).unwrap();
    let receipt=book.admission_receipt(&f.owner).unwrap();
    let before=f.usage["broker"].clone();let mut after=before.clone();
    after["used"]["events"]=json!(1);after["floor_sha256"]=json!("a".repeat(64));
    let write=book.start_accounted_write(&f.owner,"broker",32768,1,&"1".repeat(64),&before,&after).unwrap();
    f.native_write(16384).unwrap();
    drop(write); // SQL/floor acknowledgement was lost: no logical refund.
    let book=f.book();
    assert_eq!(book.lookup(&f.owner).unwrap()["transfer"]["logical"]["after"],after);
    let mut uncertain_new=f.owner.clone();uncertain_new["operation_id"]=json!("new-while-uncertain");
    assert_eq!(book.begin(&uncertain_new,"fixture",&f.usage).unwrap_err(),"capacity_reconciliation_required");
    let mut wrong=f.recovered();wrong["floor_sha256"]=json!("9".repeat(64));
    assert_eq!(book.reconcile_write(&f.owner,|_|Ok(wrong)).unwrap_err(),"capacity_original_write_floor_required");
    let done=book.reconcile_write(&f.owner,|_|Ok(f.recovered())).unwrap();
    assert_eq!(done["parts"][0]["consumed_slots"]["events"],1);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    let mut current=f.usage.clone();current["broker"]=after.clone();
    let mut third=f.owner.clone();third["operation_id"]=json!("third");
    assert_eq!(book.begin(&third,"fixture",&current).unwrap_err(),"capacity_logical_limit");
    let mut excessive=after.clone();excessive["used"]["events"]=json!(3);excessive["floor_sha256"]=json!("b".repeat(64));
    assert!(matches!(book.start_accounted_write(&f.owner,"broker",4096,0,&"2".repeat(64),&after,&excessive),
        Err(e) if e=="capacity_completion_slots_exhausted"));
    let book=f.book();let mut next=after.clone();next["used"]["events"]=json!(2);next["floor_sha256"]=json!("b".repeat(64));
    let write=book.start_accounted_write(&f.owner,"broker",4096,0,&"2".repeat(64),&after,&next).unwrap();
    // A validated old native floor proves this storage transition did not
    // commit. It says nothing about the already-issued original operation.
    drop(write);let book=f.book();
    let not_committed=book.reconcile_write(&f.owner,|_|Ok(f.recovered())).unwrap();
    assert_eq!(not_committed["parts"][0]["consumed_slots"]["events"],1);
    assert_eq!(book.lookup(&other).unwrap()["parts"][0]["consumed_slots"]["events"],0);
    let write=book.start_accounted_write(&f.owner,"broker",4096,0,&"2".repeat(64),&after,&next).unwrap();
    let book=write.finish_accounted(&next).unwrap();
    assert_eq!(book.lookup(&f.owner).unwrap()["parts"][0]["consumed_slots"]["events"],2);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    drop(book);
    assert_eq!(f.book().lookup(&f.owner).unwrap()["parts"][0]["consumed_slots"]["events"],2);
}


#[test]
fn quota_allocation_owner_requires_root_private_custody_and_exact_native_owner() {
    let store=json!({"identity":{"uid":0,"gid":0,"mode":0o40700},
        "data_identity":{"uid":1001,"gid":1002},"allocation_owner":{"uid":1001,"gid":1002}});
    assert_eq!(allocation_owner(&store).unwrap(),(1001,1002));
    for (field,value) in [("uid",json!(1003)),("gid",json!(1004))] {
        let mut bad=store.clone();bad["allocation_owner"][field]=value;
        assert_eq!(allocation_owner(&bad).unwrap_err(),"capacity_allocation_owner");
    }
    for mode in [0o40750,0o40777] {
        let mut bad=store.clone();bad["identity"]["mode"]=json!(mode);
        assert_eq!(allocation_owner(&bad).unwrap_err(),"capacity_allocation_owner");
    }
    if !rustix::process::geteuid().is_root() {
        let f=Fixture::new();let path=f.root.join("forbidden-owner.extent");
        assert!(Extent::create_empty_as(&path,0,0).is_err());
        assert!(!path.exists(),"unprivileged owner substitution must not create a file");
    }
}

#[test]
#[ignore="requires explicit bounded root fixture; never operates on installed stores"]
fn root_private_allocations_use_native_quota_owner() {
    use std::os::unix::fs::PermissionsExt;
    assert!(rustix::process::geteuid().is_root());
    let parent=PathBuf::from(std::env::var_os("CLIMAX_ROOT_TEST_ROOT").unwrap());
    assert_eq!(parent.parent(),Some(Path::new("/tmp")));
    assert!(parent.file_name().unwrap().to_str().unwrap().starts_with("climax-migration-root-"));
    let uid=std::env::var("CLIMAX_ROOT_TEST_UID").unwrap().parse::<u32>().unwrap();
    let gid=std::env::var("CLIMAX_ROOT_TEST_GID").unwrap().parse::<u32>().unwrap();
    assert!(uid>=1000 && gid>=1000);
    let mut f=Fixture::new();assert!(f.root.starts_with(&parent));
    fs::set_permissions(&f.root,fs::Permissions::from_mode(0o711)).unwrap();
    for store in f.policy["stores"].as_array_mut().unwrap() {
        let data=Path::new(store["data"].as_str().unwrap());
        std::os::unix::fs::chown(data,Some(uid),Some(gid)).unwrap();
        store["data_identity"]=Identity::of(&fs::metadata(data).unwrap()).value();
        store["allocation_owner"]=json!({"uid":uid,"gid":gid});
    }
    let usage_root=f.root.join("native-usage");fs::DirBuilder::new().mode(0o700).create(&usage_root).unwrap();
    let tx="original-capacity-install";
    let journal=usage_root.join("usage.journal");
    let request=json!({"path":journal});
    assert!(!journal.exists());
    let mut usage_reference=installer::provision_usage(&request,&json!(tx)).unwrap();
    assert_eq!(installer::provision_usage(&request,&json!(tx)).unwrap(),usage_reference);
    assert!(installer::provision_usage(&request,&json!("other-capacity-install")).is_err());
    let alias=usage_root.join("alias.journal");
    std::os::unix::fs::symlink(&journal,&alias).unwrap();
    assert!(installer::provision_usage(&json!({"path":alias}),&json!(tx)).is_err());
    fs::remove_file(alias).unwrap();
    let initial_floor=canonical(&json!({"sequence":0,"digest":"f".repeat(64)})).unwrap();
    for store in f.policy["stores"].as_array_mut().unwrap() {
        let name=store["name"].as_str().unwrap().to_owned();
        let floors=f.root.join(format!("{name}-floors"));
        fs::DirBuilder::new().mode(0o700).create(&floors).unwrap();
        std::os::unix::fs::chown(&floors,Some(uid),Some(gid)).unwrap();
        let floor=floors.join("floor.json");
        let mut file=OpenOptions::new().create_new(true).write(true).mode(0o600).open(&floor).unwrap();
        file.write_all(&initial_floor).unwrap();file.sync_all().unwrap();drop(file);
        std::os::unix::fs::chown(&floor,Some(uid),Some(gid)).unwrap();
        File::open(&floors).unwrap().sync_all().unwrap();
        let pin=Identity::of(&floors.metadata().unwrap()).value();
        store["auxiliary_files"]=json!(["floor.json","floor.pending"].iter().map(|file|json!({
            "path":floors.join(file),"parent_identity":pin,"uid":uid,"gid":gid,"mode":0o100600})).collect::<Vec<_>>());
        usage_reference["floors"][&name]=json!(floor);
        f.usage[&name]["floor_sha256"]=json!(raw_digest(&initial_floor));
    }
    f.policy["native_usage"]=usage_reference;
    let policy_path=f.root.join("policy.json");let raw=canonical(&f.policy).unwrap();
    let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&policy_path).unwrap();
    file.write_all(&raw).unwrap();file.set_permissions(fs::Permissions::from_mode(0o444)).unwrap();
    file.sync_all().unwrap();File::open(&f.root).unwrap().sync_all().unwrap();drop(file);
    let book=Book::open(&policy_path,&raw_digest(&raw)).unwrap();
    assert!(book.native_usage().is_err());
    assert!(book.initialize_native_usage("other-install",&f.usage).is_err());
    book.initialize_native_usage(tx,&f.usage).unwrap();book.initialize_native_usage(tx,&f.usage).unwrap();
    assert_eq!(book.native_usage().unwrap().snapshot(&book).unwrap(),f.usage);
    f.admitted(&book);
    let receipt=book.admission_receipt(&f.owner).unwrap();
    for name in ["broker","supervisor"] {
        let dir=f.root.join(format!("{name}-reserve"));
        assert_eq!((dir.metadata().unwrap().uid(),dir.metadata().unwrap().mode()&0o7777),(0,0o700));
        for entry in fs::read_dir(&dir).unwrap() {
            let path=entry.unwrap().path();let m=path.metadata().unwrap();
            assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(uid,gid,0o600));
            if path.extension().is_some_and(|x|x=="extent") {
                assert_eq!(m.len(),65536);assert!(m.blocks()*512>=65536);
                let status=std::process::Command::new("/usr/bin/timeout").args(["10","/usr/bin/setpriv","--reuid",&uid.to_string(),
                    "--regid",&gid.to_string(),"--clear-groups","--","/usr/bin/test","-r"]).arg(&path)
                    .env_clear().env("PATH","/usr/bin:/bin").status().unwrap();
                assert_eq!(status.code(),Some(1),"native quota owner must not access its root-private reserve");
            }
        }
    }
    book.write_with_inodes(&f.owner,"broker",32768,1,|| {
        let code="import os,sys; f=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); os.posix_fallocate(f,0,16384); os.fsync(f); os.close(f)";
        let status=std::process::Command::new("/usr/bin/timeout").args(["10","/usr/bin/setpriv","--reuid",&uid.to_string(),
            "--regid",&gid.to_string(),"--clear-groups","--","/usr/bin/python3","-I","-B","-c",code])
            .arg(f.root.join("broker-data/native.db")).env_clear().env("PATH","/usr/bin:/bin").status().map_err(err)?;
        need(status.success(),"capacity_fixture_native_write")
    }).unwrap();
    assert_eq!(fs::metadata(f.root.join("broker-data/native.db")).unwrap().uid(),uid);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    drop(book);
    let book=Book::open(&policy_path,&raw_digest(&raw)).unwrap();
    assert_eq!(book.lookup(&f.owner).unwrap()["parts"][0]["remaining"],49152);
    let mut usage=book.native_usage().unwrap();
    let mut after=f.usage["broker"].clone();
    let after_floor=canonical(&json!({"sequence":1,"digest":"a".repeat(64)})).unwrap();
    after["floor_sha256"]=json!(raw_digest(&after_floor));after["used"]["events"]=json!(1);
    let write=book.start_accounted_write(&f.owner,"broker",8192,1,&"9".repeat(64),&f.usage["broker"],&after).unwrap();
    assert!(usage.reconcile_transfer(write.book(),&f.owner,&after).is_err(),"reply cannot replace an actual floor");
    let replace_floor=|bytes:&[u8]| {
        let code="import os,sys; p=sys.argv[1]; q=os.path.splitext(p)[0]+'.pending'; f=os.open(q,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); os.write(f,bytes.fromhex(sys.argv[2])); os.fsync(f); os.close(f); os.rename(q,p); d=os.open(os.path.dirname(p),os.O_RDONLY|os.O_DIRECTORY); os.fsync(d); os.close(d)";
        assert!(std::process::Command::new("/usr/bin/timeout").args(["10","/usr/bin/setpriv","--reuid",&uid.to_string(),
            "--regid",&gid.to_string(),"--clear-groups","--","/usr/bin/python3","-I","-B","-c",code])
            .arg(f.root.join("broker-floors/floor.json")).arg(climax_contracts::canonical::hex(bytes))
            .env_clear().env("PATH","/usr/bin:/bin").status().unwrap().success());
    };
    replace_floor(&after_floor);
    assert!(usage.snapshot(write.book()).is_err(),"native commit precedes its cached acknowledgment");
    usage.reconcile_transfer(write.book(),&f.owner,&after).unwrap();
    assert_eq!(usage.snapshot(write.book()).unwrap()["broker"],after);
    drop(write); // Native floor/cache committed; Book acknowledgment is lost.
    let book=Book::open(&policy_path,&raw_digest(&raw)).unwrap();let mut usage=book.native_usage().unwrap();
    assert_eq!(book.lookup(&f.owner).unwrap()["state"],"consuming");
    assert!(book.begin(&f.other(),"fixture",&usage.snapshot(&book).unwrap()).is_err());
    replace_floor(&initial_floor);
    assert!(matches!(usage.reconcile_transfer(&book,&f.owner,&f.usage["broker"]),Err(e) if e=="capacity_usage_rollback"));
    replace_floor(&after_floor);
    usage.reconcile_transfer(&book,&f.owner,&after).unwrap();
    let proof=json!({"original":f.owner,"floor_sha256":after["floor_sha256"],"receipt_sha256":"b".repeat(64),"outcome":"pending"});
    book.reconcile_write(&f.owner,|_|Ok(proof)).unwrap();
    assert_eq!(book.lookup(&f.owner).unwrap()["parts"][0]["remaining"],49152);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    let current=usage.snapshot(&book).unwrap();
    assert!(matches!(book.initialize_native_usage(tx,&current),Err(e) if e=="capacity_usage_already_bound"));
    println!("ROOT_NATIVE_USAGE actual_native_floor_publication=true root_owned_journal=true false_reply_refused=true changed_floor_requires_ack=true lost_ack_same_original=true cache_rollback_refused=true no_reinitialization=true native_producer_replay=fixture");
    book.retire(&f.owner,||Ok(f.settled())).unwrap();
    for name in ["broker","supervisor"] {book.release_retired_part(&f.owner,name).unwrap();}
    assert_eq!(fs::metadata(f.root.join("broker-data/native.db")).unwrap().len(),16384);
    println!("ROOT_CAPACITY_QUOTA_OWNER root_private_directories=true native_uid_allocations=true native_cannot_access_extents=true actual_native_write=true original_receipt_stable=true restart=true retained_native_bytes=true actual_quota_enforcement=false");
}

#[test]
fn incomplete_new_allocation_never_spends_or_blocks_older_original_credit() {
    use std::os::unix::process::ExitStatusExt;
    let baseline=Fixture::new();
    let traced=child_admission(&baseline,0,"trace",true);
    assert!(traced.status.success(),"{}",String::from_utf8_lossy(&traced.stderr));
    let count=fs::read_to_string(baseline.root.join("edges.jsonl")).unwrap().lines().count();
    let mut tested=0;
    for mode in ["kill","eio","enospc","edquot"] {
        for index in 1..=count {
            let f=Fixture::new();let book=f.book();f.admitted(&book);
            let receipt=book.admission_receipt(&f.owner).unwrap();drop(book);
            let other=std::mem::ManuallyDrop::new(Fixture{root:f.root.clone(),policy:f.policy.clone(),
                usage:f.usage.clone(),owner:f.other()});
            let result=child_admission(&other,index as u64,mode,true);
            if mode=="kill" {assert_eq!(result.status.signal(),Some(9));}
            else {assert_eq!(result.status.code(),Some(75),"{index}: {}",String::from_utf8_lossy(&result.stderr));}
            let other_key=original(&other.owner).unwrap();
            let retained=||{
                let mut rows=std::collections::BTreeMap::new();
                for dir in ["ledger","broker-reserve","supervisor-reserve"] {
                    for entry in fs::read_dir(f.root.join(dir)).unwrap() {
                        let path=entry.unwrap().path();
                        if path.file_name().unwrap().to_str().unwrap().contains(&other_key) {
                            rows.insert(path.clone(),(Identity::of(&path.metadata().unwrap()).value(),fs::read(path).unwrap()));
                        }
                    }
                }
                rows
            };
            let before=retained();
            let book=f.book();
            let mut after=f.usage["broker"].clone();after["used"]["events"]=json!(1);
            after["floor_sha256"]=json!("1".repeat(64));
            let write=book.start_accounted_write(&f.owner,"broker",32768,1,&"2".repeat(64),
                &f.usage["broker"],&after).unwrap_or_else(|e|panic!("{mode}/{index}: {e}"));
            f.native_write(16384).unwrap();
            let book=write.finish_accounted(&after).unwrap();
            assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
            assert_eq!(book.lookup(&f.owner).unwrap()["parts"][0]["remaining"],49152);
            assert_eq!(retained(),before,"{mode}/{index}: changed incomplete new original");
            drop(book);
            assert_eq!(f.book().admission_receipt(&f.owner).unwrap(),receipt);
            tested+=1;
        }
    }
    println!("PRIOR_ORIGINAL_CAPACITY_LIVENESS boundaries={count} cases={tested} native_write=true accounted_floor_fixture=true new_original_untouched=true");
}

#[test]
fn unknown_or_contradictory_new_evidence_still_fences_completion() {
    let f=Fixture::new();let book=f.book();f.admitted(&book);
    let other=f.other();book.begin(&other,"fixture",&f.usage).unwrap();
    let key=original(&other).unwrap();let mut entry=book.entry(&key).unwrap();
    let mut contradictory=entry.value().unwrap().clone();
    contradictory["parts"][0]["consumed_slots"]["events"]=json!(1);
    entry.publish(contradictory).unwrap();
    assert!(book.write(&f.owner,"broker",4096,||Ok(())).is_err());
    // A named published record with no valid slot is not an unadmitted intent.
    use std::io::{Seek,SeekFrom};
    let mut file=OpenOptions::new().write(true).open(f.root.join("ledger").join(format!("{key}.entry"))).unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();file.write_all(&vec![0;2*crate::capacity_extent::SLOT]).unwrap();file.sync_all().unwrap();
    assert!(book.write(&f.owner,"broker",4096,||Ok(())).is_err());
    assert!(!f.root.join("broker-data/native.db").exists());
}

#[test]
fn image_headroom_preserves_all_original_growth_and_retained_bytes_after_retirement() {
    let mut f=Fixture::new();f.policy["stores"][0]["image_limit_bytes"]=json!(12288);
    f.usage["broker"]["head_bytes"]=json!(1024);
    let book=f.book();f.admitted(&book);
    let receipt=book.admission_receipt(&f.owner).unwrap();let other=f.other();
    book.begin(&other,"fixture",&f.usage).unwrap();
    for name in ["broker","supervisor"] {book.allocate_part(&other,name).unwrap();}
    book.admit(&other,&f.usage).unwrap();
    let mut third=other.clone();third["operation_id"]=json!("third");
    assert!(matches!(book.begin(&third,"fixture",&f.usage),Err(e) if e=="capacity_image_headroom"));
    let mut after=f.usage["broker"].clone();after["head_bytes"]=json!(3072);after["floor_sha256"]=json!("1".repeat(64));
    let write=book.start_accounted_write(&f.owner,"broker",4096,0,&"2".repeat(64),&f.usage["broker"],&after).unwrap();
    drop(write);let book=f.book();
    let mut proof=f.recovered();proof["floor_sha256"]=after["floor_sha256"].clone();
    book.reconcile_write(&f.owner,|_|Ok(proof)).unwrap();
    assert_eq!(book.lookup(&f.owner).unwrap()["image_consumed"],2048);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    let mut usage=f.usage.clone();usage["broker"]=after.clone();
    assert!(matches!(book.begin(&third,"fixture",&usage),Err(e) if e=="capacity_image_headroom"));
    let mut too_large=after.clone();too_large["head_bytes"]=json!(6144);too_large["floor_sha256"]=json!("3".repeat(64));
    assert!(matches!(book.start_accounted_write(&f.owner,"broker",4096,0,&"4".repeat(64),&after,&too_large),
        Err(e) if e=="capacity_completion_image_exhausted"));
    let book=f.book();book.retire(&f.owner,||Ok(f.settled())).unwrap();
    book.begin(&third,"fixture",&usage).unwrap(); // Only unused growth was released.
    for name in ["broker","supervisor"] {book.allocate_part(&third,name).unwrap();}
    book.admit(&third,&usage).unwrap();
    let mut fourth=third.clone();fourth["operation_id"]=json!("fourth");
    assert!(matches!(book.begin(&fourth,"fixture",&usage),Err(e) if e=="capacity_image_headroom"));
    drop(book);
    let book=f.book();assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    assert_eq!(book.lookup(&f.owner).unwrap()["image_consumed"],2048);
    println!("IMAGE_HEADROOM original_bounds=4096 qualified_limit=12288 current=3072 consumed=2048 pending_originals_preserved=true retained_image_counted_after_retirement=true");
}

#[test]
fn image_qualification_cannot_exceed_codec_or_substitute_unbound_usage() {
    let mut f=Fixture::new();
    for limit in [0,16*1024*1024+1] {
        f.policy["stores"][0]["image_limit_bytes"]=json!(limit);
        assert!(matches!(Book::open_value(f.policy.clone(),None),Err(e) if e=="capacity_image_qualification"));
    }
    f.policy["stores"][0]["image_limit_bytes"]=json!(16384);
    let book=f.book();
    assert!(book.begin(&f.owner,"fixture",&f.usage).is_err());
    let mut usage=f.usage.clone();usage["broker"]["head_bytes"]=json!(16385);
    assert!(matches!(book.begin(&f.owner,"fixture",&usage),Err(e) if e=="capacity_image_headroom"));
    usage["broker"]["head_bytes"]=json!(1024);usage["broker"]["estimated_head_bytes"]=json!(0);
    assert!(book.begin(&f.owner,"fixture",&usage).is_err());
    assert_eq!(fs::read_dir(f.root.join("ledger")).unwrap().count(),1);
}

fn maintenance_fixture()->(Fixture,Value) {
    let mut f=Fixture::new();
    f.policy["stores"][0]["limits"]["events"]=json!(1000);
    f.usage["broker"]["limits"]["events"]=json!(1000);
    let mut profile=f.policy["profiles"][0].clone();
    profile["name"]=json!("maintenance");profile["route"]=json!("maintenance");
    profile["parts"]=json!([profile["parts"][0]]);
    profile["parts"][0]["slots"]=json!({"events":2,"attempts":0,"exchanges":0});
    f.policy["profiles"].as_array_mut().unwrap().push(profile);
    let mut owner=f.other();owner["route"]=json!("maintenance");
    (f,owner)
}
fn admit_maintenance(f:&Fixture,book:&Book,owner:&Value) {
    book.begin(owner,"maintenance",&f.usage).unwrap();
    book.allocate_part(owner,"broker").unwrap();book.admit(owner,&f.usage).unwrap();
}
// A real replace/fsync/close cycle at one fixture-native pathname. The floor
// digest/count pair is an explicit producer fixture, not native broker replay.
fn maintenance_write(f:&Fixture,book:Book,owner:&Value,before:&Value,n:u64)->(Book,Value) {
    let payload=vec![(n%251) as u8;4096];
    let mut after=before.clone();after["used"]["events"]=json!(n);
    after["floor_sha256"]=json!(raw_digest(&canonical(&json!([n,raw_digest(&payload)])).unwrap()));
    let write=book.start_accounted_write(owner,"broker",8192,1,
        after["floor_sha256"].as_str().unwrap(),before,&after).unwrap();
    let dir=f.root.join("broker-data");let pending=dir.join("pending");
    let mut file=OpenOptions::new().create_new(true).write(true).mode(0o600).open(&pending).unwrap();
    file.write_all(&payload).unwrap();file.sync_all().unwrap();drop(file);
    fs::rename(&pending,dir.join("native.db")).unwrap();File::open(&dir).unwrap().sync_all().unwrap();
    (write.finish_accounted(&after).unwrap(),after)
}
#[test]
fn maintenance_reuses_one_ledger_without_spending_original_completion_or_retained_bytes() {
    let (f,owner)=maintenance_fixture();let mut book=f.book();f.admitted(&book);admit_maintenance(&f,&book,&owner);
    let original=book.admission_receipt(&f.owner).unwrap();
    let admission=book.admission_receipt(&owner).unwrap();let mut usage=f.usage["broker"].clone();
    for n in 1..=260 {
        (book,usage)=maintenance_write(&f,book,&owner,&usage,n);
        if n%2==0 {
            book.rearm_maintenance(&owner,"broker",&usage).unwrap();
            assert_eq!(book.admission_receipt(&owner).unwrap(),admission);
        }
        if n%65==0 {drop(book);book=f.book();}
    }
    assert_eq!(book.lookup(&owner).unwrap()["parts"][0]["inode_generation"],130);
    assert_eq!(book.lookup(&owner).unwrap()["parts"][0]["remaining"],61440);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),original);
    assert_eq!(book.lookup(&f.owner).unwrap()["parts"][0]["remaining"],65536);
    assert_eq!(fs::read_dir(f.root.join("ledger")).unwrap().count(),3);
    assert_eq!(fs::read_dir(f.root.join("broker-reserve")).unwrap().count(),6);
    assert_eq!(fs::metadata(f.root.join("broker-data/native.db")).unwrap().len(),4096);
    book.write_with_inodes(&f.owner,"supervisor",32768,1,|| {
        let file=OpenOptions::new().create_new(true).write(true).mode(0o600)
            .open(f.root.join("supervisor-data/native.db")).map_err(err)?;
        rustix::fs::fallocate(&file,rustix::fs::FallocateFlags::empty(),0,16384).map_err(err)?;
        file.sync_all().map_err(err)
    }).unwrap();
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),original);
    println!("MAINTENANCE_CAPACITY writes=260 real_floor_replacements=260 replenishments=130 ledger_entries=2 original_receipts_unchanged=true retained_native_bytes=4096 native_floor_proof=fixture");
}
#[test]
fn maintenance_cannot_rearm_operations_or_borrow_other_logical_slots() {
    let (mut f,owner)=maintenance_fixture();
    f.policy["stores"][0]["limits"]["events"]=json!(4);f.usage["broker"]["limits"]["events"]=json!(4);
    let book=f.book();f.admitted(&book);
    assert!(matches!(book.rearm_maintenance(&f.owner,"broker",&f.usage["broker"]),Err(e) if e=="capacity_maintenance_only"));
    admit_maintenance(&f,&book,&owner);
    let (book,usage)=maintenance_write(&f,book,&owner,&f.usage["broker"],1);
    let (book,usage)=maintenance_write(&f,book,&owner,&usage,2);
    let before=book.lookup(&owner).unwrap();
    assert!(matches!(book.rearm_maintenance(&owner,"broker",&usage),Err(e) if e=="capacity_logical_limit"));
    assert_eq!(book.lookup(&owner).unwrap(),before);
    book.write(&f.owner,"broker",4096,||Ok(())).unwrap();
}
#[test]
fn maintenance_replenishment_faults_preserve_older_original_completion() {
    use std::os::unix::process::ExitStatusExt;
    let prepare=|| {
        let (mut f,owner)=maintenance_fixture();let book=f.book();f.admitted(&book);admit_maintenance(&f,&book,&owner);
        let (book,usage)=maintenance_write(&f,book,&owner,&f.usage["broker"],1);
        let (book,usage)=maintenance_write(&f,book,&owner,&usage,2);drop(book);
        f.usage["broker"]=usage;
        let child=std::mem::ManuallyDrop::new(Fixture{root:f.root.clone(),policy:f.policy.clone(),usage:f.usage.clone(),owner});
        (f,child)
    };
    let (baseline,child)=prepare();let result=capacity_child_job(&child,0,"trace",false,true);
    assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
    let count=fs::read_to_string(baseline.root.join("edges.jsonl")).unwrap().lines().count();
    let mut cases=0;let mut resumed=0;let mut preserved=0;
    for mode in ["kill","eio","enospc","edquot"] {
        for index in 1..=count {
            let (f,child)=prepare();let book=f.book();let receipt=book.admission_receipt(&f.owner).unwrap();drop(book);
            let result=capacity_child_job(&child,index as u64,mode,false,true);
            if mode=="kill" {assert_eq!(result.status.signal(),Some(9));}else{assert_eq!(result.status.code(),Some(75));}
            let book=f.book();
            let mut after=f.usage["broker"].clone();after["used"]["events"]=json!(3);after["floor_sha256"]=json!("a".repeat(64));
            let write=book.start_accounted_write(&f.owner,"broker",4096,1,&"b".repeat(64),
                &f.usage["broker"],&after).unwrap_or_else(|e|panic!("{mode}/{index}: {e}"));
            let book=write.finish_accounted(&after).unwrap();
            assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
            let v=book.lookup(&child.owner).unwrap();
            if v["parts"][0]["inode_consumed"] == 0
                || book.rearm_maintenance(&child.owner, "broker", &after).is_ok()
            {
                resumed += 1;
            } else {
                preserved += 1;
            }
            assert_eq!(fs::metadata(f.root.join("broker-data/native.db")).unwrap().len(),4096);
            cases+=1;
        }
    }
    println!("MAINTENANCE_REARM_FAULTS boundaries={count} cases={cases} resumed={resumed} preserved_operator_required={preserved} original_completion=true retained_native_bytes=true");
}

fn add_auxiliary_floors(f:&mut Fixture)->PathBuf {
    let path=f.root.join("protected-floors");fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let id=Identity::of(&path.metadata().unwrap()).value();
    f.policy["stores"][0]["auxiliary_files"]=json!(["floor.json","floor.pending"].iter().map(|name|json!({
        "path":path.join(name),"parent_identity":id,"uid":id["uid"],"gid":id["gid"],"mode":0o100600})).collect::<Vec<_>>());
    path
}
#[test]
fn external_floor_and_pending_files_consume_original_physical_credit() {
    let mut f=Fixture::new();let floors=add_auxiliary_floors(&mut f);
    let book=f.book();f.admitted(&book);let receipt=book.admission_receipt(&f.owner).unwrap();
    let before=book.physical_usage(&f.policy["stores"][0]).unwrap();
    book.write_with_inodes(&f.owner,"broker",32768,2,|| {
        for name in ["floor.json","floor.pending"] {
            let file=OpenOptions::new().create_new(true).write(true).mode(0o600).open(floors.join(name)).map_err(err)?;
            rustix::fs::fallocate(&file,rustix::fs::FallocateFlags::empty(),0,8192).map_err(err)?;
            file.sync_all().map_err(err)?;
        }
        File::open(&floors).map_err(err)?.sync_all().map_err(err)
    }).unwrap();
    let growth=book.physical_usage(&f.policy["stores"][0]).unwrap()-before;
    assert!(growth>=16384);
    assert_eq!(book.lookup(&f.owner).unwrap()["parts"][0]["remaining"],65536-growth);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    drop(book);let book=f.book();
    assert_eq!(book.lookup(&f.owner).unwrap()["parts"][0]["consumed"],growth);
    assert!(matches!(book.write(&f.owner,"broker",65536,||Ok(())),Err(e) if e=="capacity_completion_exhausted"));
    assert_eq!(fs::metadata(floors.join("floor.json")).unwrap().len(),8192);
    assert_eq!(fs::metadata(floors.join("floor.pending")).unwrap().len(),8192);
    println!("AUXILIARY_FLOOR_CAPACITY external_floor_bytes=8192 pending_bytes=8192 actual_allocated_growth={growth} original_receipt_stable=true");
}
#[test]
fn migration_directory_reserve_cannot_consume_broker_floor_credit() {
    let mut f=Fixture::new();let floors=add_auxiliary_floors(&mut f);
    for (row,name) in f.policy["stores"][0]["auxiliary_files"].as_array_mut().unwrap().iter_mut()
        .zip(["broker-floor.json","broker-floor.pending"]) {row["path"]=json!(floors.join(name));}
    let reserve=f.root.join("inspection-reserve");fs::DirBuilder::new().mode(0o700).create(&reserve).unwrap();
    let limits=f.policy["stores"][0]["limits"].clone();
    f.policy["stores"].as_array_mut().unwrap().push(json!({"name":"inspection","directory":reserve,
        "identity":Identity::of(&reserve.metadata().unwrap()).value(),"mount":mount(&reserve).unwrap(),
        "data":floors,"data_identity":Identity::of(&floors.metadata().unwrap()).value(),
        "files":[],"directory_only":true,"limits":limits,"protected":{"bytes":4096,"inodes":1}}));
    let mut migration=f.owner.clone();migration["route"]=json!("migration");migration["operation_id"]=json!("migration-original");
    let part=|name:&str|json!({"store":name,"bytes":65536,"inodes":2,"slots":{"events":1,"attempts":1,"exchanges":1}});
    f.policy["profiles"].as_array_mut().unwrap().push(json!({"name":"migration-fixture","route":"migration",
        "image_growth_bytes":0,"derivation_sha256":"c".repeat(64),"parts":[part("broker"),part("inspection")]}));
    let usage=json!({"broker":f.usage["broker"],"inspection":f.usage["broker"]});
    let book=f.book();book.begin(&migration,"migration-fixture",&usage).unwrap();
    for name in ["broker","inspection"] {book.allocate_part(&migration,name).unwrap();}
    book.admit(&migration,&usage).unwrap();
    assert!(book.verify_migration_floor_domain(&migration,&floors,"broker").is_ok());
    assert!(book.verify_migration_floor_domain(&migration,&floors,"inspection").is_err());
    assert!(book.verify_migration_floor_domain(&migration,&f.root,"broker").is_err());
    let inspector=book.physical_usage(&f.policy["stores"][2]).unwrap();
    book.write_with_inodes(&migration,"broker",32768,1,|| {
        let file=OpenOptions::new().create_new(true).write(true).mode(0o600)
            .open(floors.join("broker-floor.pending")).map_err(err)?;
        rustix::fs::fallocate(&file,rustix::fs::FallocateFlags::empty(),0,8192).map_err(err)?;
        file.sync_all().map_err(err)?;File::open(&floors).map_err(err)?.sync_all().map_err(err)
    }).unwrap();
    let record=book.lookup(&migration).unwrap();
    assert!(record["parts"][0]["consumed"].as_u64().unwrap()>=8192);
    assert_eq!(record["parts"][1]["consumed"],0);
    // Directory metadata may grow, but file blocks belong only to broker.
    assert!(book.physical_usage(&f.policy["stores"][2]).unwrap()-inspector<8192);
    drop(book);
    let mut overlapping=f.policy.clone();overlapping["stores"][2].as_object_mut().unwrap().remove("directory_only");
    overlapping["stores"][2]["files"]=json!(["broker-floor.json","broker-floor.pending"]);
    assert!(matches!(Book::open_value(overlapping,None),Err(e) if e=="capacity_store_overlap"));
    let mut missing=f.policy.clone();missing["stores"][0]["auxiliary_files"].as_array_mut().unwrap().pop();
    // A changed policy cannot relabel the original reservation or remove a
    // promised floor. Its exact original policy binding remains authoritative.
    assert!(Book::open_value(missing,None).unwrap().verify_migration_floor_domain(&migration,&floors,"broker").is_err());
}
#[test]
fn external_floor_mount_identity_owner_links_and_overlap_fail_closed() {
    use std::os::unix::fs::symlink;
    let mut f=Fixture::new();let floors=add_auxiliary_floors(&mut f);
    for field in ["uid","gid","mode"] {
        let mut p=f.policy.clone();p["stores"][0]["auxiliary_files"][0][field]=json!(42);
        assert!(Book::open_value(p,None).is_err());
    }
    let mut p=f.policy.clone();p["stores"][0]["auxiliary_files"][0]["path"]=json!(f.root.join("ledger/alias"));
    p["stores"][0]["auxiliary_files"][0]["parent_identity"]=Identity::of(&f.root.join("ledger").metadata().unwrap()).value();
    assert!(matches!(Book::open_value(p,None),Err(e) if e=="capacity_store_overlap"));
    let mut p=f.policy.clone();p["stores"][0]["auxiliary_files"][0]["path"]=json!("/dev/shm/climax-uncreated-floor");
    p["stores"][0]["auxiliary_files"][0]["parent_identity"]=Identity::of(&fs::metadata("/dev/shm").unwrap()).value();
    assert!(Book::open_value(p,None).is_err()); // No file is created there.
    let book=f.book();f.admitted(&book);
    let original=book.admission_receipt(&f.owner).unwrap();
    symlink(f.root.join("broker-data/native.db"),floors.join("floor.json")).unwrap();
    assert!(book.write(&f.owner,"broker",4096,||Ok(())).is_err());
    fs::remove_file(floors.join("floor.json")).unwrap(); // Owned attack fixture only.
    let file=OpenOptions::new().create_new(true).write(true).mode(0o600).open(floors.join("floor.json")).unwrap();drop(file);
    fs::hard_link(floors.join("floor.json"),floors.join("attack-alias")).unwrap();
    assert!(book.write(&f.owner,"broker",4096,||Ok(())).is_err());
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),original);
    drop(book);
    fs::rename(&floors,f.root.join("original-floors")).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&floors).unwrap();
    assert!(Book::open_value(f.policy.clone(),None).is_err());
}

#[test]
fn native_usage_initialization_requires_real_root_before_creation() {
    if rustix::process::geteuid().is_root(){return;}
    let f=Fixture::new();let path=f.root.join("forbidden-usage.journal");
    assert!(matches!(NativeUsage::provision(&path,"original"),Err(e) if e=="capacity_root_usage_required"));
    assert!(!path.exists());
    let book=f.book();assert!(book.native_usage().is_err());
    assert!(book.initialize_native_usage("original",&f.usage).is_err());
}

#[test]
fn allocated_original_revalidates_fresh_floors_without_second_credit_or_losing_initial_binding() {
    let mut f=Fixture::new();f.usage["broker"]["used"]["events"]=json!(5);
    let book=f.book();f.admitted(&book);let receipt=book.admission_receipt(&f.owner).unwrap();
    let new=f.other();book.begin(&new,"fixture",&f.usage).unwrap();
    for name in ["broker","supervisor"] {book.allocate_part(&new,name).unwrap();}
    let allocated=book.lookup(&new).unwrap();drop(book); // New owner's reply was lost before admission.
    let book=f.book();let mut current=f.usage.clone();
    current["broker"]["used"]["events"]=json!(6);current["broker"]["floor_sha256"]=json!("a".repeat(64));
    let write=book.start_accounted_write(&f.owner,"broker",4096,0,&"b".repeat(64),
        &f.usage["broker"],&current["broker"]).unwrap();
    let book=write.finish_accounted(&current["broker"]).unwrap();
    let mut regressed=current.clone();regressed["broker"]["used"]["events"]=json!(4);
    assert!(matches!(book.admit(&new,&regressed),Err(e) if e=="capacity_native_usage_regressed"));
    assert_eq!(book.lookup(&new).unwrap(),allocated);
    let mut full=current.clone();full["broker"]["used"]["events"]=json!(100);
    assert!(matches!(book.admit(&new,&full),Err(e) if e=="capacity_logical_limit"));
    let admitted=book.admit(&new,&current).unwrap();
    assert_eq!(admitted["allocation_binding"],f.usage);
    assert_eq!(admitted["native_binding"],current);
    assert_eq!(admitted["parts"],allocated["parts"]);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    let new_receipt=book.admission_receipt(&new).unwrap();
    assert!(book.admit(&new,&f.usage).is_err(),"acknowledged admission cannot be rebound");
    assert_eq!(fs::read_dir(f.root.join("ledger")).unwrap().count(),3);
    drop(book);let book=f.book();
    assert_eq!(book.admit(&new,&current).unwrap(),admitted);
    assert_eq!(book.admission_receipt(&new).unwrap(),new_receipt);
    assert_eq!(book.lookup(&new).unwrap()["allocation_binding"],f.usage);
}

#[test]
fn startup_inventory_and_unchanged_floor_maintenance_preserve_originals() {
    let (f,owner)=maintenance_fixture();let book=f.book();
    f.admitted(&book);admit_maintenance(&f,&book,&owner);
    let before=f.usage["broker"].clone();let write_digest="9".repeat(64);
    assert!(matches!(book.check_accounted_write(&f.owner,"broker",8192,1,&write_digest,&before,&before),
        Err(e) if e=="capacity_native_transition_required"));
    assert!(book.pending_native_transfers("broker").unwrap().is_empty());
    let admission=book.admission_receipt(&f.owner).unwrap();
    let write=book.start_accounted_write(&owner,"broker",8192,1,&write_digest,&before,&before).unwrap();
    let pending=write.book().pending_native_transfers("broker").unwrap();
    assert_eq!(pending.len(),1);assert_eq!(pending[0]["original"],owner);
    assert_eq!(pending[0]["transfer"]["logical"]["before"],before);
    assert!(write.book().pending_native_transfers("supervisor").unwrap().is_empty());
    f.native_write(4096).unwrap();
    drop(write);
    let book=f.book();
    book.recover_storage_write_bound(&owner,"broker",Some(&write_digest),|_|{
        Ok(((),json!({"original":owner,"floor_sha256":before["floor_sha256"],
            "receipt_sha256":"a".repeat(64),"outcome":"pending"})))
    }).unwrap();
    let record=book.lookup(&owner).unwrap();
    assert_eq!(record["parts"][0]["consumed"],4096);
    assert_eq!(record["parts"][0]["consumed_slots"],json!({"events":0,"attempts":0,"exchanges":0}));
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),admission);
    assert!(book.pending_native_transfers("broker").unwrap().is_empty());
}

fn grant_fixture()->Fixture {
    let mut f=Fixture::new();
    f.policy["stores"][0]["image_limit_bytes"]=json!(1_048_576);
    f.usage["broker"]["head_bytes"]=json!(1024);
    for part in f.policy["profiles"][0]["parts"].as_array_mut().unwrap() {
        part["inodes"]=json!(4);
        part["slots"]=json!({"events":4,"attempts":4,"exchanges":4});
    }
    f.policy["profiles"][0]["completion_minimum"]=json!({"image_growth_bytes":1024,
        "parts":(["broker","supervisor"].iter().map(|name|json!({"store":name,"bytes":32768,
            "inodes":2,"slots":{"events":2,"attempts":2,"exchanges":2}})).collect::<Vec<_>>())});
    f
}
#[test]
fn grant_minimum_refusal_precedes_any_new_original_allocation() {
    let f=grant_fixture();let book=f.book();
    let before=&f.usage["broker"];let mut after=before.clone();
    after["used"]["events"]=json!(1);after["floor_sha256"]=json!("a".repeat(64));
    after["head_bytes"]=json!(1536);
    book.check_new_grant("fixture","broker",32768,1,before,&after).unwrap();
    for dim in ["bytes","inodes","events","attempts","exchanges","image"] {
        let mut next=after.clone();let mut peak=32768;let mut inodes=1;
        match dim {
            "bytes"=>peak=36864,
            "inodes"=>inodes=3,
            "image"=>next["head_bytes"]=json!(4097),
            field=>next["used"][field]=json!(3),
        }
        assert_eq!(book.check_new_grant("fixture","broker",peak,inodes,before,&next)
            .unwrap_err(),"capacity_grant_completion_minimum","{dim}");
        assert_eq!(fs::read_dir(f.root.join("ledger")).unwrap().count(),1);
        for domain in ["broker","supervisor"] {
            assert_eq!(fs::read_dir(f.root.join(format!("{domain}-reserve"))).unwrap().count(),0);
        }
    }
    println!("GRANT_MINIMUM new_admission_dimensions=6 allocation_before_refusal=false");
}
#[test]
fn grant_minimum_checks_every_store_and_preserves_existing_completion_on_restart() {
    for dim in ["bytes","inodes","events","attempts","exchanges","image"] {
        let f=grant_fixture();let book=f.book();f.admitted(&book);
        let admission=book.admission_receipt(&f.owner).unwrap();
        let other=f.other();book.begin(&other,"fixture",&f.usage).unwrap();
        for name in ["broker","supervisor"]{book.allocate_part(&other,name).unwrap();}
        book.admit(&other,&f.usage).unwrap();let other_receipt=book.admission_receipt(&other).unwrap();
        let name=if dim=="image"{"broker"}else{"supervisor"};
        let before=&f.usage[name];let mut after=before.clone();
        after["floor_sha256"]=json!("a".repeat(64));
        let mut inodes=0;
        match dim {
            "bytes"=>(),
            "inodes"=>inodes=3,
            "image"=>after["head_bytes"]=json!(4097),
            field=>after["used"][field]=json!(3),
        }
        let guard=book.start_accounted_write(&f.owner,name,49152,inodes,&"1".repeat(64),before,&after).unwrap();
        if dim=="bytes" {
            let path=f.root.join("supervisor-data/native.db");
            let file=OpenOptions::new().create_new(true).write(true).mode(0o600).open(&path).unwrap();
            rustix::fs::fallocate(&file,rustix::fs::FallocateFlags::empty(),0,40960).unwrap();
            file.sync_all().unwrap();File::open(path.parent().unwrap()).unwrap().sync_all().unwrap();
        }
        drop(guard.finish_accounted(&after).unwrap());
        let book=f.book();let original_record=book.lookup(&f.owner).unwrap();
        let broker_before=if name=="broker"{after.clone()}else{f.usage["broker"].clone()};
        let mut broker_after=broker_before.clone();
        broker_after["used"]["events"]=json!(1);broker_after["floor_sha256"]=json!("b".repeat(64));
        assert_eq!(book.check_grant_remaining(&f.owner,"broker",16384,1,&broker_before,&broker_after)
            .unwrap_err(),"capacity_grant_completion_minimum","{dim}");
        assert_eq!(book.lookup(&f.owner).unwrap(),original_record);
        assert_eq!(book.admission_receipt(&other).unwrap(),other_receipt);
        // A completion write can still use its own last slot or inode. The
        // immutable initial admission and every other original stay unchanged.
        let mut terminal=after.clone();terminal["floor_sha256"]=json!("c".repeat(64));
        if ["events","attempts","exchanges"].contains(&dim) {terminal["used"][dim]=json!(4);}
        let guard=book.start_accounted_write(&f.owner,name,8192,1,&"2".repeat(64),&after,&terminal).unwrap();
        let book=guard.finish_accounted(&terminal).unwrap();
        assert_eq!(book.admission_receipt(&f.owner).unwrap(),admission);
        assert_eq!(book.admission_receipt(&other).unwrap(),other_receipt);
        assert_eq!(book.lookup(&f.owner).unwrap()["state"],"admitted");
    }
    println!("GRANT_MINIMUM remaining_dimensions=6 cross_store=true restart=true existing_completion=true other_original_preserved=true");
}
#[test]
fn grant_minimum_requires_complete_root_qualified_profile() {
    let f=grant_fixture();
    for case in ["missing_store","duplicate_store","unaligned","too_large","wrong_route"] {
        let mut policy=f.policy.clone();let p=&mut policy["profiles"][0];
        match case {
            "missing_store"=>{p["completion_minimum"]["parts"].as_array_mut().unwrap().pop();},
            "duplicate_store"=>p["completion_minimum"]["parts"][1]["store"]=json!("broker"),
            "unaligned"=>p["completion_minimum"]["parts"][0]["bytes"]=json!(32769),
            "too_large"=>p["completion_minimum"]["image_growth_bytes"]=json!(4097),
            "wrong_route"=>p["route"]=json!("maintenance"),
            _=>unreachable!(),
        }
        assert!(Book::open_value(policy,None).is_err(),"{case}");
    }
    let f=Fixture::new();let book=f.book();let mut after=f.usage["broker"].clone();
    after["floor_sha256"]=json!("a".repeat(64));
    assert_eq!(book.check_new_grant("fixture","broker",4096,1,&f.usage["broker"],&after).unwrap_err(),
        "capacity_completion_minimum_required");
}

#[test]
fn qualified_snapshot_is_bound_to_original_store_and_accounted_allocation_paths() {
    let mut f=Fixture::new();let scratch=f.root.join("scratch");
    fs::DirBuilder::new().mode(0o700).create(&scratch).unwrap();
    let gate=scratch.join("writer.lock");
    drop(OpenOptions::new().create_new(true).write(true).mode(0o600).open(&gate).unwrap());
    let source=f.root.join("broker-data");
    let id=|p:&Path|Identity::of(&fs::metadata(p).unwrap()).value();
    let names=["broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm","writer.lock"];
    let uid=rustix::process::geteuid().as_raw();let gid=rustix::process::getegid().as_raw();
    f.policy["stores"][0]["files"]=json!(names);
    f.policy["stores"][0]["auxiliary_files"]=json!(names.iter().map(|name|json!({"path":scratch.join(name),
        "parent_identity":id(&scratch),"uid":uid,"gid":gid,"mode":0o100600})).collect::<Vec<_>>());
    let spec=json!({"source":{"path":source,"identity":id(&source)},"directory":{"path":scratch,"identity":id(&scratch)},
        "gate":{"path":gate,"identity":id(&gate)},"database":"broker.sqlite3","filesystem":mount(&source).unwrap(),
        "source_files":{"writer.lock":0,"broker.sqlite3":32768,"broker.sqlite3-wal":32768},"source_total_bytes":65536,
        "files":{"broker.sqlite3":32768,"broker.sqlite3-wal":32768,"broker.sqlite3-shm":1048576}});
    let book=f.book();let peak=1_114_112;
    book.verify_snapshot_policy("broker",&spec,peak,6).unwrap();
    assert!(book.verify_snapshot_policy("broker",&spec,peak-4096,6).is_err());
    assert!(book.verify_snapshot_policy("broker",&spec,peak,5).is_err());
    for field in ["source","directory","gate","filesystem","unaccounted_source"] {
        let mut bad=spec.clone();
        match field {
            "filesystem"=>bad[field]["filesystem_uuid"]=json!("0".repeat(32)),
            "unaccounted_source"=>bad["source_files"]["unknown"]=json!(4096),
            _=>bad[field]["identity"]["ino"]=json!(0),
        }
        assert!(book.verify_snapshot_policy("broker",&bad,peak,6).is_err(),"{field}");
    }
    drop(book);
    // M4 selects a different directory inode at the same public path. The
    // original replay pin must fail; only the authenticated target pin changes.
    fs::rename(&source,f.root.join("retained-broker")).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
    let target=id(&source);f.policy["stores"][0]["data_identity"]=target.clone();
    let book=f.book();
    assert_eq!(book.verify_snapshot_policy("broker",&spec,peak,6).unwrap_err(),"capacity_snapshot_source");
    let mut selected=spec.clone();selected["source"]["identity"]=target;
    book.verify_snapshot_policy("broker",&selected,peak,6).unwrap();drop(book);
    f.policy["stores"][0]["auxiliary_files"].as_array_mut().unwrap().pop();
    let book=f.book();
    assert_eq!(book.verify_snapshot_policy("broker",&selected,peak,6).unwrap_err(),"capacity_snapshot_unaccounted");
}

#[test]
fn original_storage_only_startup_preserves_logical_credit_and_exact_recovery() {
    let f=Fixture::new();let book=f.book();f.admitted(&book);
    let receipt=book.admission_receipt(&f.owner).unwrap();let usage=f.usage["broker"].clone();
    let inventory=book.startup_inventory("broker",32768,1).unwrap();
    assert_eq!(inventory["completion_original"],f.owner);
    assert!(book.startup_inventory("broker",65537,1).unwrap()["completion_original"].is_null());
    assert!(book.startup_inventory("broker",32768,3).unwrap()["completion_original"].is_null());
    book.check_accounted_storage(&f.owner,"broker",32768,1,&"1".repeat(64),&usage).unwrap();
    let guard=book.start_accounted_storage(&f.owner,"broker",32768,1,&"1".repeat(64),&usage).unwrap();
    f.native_write(8192).unwrap();drop(guard);
    let book=f.book();
    assert!(book.startup_inventory("broker",32768,1).unwrap()["completion_original"].is_null());
    let pending=book.pending_native_transfers("broker").unwrap();
    assert_eq!(pending[0]["transfer"]["logical"]["storage_only"],true);
    let mut proof=f.recovered();proof["floor_sha256"]=usage["floor_sha256"].clone();
    book.recover_storage_write_bound(&f.owner,"broker",Some(&"1".repeat(64)),|_|Ok(((),proof))).unwrap();
    let record=book.lookup(&f.owner).unwrap();
    assert_eq!(record["parts"][0]["consumed"],8192);
    assert_eq!(record["parts"][0]["consumed_slots"],json!({"events":0,"attempts":0,"exchanges":0}));
    assert_eq!(record["image_consumed"],0);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    assert_eq!(book.startup_inventory("broker",32768,1).unwrap()["completion_original"],f.owner);
    println!("ORIGINAL_STARTUP exact_recovery=true no_logical_event=true no_new_credit=true");
}
#[test]
fn fully_consumed_physical_reservation_settles_without_allocating_zero_bytes() {
    let f=Fixture::new();let book=f.book();f.admitted(&book);
    book.write_with_inodes(&f.owner,"broker",65536,1,||f.native_write(65536)).unwrap();
    let value=book.lookup(&f.owner).unwrap();
    assert_eq!(value["state"],"admitted");assert_eq!(value["parts"][0]["remaining"],0);
    assert_eq!(value["parts"][0]["consumed"],65536);
    assert!(book.startup_inventory("broker",4096,1).unwrap()["completion_original"].is_null());
    drop(book);assert_eq!(f.book().lookup(&f.owner).unwrap(),value);
}

#[path="completion_database_tests.rs"]
mod database_tests;

fn reusable_inode_fixture()->Fixture {
    let mut f=Fixture::new();
    f.policy["stores"][0]["inode_model"]=json!(inodes::MODEL);
    f.policy["stores"][0]["files"]=json!(["native.db","pending"]);
    f.policy["stores"][0]["limits"]["events"]=json!(2000);
    f.policy["profiles"][0]["parts"][0]["inodes"]=json!(6);
    f.policy["profiles"][0]["parts"][0]["slots"]["events"]=json!(600);
    f.usage["broker"]["limits"]=f.policy["stores"][0]["limits"].clone();
    f
}
fn replace_inode_native(f:&Fixture)->Result<()> {
    let pending=f.root.join("broker-data/pending");
    let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&pending).map_err(err)?;
    file.write_all(&[7;4096]).map_err(err)?;file.sync_all().map_err(err)?;drop(file);
    fs::rename(&pending,f.root.join("broker-data/native.db")).map_err(err)?;
    File::open(f.root.join("broker-data")).map_err(err)?.sync_all().map_err(err)
}
#[test]
fn inode_pool_reuses_peak_without_renewing_original_logical_credit() {
    let f=reusable_inode_fixture();let mut book=f.book();f.admitted(&book);
    let admission=book.admission_receipt(&f.owner).unwrap();
    let mut before=f.usage["broker"].clone();
    for n in 1..=260 {
        let mut after=before.clone();after["used"]["events"]=json!(n);
        after["floor_sha256"]=json!(format!("{n:064x}"));
        let guard=book.start_accounted_write(&f.owner,"broker",32768,2,&"a".repeat(64),&before,&after).unwrap();
        replace_inode_native(&f).unwrap();
        book=guard.finish_accounted(&after).unwrap();
        let value=book.lookup(&f.owner).unwrap();
        assert_eq!(value["parts"][0]["inode_consumed"],1);
        assert_eq!(value["parts"][0]["inode_generation"],n);
        assert_eq!(value["parts"][0]["consumed_slots"]["events"],n);
        assert_eq!(value["parts"][0]["consumed"],4096);
        assert_eq!(value["original"],f.owner);
        assert_eq!(book.admission_receipt(&f.owner).unwrap(),admission);
        assert_eq!(fs::read_dir(f.root.join("broker-reserve")).unwrap().count(),6);
        before=after;
    }
    drop(book);let book=f.book();
    let held=book.lookup(&f.owner).unwrap();
    assert_eq!(held["parts"][0]["consumed_slots"]["events"],260);
    assert_eq!(held["parts"][0]["inode_consumed"],1);
    assert_eq!(held["transfer"],Value::Null);
    println!("INODE_POOL writes=260 retained_native_inodes=1 pool_remaining=5 original_admission_unchanged=true logical_events_charged=260 native_bytes=4096");
}

#[test]
#[ignore="child-only bounded inode replenishment faults"]
fn inode_pool_child() {
    let root=PathBuf::from(std::env::var_os("CLIMAX_CAPACITY_FAULT_ROOT").unwrap());
    let job:Value=serde_json::from_slice(&fs::read(root.join("job.json")).unwrap()).unwrap();
    let f=std::mem::ManuallyDrop::new(Fixture{root,policy:job["policy"].clone(),usage:job["usage"].clone(),owner:job["owner"].clone()});
    let result=(||->Result<()>{
        let book=f.book();
        let guard=book.start_accounted_storage(&f.owner,"broker",32768,2,&"a".repeat(64),&f.usage["broker"])?;
        replace_inode_native(&f)?;
        crate::capacity_extent::edge(&f.root.join("broker-data/native.db"),"native_write.completed")?;
        guard.finish_accounted(&f.usage["broker"])?;
        Ok(())
    })();
    if let Err(e)=result {eprintln!("expected inode pool fault: {e}");std::process::exit(75);}
}
fn inode_pool_child_run(f:&Fixture,index:usize,mode:&str)->std::process::Output {
    fs::write(f.root.join("job.json"),canonical(&json!({"policy":f.policy,"usage":f.usage,"owner":f.owner})).unwrap()).unwrap();
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact","completion_capacity::tests::inode_pool_child","--ignored","--nocapture","--test-threads=1"])
        .env("CLIMAX_CAPACITY_FAULT_ROOT",&f.root).env("CLIMAX_CAPACITY_FAULT_INDEX",index.to_string())
        .env("CLIMAX_CAPACITY_FAULT_MODE",mode).output().unwrap()
}
#[test]
fn inode_pool_faults_finish_storage_or_preserve_exact_original_without_sql_replay() {
    let baseline=reusable_inode_fixture();let book=baseline.book();baseline.admitted(&book);drop(book);
    let output=inode_pool_child_run(&baseline,0,"trace");
    assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
    let count=fs::read_to_string(baseline.root.join("edges.jsonl")).unwrap().lines().count();
    assert!(count>30);let mut finished=0;let mut held=0;let mut settlement_restarts=0;
    for mode in ["kill","eio","enospc","edquot"] {
        for cut in 1..=count {
            let f=reusable_inode_fixture();let book=f.book();f.admitted(&book);
            let other=f.other();
            book.begin(&other,"fixture",&f.usage).unwrap();
            for name in ["broker","supervisor"] {book.allocate_part(&other,name).unwrap();}
            book.admit(&other,&f.usage).unwrap();
            let admission=book.admission_receipt(&f.owner).unwrap();drop(book);
            let output=inode_pool_child_run(&f,cut,mode);
            assert!(!output.status.success(),"unreached cut {cut}/{count} {mode}");
            let book=f.book();let value=book.lookup(&f.owner).unwrap();
            if value["state"]=="admitted" {
                finished+=1;
            }else if value["transfer"].get("settlement").is_some() {
                settlement_restarts+=1;
                let key=original(&f.owner).unwrap();let mut entry=book.entry(&key).unwrap();
                // Root NativeUsage performs the independent selected-floor and
                // cache check in production. This unit uses an unchanged floor.
                assert_eq!(value["transfer"]["settlement"]["actual_usage"],f.usage["broker"]);
                assert!(matches!(book.recover_storage_write_bound::<()>(&f.owner,"broker",Some(&"a".repeat(64)),|_|panic!("native SQL must not run after settlement")),Err(e) if e=="capacity_inode_settlement_required"));
                match book.resume_inode_settlement(&key,&mut entry,0) {
                    Ok(())=>finished+=1,
                    Err(_)=>{
                        held+=1;let mut fresh=f.other();fresh["operation_id"]=json!("unadmitted");assert!(book.begin(&fresh,"fixture",&f.usage).is_err());
                        assert_eq!(book.lookup(&f.owner).unwrap()["original"],f.owner);
                    },
                }
            }else{
                let mut proof=f.recovered();proof["floor_sha256"]=f.usage["broker"]["floor_sha256"].clone();
                book.recover_storage_write_bound(&f.owner,"broker",Some(&"a".repeat(64)),|_|Ok(((),proof))).unwrap();
                finished+=1;
            }
            let value=book.lookup(&f.owner).unwrap();
            assert_eq!(value["original"],f.owner);
            assert_eq!(book.admission_receipt(&f.owner).unwrap(),admission);
            assert_eq!(value["parts"][0]["consumed_slots"]["events"],0);
            assert_eq!(value["image_consumed"],0);
            assert!(value["parts"][0]["inode_consumed"].as_u64().unwrap()<=1);
            // A same-mount uncertain transfer blocks use, but cannot consume
            // another original's retained allocation or manufacture its outcome.
            let other_before=book.lookup(&other).unwrap();
            if value["state"]=="admitted" {
                book.write_with_inodes(&other,"supervisor",4096,1,||Ok(())).unwrap();
            }else{
                assert!(matches!(book.write_with_inodes(&other,"supervisor",4096,1,||Ok(())),Err(e) if e=="capacity_mount_recovery_required"));
                assert_eq!(book.lookup(&other).unwrap(),other_before);
            }
        }
    }
    assert!(finished>0 && held>0 && settlement_restarts>0);
    println!("INODE_POOL_FAULTS cases={} cuts={} completed={} safely_held={} settlement_restarts={} native_sql_replayed_after_settlement=0",4*count,count,finished,held,settlement_restarts);
}


#[test]
#[ignore="requires explicit root fixture with private /etc mount, never the host /etc"]
fn root_prepared_contract_opens_before_final_intent_publication() {
    use std::os::unix::fs::{MetadataExt,PermissionsExt,symlink};
    assert!(rustix::process::getuid().is_root() && rustix::process::geteuid().is_root());
    assert_ne!(fs::read_link("/proc/self/ns/mnt").unwrap(),fs::read_link("/proc/1/ns/mnt").unwrap());
    let sandbox=PathBuf::from(std::env::var_os("CLIMAX_ROOT_TEST_ROOT").unwrap());
    assert_eq!(sandbox.parent(),Some(Path::new("/tmp")));
    assert!(sandbox.file_name().unwrap().to_str().unwrap().starts_with("climax-migration-root-"));
    let actual=fs::metadata("/etc").unwrap();let private=fs::metadata(sandbox.join("etc")).unwrap();
    assert_eq!((actual.dev(),actual.ino()),(private.dev(),private.ino()));
    assert!(!Path::new(crate::migration::ROOT_GUARD).exists());
    fs::create_dir_all("/etc/climax").unwrap();
    let f=Fixture::new();
    fn publish(p:&Path,v:&Value)->ProtectedRootRecord {
        let raw=canonical(v).unwrap();
        let mut file=OpenOptions::new().write(true).create_new(true).mode(0o444).open(p).unwrap();
        file.write_all(&raw).unwrap();file.sync_all().unwrap();drop(file);
        ProtectedRootRecord::open_owned(p,&raw_digest(&raw),0,v["schema"].as_str().unwrap()).unwrap()
    }
    let old=publish(&f.root.join("old-book.json"),&f.policy);
    let tx="prepared-absence";let intent=PathBuf::from(format!("/etc/climax/broker-migration-{tx}.json"));
    let guard=json!({"schema":crate::migration::GUARD_SCHEMA,"transaction_id":tx,"state":f.root,
        "intent":intent,"installer_lease":{}});
    let guard_record=publish(Path::new(crate::migration::ROOT_GUARD),&guard);
    let transition=json!({"schema":"climax.completion-contract-transition/1","kind":"prepare_migration",
        "transaction_id":tx,"intent_path":intent,"contract_sha256":raw_digest(&canonical(&f.policy).unwrap()),"bridge":null});
    let transition_record=publish(&f.root.join("contract-prepare.json"),&transition);
    let mut next=f.policy.clone();next["predecessor"]=json!({"policy":old.reference(),"transition":transition_record.reference()});
    let prepared=publish(&f.root.join("book-prepare.json"),&next);
    assert!(!intent.exists());
    // Exact old behavior: fs::canonicalize on the future final intent fails.
    assert!(path(&transition["intent_path"]).is_err());
    let opened=Book::open(&f.root.join("book-prepare.json"),prepared.reference()["sha256"].as_str().unwrap()).unwrap();
    opened.check().unwrap();drop(opened);
    assert!(!intent.exists());
    let mut selected=transition.clone();selected["kind"]=json!("select_migration");
    assert!(contract_migration::transition_intent_path(&selected).is_err());
    for wrong in ["/etc/climax/../climax/broker-migration-prepared-absence.json",
        "/etc/climax/broker-migration-another.json","/tmp/arbitrary.json"] {
        let mut bad=transition.clone();bad["intent_path"]=json!(wrong);
        assert!(contract_migration::transition_intent_path(&bad).is_err());
    }
    let mut bad=transition.clone();bad["transaction_id"]=json!("../invalid");
    assert!(contract_migration::transition_intent_path(&bad).is_err());
    symlink(f.root.join("missing"),&intent).unwrap();
    assert!(contract_migration::transition_intent_path(&transition).is_err());fs::remove_file(&intent).unwrap();
    fs::remove_dir("/etc/climax").unwrap();
    assert!(contract_migration::transition_intent_path(&transition).is_err());
    fs::create_dir("/etc/climax").unwrap();
    let final_record=publish(&intent,&json!({"schema":crate::migration::INTENT,"transaction_id":tx}));
    assert!(contract_migration::transition_intent_path(&transition).is_ok());
    assert!(contract_migration::transition_intent_path(&selected).is_ok());
    fs::set_permissions(&intent,fs::Permissions::from_mode(0o644)).unwrap();
    assert!(contract_migration::transition_intent_path(&transition).is_err());
    drop(final_record);fs::remove_file(&intent).unwrap();
    // A changed root guard must still invalidate an otherwise valid prepare.
    drop(guard_record);fs::remove_file(crate::migration::ROOT_GUARD).unwrap();
    let mut foreign=guard.clone();foreign["transaction_id"]=json!("wrong-original");
    let foreign_record=publish(Path::new(crate::migration::ROOT_GUARD),&foreign);
    assert!(Book::open(&f.root.join("book-prepare.json"),prepared.reference()["sha256"].as_str().unwrap()).is_err());
    drop(foreign_record);fs::remove_file(crate::migration::ROOT_GUARD).unwrap();
}

#[test]
fn directory_only_inspection_allocation_uses_pinned_directory_group() {
    // Production state directories use the host's primary group, while native
    // broker files use the separate service group. The rule must stay exact.
    let mut store=json!({"name":"inspection","directory_only":true,"files":[],
        "identity":{"dev":2050,"ino":10,"uid":0,"gid":0,"mode":0o40700},
        "data_identity":{"dev":2050,"ino":20,"uid":1000,"gid":1000,"mode":0o40700},
        "allocation_owner":{"uid":1000,"gid":990}});
    assert_eq!(allocation_owner(&store).unwrap_err(),"capacity_allocation_owner");
    store["allocation_owner"]=json!({"uid":1000,"gid":1000});
    assert_eq!(allocation_owner(&store).unwrap(),(1000,1000));
    store["allocation_owner"]["uid"]=json!(1001);
    assert_eq!(allocation_owner(&store).unwrap_err(),"capacity_allocation_owner");
    store["allocation_owner"]["uid"]=json!(1000);
    store["identity"]["uid"]=json!(1000);
    assert_eq!(allocation_owner(&store).unwrap_err(),"capacity_allocation_owner");
}

#[test]
fn owner_occupancy_counts_retired_originals_after_release_and_reopen() {
    let f = Fixture::new();
    let book = f.book();
    let counts = |occupied, retired| json!({"owner_limit":128, "occupied_owner_slots":occupied,
        "available_owner_slots":128 - occupied, "retired_owner_slots":retired});
    assert_eq!(book.owner_occupancy().unwrap(), counts(0, 0));
    f.admitted(&book);
    let receipt = book.admission_receipt(&f.owner).unwrap();
    let other = f.other();
    book.begin(&other, "fixture", &f.usage).unwrap();
    assert_eq!(book.owner_occupancy().unwrap(), counts(2, 0));
    book.retire(&f.owner, || Ok(f.settled())).unwrap();
    assert_eq!(book.owner_occupancy().unwrap(), counts(2, 1));
    for store in ["broker", "supervisor"] {
        book.release_retired_part(&f.owner, store).unwrap();
        let extent = f.root.join(format!("{store}-reserve")).join(format!("{}.extent", original(&f.owner).unwrap()));
        assert_eq!(fs::metadata(extent).unwrap().blocks(), 0);
    }
    let snapshot = || {
        let mut result = std::collections::BTreeMap::new();
        for dir in ["ledger","broker-reserve","supervisor-reserve","broker-data","supervisor-data"] {
            for entry in fs::read_dir(f.root.join(dir)).unwrap() {
                let path = entry.unwrap().path();
                let file = fs::metadata(&path).unwrap();
                result.insert(path.clone(), (file.ino(), file.blocks(), file.modified().unwrap(), fs::read(path).unwrap()));
            }
        }
        result
    };
    let before = snapshot();
    drop(book);
    let reopened = f.book();
    assert_eq!(reopened.owner_occupancy().unwrap(), counts(2, 1));
    assert_eq!(reopened.admission_receipt(&f.owner).unwrap(), receipt);
    assert_eq!(snapshot(), before);
}

#[test]
fn completed_original_reclaims_its_slot_and_resumes_partial_extent_removal() {
    let mut f = Fixture::new();
    f.policy["max_owners"] = json!(2);
    let book = f.book();
    let active = f.other();
    book.begin(&active,"fixture",&f.usage).unwrap();
    for store in ["broker","supervisor"] { book.allocate_part(&active,store).unwrap(); }
    book.admit(&active,&f.usage).unwrap();
    let protected = book.lookup(&active).unwrap();
    f.admitted(&book);
    let proof = f.settled();
    let mut unsafe_proof = proof.clone();
    unsafe_proof["cleanup_complete"] = json!(false);
    assert!(book.reclaim_completed(&f.owner,&unsafe_proof).is_err());
    book.retire(&f.owner,||Ok(proof.clone())).unwrap();
    book.release_retired_part(&f.owner,"broker").unwrap();
    book.release_retired_part(&f.owner,"supervisor").unwrap();
    let key=original(&f.owner).unwrap();
    fs::remove_file(f.root.join(format!("broker-reserve/{key}.extent"))).unwrap();
    drop(book);
    let book=f.book();
    book.reclaim_completed(&f.owner,&proof).unwrap();
    book.reclaim_completed(&f.owner,&proof).unwrap();
    assert_eq!(book.owner_occupancy().unwrap()["available_owner_slots"],1);
    assert!(book.lookup(&f.owner).is_err());
    assert_eq!(book.lookup(&active).unwrap(),protected);
    for index in 0..4 {
        let mut next=f.owner.clone();
        next["operation_id"]=json!(format!("fresh-{index}"));
        book.begin(&next,"fixture",&f.usage).unwrap();
        for store in ["broker","supervisor"] { book.allocate_part(&next,store).unwrap(); }
        book.admit(&next,&f.usage).unwrap();
        let mut proof=f.settled();
        proof["original"]=next.clone();
        book.reclaim_completed(&next,&proof).unwrap();
    }
    assert_eq!(book.lookup(&active).unwrap(),protected);
    assert_eq!(book.owner_occupancy().unwrap()["occupied_owner_slots"],1);
}

#[test]
fn bounded_execution_charges_current_occupancy_only_for_authenticated_maintenance() {
    let fixture=Fixture::new();
    let mut store=fixture.policy["stores"][0].clone();
    let mut before=fixture.usage["broker"].clone();
    before["used"]=json!({"events":8,"attempts":5,"exchanges":4});
    let mut after=before.clone();
    after["floor_sha256"]=json!("a".repeat(64));
    after["used"]=json!({"events":2,"attempts":1,"exchanges":1});
    assert_eq!(logical_charge(&before,&after,&store,true).unwrap_err(),"capacity_native_usage_regressed");
    store["bounded_execution"]=json!(true);
    assert_eq!(logical_charge(&before,&after,&store,true).unwrap(),
        json!({"events":0,"attempts":0,"exchanges":0}));
    assert_eq!(logical_charge(&before,&after,&store,false).unwrap_err(),"capacity_native_usage_regressed");
}

#[test]
fn owner_occupancy_refuses_unknown_damaged_and_missing_originals() {
    let f = Fixture::new();
    let book = f.book();
    f.admitted(&book);
    let unknown = book.ledger.join("unknown");
    fs::write(&unknown, b"unknown").unwrap();
    assert_eq!(book.owner_occupancy().unwrap_err(), "capacity_unknown_ledger");
    fs::remove_file(unknown).unwrap();
    let entry = book.ledger.join(format!("{}.entry", original(&f.owner).unwrap()));
    let saved = f.root.join("held-entry");
    fs::rename(&entry, &saved).unwrap();
    // A ledger-only count would now falsely report an empty Book.
    assert!(book.owner_occupancy().is_err());
    fs::rename(saved, &entry).unwrap();
    book.retire(&f.owner, || Ok(f.settled())).unwrap();
    let mut journal = book.entry(&original(&f.owner).unwrap()).unwrap();
    let mut changed = journal.value().unwrap().clone();
    changed["retirement"]["original"] = f.other();
    journal.publish(changed).unwrap();
    assert_eq!(book.owner_occupancy().unwrap_err(), "capacity_retirement_incomplete");
    fs::write(entry, b"broken").unwrap();
    assert!(book.owner_occupancy().is_err());
}

#[test]
#[ignore = "explicit disposable 4096-owner fixture requires over 512 MiB"]
fn owner_occupancy_full_book_refuses_fresh_admission_and_retains_original() {
    let mut f = Fixture::new();
    f.policy["max_owners"] = json!(4096);
    let limits = json!({"events":100000,"attempts":100000,"exchanges":100000});
    for store in f.policy["stores"].as_array_mut().unwrap() {
        store["limits"] = limits.clone();
        f.usage[store["name"].as_str().unwrap()]["limits"] = limits.clone();
    }
    // Bound physical cost. All journals and their allocated extents are real.
    // Seed the numerical boundary directly to avoid 4096 quadratic admissions.
    let parts = f.policy["profiles"][0]["parts"].as_array_mut().unwrap();
    parts.retain(|p| p["store"] == "broker");
    parts[0]["bytes"] = json!(4096);
    parts[0]["inodes"] = json!(0);
    let book = f.book();
    book.begin(&f.owner, "fixture", &f.usage).unwrap();
    book.allocate_part(&f.owner, "broker").unwrap();
    let first = book.admit(&f.owner, &f.usage).unwrap();
    let receipt = book.admission_receipt(&f.owner).unwrap();
    let uid = book.uid().unwrap();
    for index in 1..4096 {
        let mut entry = first.clone();
        entry["original"]["operation_id"] = json!(format!("occupied-{index}"));
        let key = original(&entry["original"]).unwrap();
        entry["key"] = json!(key);
        let part = &mut entry["parts"][0];
        let extent = Extent::create_empty(&book.extent_path(&key, part).unwrap(), uid).unwrap();
        extent.reserve(4096).unwrap();
        part["identity"] = extent.identity();
        Journal::create_atomic(&book.ledger.join(format!("{key}.entry")), uid, entry).unwrap();
    }
    drop(book);
    let book = f.book();
    let occupancy = book.owner_occupancy().unwrap();
    assert_eq!(occupancy, json!({"owner_limit":4096,"occupied_owner_slots":4096,
        "available_owner_slots":0,"retired_owner_slots":0}));
    assert_eq!(book.begin(&f.other(), "fixture", &f.usage).unwrap_err(), "capacity_owner_limit");
    assert_eq!(book.lookup(&f.owner).unwrap(), first);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(), receipt);
    println!("Full native Book {occupancy}; capacity_owner_limit; original receipt unchanged");
}
