//! Small synthetic header fixtures exercise the root accountant without opening
//! SQL as root. The supervisor runtime fixture separately uses real native SQL.
use super::*;
use std::os::unix::fs::{FileExt,PermissionsExt};
fn header(path:&Path,pages:u32) {
    let exists=path.exists();
    let f=OpenOptions::new().write(true).create(!exists).mode(0o600).open(path).unwrap();
    f.set_len(pages as u64*4096).unwrap();
    let mut h=[0;100];h[..16].copy_from_slice(b"SQLite format 3\0");h[16..18].copy_from_slice(&[16,0]);
    h[24..28].copy_from_slice(&1u32.to_be_bytes());h[28..32].copy_from_slice(&pages.to_be_bytes());
    h[92..96].copy_from_slice(&1u32.to_be_bytes());f.write_all_at(&h,0).unwrap();f.sync_all().unwrap();
}
fn database_fixture()->Fixture {
    let mut f=Fixture::new();let path=f.root.join("broker-data/broker.sqlite3");header(&path,2);
    f.policy["stores"][0]["files"]=json!(["broker.sqlite3","broker.sqlite3-wal"]);
    f.policy["stores"][0]["database"]=json!({"file":"broker.sqlite3","identity":Identity::of(&path.metadata().unwrap()).value(),
        "page_size":4096,"max_bytes":9*4096,"write_bytes":8192});
    f.policy["profiles"][0]["parts"][0]["database_growth_bytes"]=json!(16384);
    f
}
#[test]
fn bounded_native_maintenance_funds_indivisible_checkpoint_only() {
    for (name, route) in [("supervisor", "ordinary"), ("admin", "admin")] {
        let mut store = json!({"name":name,"bounded_execution":true,
            "database":{"write_bytes":2*1024*1024}});
        let reserve = json!({"database_growth_bytes":26*1024*1024});
        let maintenance = json!({"route":"maintenance"});
        let operation = json!({"route":route});
        assert_eq!(database::write_window_bytes(&store, &reserve, &maintenance).unwrap(), 26*1024*1024);
        assert_eq!(database::write_window_bytes(&store, &reserve, &operation).unwrap(), 2*1024*1024);
        store["bounded_execution"] = json!(false);
        assert_eq!(database::write_window_bytes(&store, &reserve, &maintenance).unwrap(), 2*1024*1024);
    }
}

#[test]
fn capacity_database_room_is_exclusive_and_retirement_does_not_erase_history() {
    let f=database_fixture();let book=f.book();f.admitted(&book);
    let receipt=book.admission_receipt(&f.owner).unwrap();
    assert_eq!(book.begin(&f.other(),"fixture",&f.usage).unwrap_err(),"capacity_database_headroom");
    let write=book.start_write(&f.owner,"broker",32768,0,None).unwrap();
    assert_eq!(write.database_limit().unwrap(),Some(16384));
    header(&f.root.join("broker-data/broker.sqlite3"),3);
    let book=write.finish().unwrap();
    let record=book.lookup(&f.owner).unwrap();
    assert_eq!(record["parts"][0]["database_consumed"],4096);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    assert_eq!(book.begin(&f.other(),"fixture",&f.usage).unwrap_err(),"capacity_database_headroom");
    book.retire(&f.owner,||Ok(f.settled())).unwrap();
    for name in ["broker","supervisor"] {book.release_retired_part(&f.owner,name).unwrap();}
    assert_eq!(f.root.join("broker-data/broker.sqlite3").metadata().unwrap().len(),12288);
    book.begin(&f.other(),"fixture",&f.usage).unwrap();
}
#[test]
fn capacity_database_interruption_retains_original_page_obligation() {
    let f=database_fixture();let book=f.book();f.admitted(&book);
    let admission=book.admission_receipt(&f.owner).unwrap();
    let write=book.start_write(&f.owner,"broker",32768,0,None).unwrap();
    header(&f.root.join("broker-data/broker.sqlite3"),3);drop(write);
    let book=f.book();
    assert!(book.begin(&f.other(),"fixture",&f.usage).is_err());
    assert!(book.reconcile_write(&f.owner,|_|Err("fixture_unverified_floor".into())).is_err());
    let record=book.reconcile_write(&f.owner,|_|Ok(f.recovered())).unwrap();
    assert_eq!(record["parts"][0]["database_consumed"],4096);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),admission);
    // Shrinking the database cannot replenish the original growth budget.
    let write=book.start_write(&f.owner,"broker",32768,0,None).unwrap();
    header(&f.root.join("broker-data/broker.sqlite3"),2);
    let book=write.finish().unwrap();
    assert_eq!(book.lookup(&f.owner).unwrap()["parts"][0]["database_consumed"],4096);
}
#[test]
fn capacity_database_uncheckpointed_or_replaced_file_cannot_admit() {
    let f=database_fixture();let book=f.book();
    let wal=f.root.join("broker-data/broker.sqlite3-wal");
    fs::write(&wal,b"unacknowledged WAL").unwrap();
    fs::set_permissions(&wal,fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(book.begin(&f.owner,"fixture",&f.usage).unwrap_err(),"capacity_database_checkpoint_required");
    fs::remove_file(wal).unwrap();
    let source=f.root.join("broker-data/broker.sqlite3");
    fs::rename(&source,f.root.join("retained-original.db")).unwrap();header(&source,2);
    assert_eq!(book.begin(&f.owner,"fixture",&f.usage).unwrap_err(),"capacity_database_identity");
}
#[test]
fn capacity_database_oversized_native_write_holds_uncertainty() {
    let f=database_fixture();let book=f.book();f.admitted(&book);
    let write=book.start_write(&f.owner,"broker",32768,0,None).unwrap();
    assert_eq!(write.database_limit().unwrap(),Some(16384));
    header(&f.root.join("broker-data/broker.sqlite3"),5);
    assert!(matches!(write.finish(),Err(e) if e=="capacity_database_write_exceeded"));
    let book=f.book();
    assert_eq!(book.lookup(&f.owner).unwrap()["state"],"consuming");
    assert!(book.begin(&f.other(),"fixture",&f.usage).is_err());
    assert!(book.reconcile_write(&f.owner,|_|Ok(f.recovered())).is_err());
}
#[test]
fn capacity_database_new_grant_keeps_completion_page_minimum() {
    let mut f=database_fixture();
    f.policy["profiles"][0]["parts"][0]["slots"]["events"]=json!(4);
    f.policy["profiles"][0]["parts"][1]["slots"]["events"]=json!(4);
    f.policy["profiles"][0]["completion_minimum"]=json!({"image_growth_bytes":0,"parts":[
        {"store":"broker","bytes":8192,"inodes":1,"database_growth_bytes":8192,"slots":{"events":1,"attempts":0,"exchanges":0}},
        {"store":"supervisor","bytes":4096,"inodes":1,"slots":{"events":1,"attempts":0,"exchanges":0}}]});
    let book=f.book();f.admitted(&book);
    let before=&f.usage["broker"];let mut after=before.clone();
    after["used"]["events"]=json!(1);after["floor_sha256"]=json!("1".repeat(64));
    book.check_grant_remaining(&f.owner,"broker",32768,0,before,&after).unwrap();
    let write=book.start_accounted_write(&f.owner,"broker",32768,0,&"8".repeat(64),before,&after).unwrap();
    header(&f.root.join("broker-data/broker.sqlite3"),3);
    let book=write.finish_accounted(&after).unwrap();
    let mut next=after.clone();next["used"]["events"]=json!(2);next["floor_sha256"]=json!("2".repeat(64));
    assert_eq!(book.check_grant_remaining(&f.owner,"broker",32768,0,&after,&next).unwrap_err(),
        "capacity_grant_completion_minimum");
    book.check_accounted_write(&f.owner,"broker",32768,0,&"9".repeat(64),&after,&next).unwrap();
}

#[test]
fn capacity_database_preserves_exact_legacy_broker_mode_inside_private_root() {
    let mut f=database_fixture();
    let p=f.root.join("broker-data/broker.sqlite3");
    fs::set_permissions(&p,fs::Permissions::from_mode(0o644)).unwrap();
    f.policy["stores"][0]["database"]["identity"]=Identity::of(&p.metadata().unwrap()).value();
    let book=f.book();f.admitted(&book);
    assert_eq!(p.metadata().unwrap().mode()&0o7777,0o644);
    fs::set_permissions(&p,fs::Permissions::from_mode(0o664)).unwrap();
    assert!(book.check_accounted_storage(&f.owner,"broker",32768,0,&"9".repeat(64),&f.usage["broker"]).is_err());
}

fn checkpoint_pool_fixture()->Fixture {
    let mut f=database_fixture();let p=f.root.join("broker-data/broker.sqlite3");
    header(&p,(CHECKPOINT_POOL_MIN_BYTES/4096) as u32);
    let file=OpenOptions::new().write(true).open(&p).unwrap();
    file.write_all_at(&3u32.to_be_bytes(),60).unwrap();
    file.write_all_at(&1129073972u32.to_be_bytes(),68).unwrap();file.sync_all().unwrap();
    let format=f.root.join("broker-data/FORMAT");fs::write(&format,b"climax.broker-store/2\n").unwrap();
    fs::set_permissions(format,fs::Permissions::from_mode(0o600)).unwrap();
    f.policy["stores"][0]["files"]=json!(["FORMAT","broker.sqlite3","broker.sqlite3-wal"]);
    f.policy["stores"][0]["image_limit_bytes"]=json!(16*1024*1024);f.usage["broker"]["head_bytes"]=json!(1024);
    let q=&mut f.policy["stores"][0]["database"];
    q["max_bytes"]=json!(64*1024*1024);q["write_bytes"]=json!(0);q["allocation_model"]=json!(CHECKPOINT_POOL_MODEL);
    f.policy["profiles"][0]["parts"][0]["database_growth_bytes"]=json!(0);f
}
#[test]
fn capacity_database_checkpoint_pool_requires_real_allocation_and_keeps_fixed_sql_cap() {
    let f=checkpoint_pool_fixture();let book=f.book();
    assert_eq!(book.begin(&f.owner,"fixture",&f.usage).unwrap_err(),"capacity_checkpoint_pool_required");
    let p=f.root.join("broker-data/broker.sqlite3");let file=OpenOptions::new().write(true).open(&p).unwrap();
    rustix::fs::fallocate(&file,rustix::fs::FallocateFlags::empty(),0,CHECKPOINT_POOL_MIN_BYTES).unwrap();file.sync_all().unwrap();
    f.admitted(&book);
    let other=f.other();book.begin(&other,"fixture",&f.usage).unwrap();
    for name in ["broker","supervisor"] {book.allocate_part(&other,name).unwrap();}
    book.admit(&other,&f.usage).unwrap();
    let receipt=book.admission_receipt(&f.owner).unwrap();
    let write=book.start_write(&f.owner,"broker",32768,0,None).unwrap();
    assert_eq!(write.database_limit().unwrap(),Some(CHECKPOINT_POOL_MIN_BYTES));
    let book=write.finish().unwrap();
    assert_eq!(book.lookup(&f.owner).unwrap()["parts"][0]["database_consumed"],0);
    assert_eq!(book.admission_receipt(&f.owner).unwrap(),receipt);
    assert_eq!(p.metadata().unwrap().len(),CHECKPOINT_POOL_MIN_BYTES);
    fs::write(f.root.join("broker-data/FORMAT"),b"climax.broker-store/1\n").unwrap();
    assert!(book.check_accounted_storage(&f.owner,"broker",32768,0,&"9".repeat(64),&f.usage["broker"]).is_err());
    assert_eq!(book.lookup(&f.owner).unwrap()["state"],"admitted");
    println!("CHECKPOINT_POOL_ACCOUNTING synthetic_header=true funded_bytes={} original_credit_unchanged=true native_sql=false",
        CHECKPOINT_POOL_MIN_BYTES);
}
#[test]
fn capacity_database_checkpoint_pool_refuses_append_only_or_growth_credit() {
    let mut f=checkpoint_pool_fixture();
    f.policy["profiles"][0]["parts"][0]["database_growth_bytes"]=json!(4096);
    assert!(Book::open_value(f.policy.clone(),None).is_err());
    f.policy["profiles"][0]["parts"][0]["database_growth_bytes"]=json!(0);
    f.policy["stores"][0]["database"]["allocation_model"]=json!("unqualified-pool");
    assert!(Book::open_value(f.policy.clone(),None).is_err());
    f.policy["stores"][0]["database"]["allocation_model"]=json!(CHECKPOINT_POOL_MODEL);
    f.policy["stores"][0]["name"]=json!("supervisor");
    assert!(Book::open_value(f.policy.clone(),None).is_err());
}
#[test]
fn capacity_database_large_legacy_ceiling_requires_explicit_broker_qualification() {
    let mut f=database_fixture();
    let store=&mut f.policy["stores"][0];
    store["files"].as_array_mut().unwrap().push(json!("FORMAT"));
    store["database"]["max_bytes"]=json!(512*1024*1024);
    assert!(database::layout(store).is_err(),"ordinary broker ceiling remains 64 MiB");
    store["database"]["allocation_model"]=json!(LEGACY_DATABASE_MODEL);
    database::layout(store).unwrap();
    database::bound(&f.policy["profiles"][0]["parts"][0],&f.policy["stores"][0]).unwrap();
    assert!(Book::open_value(f.policy.clone(),None).is_err(),"root legacy qualification is mandatory");
    let store=&mut f.policy["stores"][0];
    store["database"]["write_bytes"]=json!(0);
    assert!(database::layout(store).is_err(),"legacy history still consumes positive original append credit");
    store["database"]["write_bytes"]=json!(4096);
    store["database"]["max_bytes"]=json!(SQLITE_MAX_DATABASE_BYTES+4096);
    assert!(database::layout(store).is_err());
    store["database"]["max_bytes"]=json!(512*1024*1024);
    store["name"]=json!("supervisor");
    assert!(database::layout(store).is_err(),"supervisor cap cannot be raised through legacy mode");
}

#[test]
fn migrated_inherited_credit_keeps_original_ceiling_without_expanding_pool() {
    let mut f=database_fixture();
    f.policy["stores"][0]["files"]=json!(["FORMAT","broker.sqlite3","broker.sqlite3-wal"]);
    f.policy["stores"][0]["database"]["allocation_model"]=json!(LEGACY_DATABASE_MODEL);
    f.policy["stores"][0]["database"]["max_bytes"]=json!(100663296);
    f.policy["profiles"][0]["parts"][0]["bytes"]=json!(781688832);
    f.policy["profiles"][0]["parts"][0]["database_growth_bytes"]=json!(76529664);
    let profile=f.policy["profiles"][0].clone();
    let mut selected=f.policy["stores"].as_array().unwrap().clone();
    selected[0]["database"]["allocation_model"]=json!(MIGRATED_CHECKPOINT_POOL_MODEL);
    selected[0]["database"]["max_bytes"]=json!(67108864);
    selected[0]["database"]["write_bytes"]=json!(0);
    // Exact pre-fix refusal with the actual production credit and pool cap.
    assert_eq!(database::bound(&profile["parts"][0],&selected[0]).unwrap_err(),"capacity_database_bound");
    let view=database::inherited_validation_stores(&profile,&selected,&f.policy).unwrap();
    database::bound(&profile["parts"][0],&view[0]).unwrap();
    assert_eq!(view[0]["database"]["max_bytes"],100663296);
    assert_eq!(selected[0]["database"]["max_bytes"],67108864);
    assert_eq!(selected[0]["database"]["write_bytes"],0);
    assert_eq!(view[1],selected[1]);
    let mut too_large=profile["parts"][0].clone();too_large["database_growth_bytes"]=json!(100667392);
    assert_eq!(database::bound(&too_large,&view[0]).unwrap_err(),"capacity_database_bound");
    let mut changed=profile.clone();changed["parts"][0]["database_growth_bytes"]=json!(76533760);
    assert_eq!(database::inherited_validation_stores(&changed,&selected,&f.policy).unwrap_err(),"capacity_original_profile_changed");
    let mut fresh=profile.clone();fresh["name"]=json!("new-profile");
    let fresh_view=database::inherited_validation_stores(&fresh,&selected,&f.policy).unwrap();
    assert_eq!(database::bound(&fresh["parts"][0],&fresh_view[0]).unwrap_err(),"capacity_database_bound");
    let mut lower=f.policy.clone();lower["stores"][0]["database"]["max_bytes"]=json!(67108864);
    let lower_view=database::inherited_validation_stores(&profile,&selected,&lower).unwrap();
    assert_eq!(database::bound(&profile["parts"][0],&lower_view[0]).unwrap_err(),"capacity_database_bound");
    let mut unqualified=f.policy.clone();unqualified["stores"][0]["database"]["allocation_model"]=json!(CHECKPOINT_POOL_MODEL);
    assert_eq!(database::inherited_validation_stores(&profile,&selected,&unqualified).unwrap_err(),"capacity_legacy_database_qualification");
    // Full Book still rejects migrated storage with no authenticated bridge.
    let mut missing=f.policy.clone();missing["stores"]=json!(selected);
    assert!(matches!(Book::open_value(missing,None),Err(e) if e=="capacity_migration_bridge_required"));
}

#[test]
fn migrated_inherited_completion_minimum_uses_same_closed_credit_view() {
    let mut f=database_fixture();
    f.policy["stores"][0]["files"]=json!(["FORMAT","broker.sqlite3"]);
    f.policy["stores"][0]["database"]["allocation_model"]=json!(LEGACY_DATABASE_MODEL);
    f.policy["stores"][0]["database"]["max_bytes"]=json!(100663296);
    f.policy["profiles"][0]["parts"][0]["bytes"]=json!(781688832);
    f.policy["profiles"][0]["parts"][0]["database_growth_bytes"]=json!(76529664);
    let mut profile=f.policy["profiles"][0].clone();
    profile["completion_minimum"]=json!({"image_growth_bytes":0,"parts":profile["parts"].clone()});
    f.policy["profiles"][0]=profile.clone();
    let mut selected=f.policy["stores"].as_array().unwrap().clone();
    selected[0]["database"]["allocation_model"]=json!(MIGRATED_CHECKPOINT_POOL_MODEL);
    selected[0]["database"]["max_bytes"]=json!(67108864);selected[0]["database"]["write_bytes"]=json!(0);
    assert_eq!(grants::validate_minimum(&profile,&selected).unwrap_err(),"capacity_database_bound");
    let view=database::inherited_validation_stores(&profile,&selected,&f.policy).unwrap();
    grants::validate_minimum(&profile,&view).unwrap();
    let mut changed=profile.clone();changed["completion_minimum"]["parts"][0]["database_growth_bytes"]=json!(76533760);
    assert_eq!(database::inherited_validation_stores(&changed,&selected,&f.policy).unwrap_err(),"capacity_original_profile_changed");
}

#[test]
#[ignore="requires separately approved read-only selected Book diagnostic; no allocation or reconciliation"]
fn root_selected_book_inherited_credit_readonly_diagnostic() {
    assert!(rustix::process::getuid().is_root() && rustix::process::geteuid().is_root());
    assert_eq!(std::env::var("CLIMAX_BOOK_READONLY_DIAGNOSTIC").unwrap(),"approved-status-only");
    let path=PathBuf::from(std::env::var_os("CLIMAX_BOOK_DIAGNOSTIC_PATH").unwrap());
    assert_eq!(path.parent(),Some(Path::new("/etc/climax")));
    let name=path.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("broker-migration-update-") && name.ends_with(".book-select.json"));
    let digest=std::env::var("CLIMAX_BOOK_DIAGNOSTIC_SHA256").unwrap();
    let before=fs::read(&path).unwrap();assert_eq!(raw_digest(&before),digest);
    let stamp=Identity::of(&fs::symlink_metadata(&path).unwrap());
    let book=Book::open(&path,&digest).unwrap();
    book.inheritance.selected().unwrap();book.check().unwrap();
    let store=book.store(&json!("broker")).unwrap();
    assert_eq!(store["database"]["allocation_model"],MIGRATED_CHECKPOINT_POOL_MODEL);
    assert_eq!(store["database"]["max_bytes"],67108864);assert_eq!(store["database"]["write_bytes"],0);
    assert!(book.policy["profiles"].as_array().unwrap().iter().any(|p|p["parts"].as_array().unwrap().iter().any(|p|
        p["store"]=="broker" && p["database_growth_bytes"].as_u64().is_some_and(|n|n>67108864))));
    drop(book);
    assert_eq!(fs::read(&path).unwrap(),before);
    assert_eq!(Identity::of(&fs::symlink_metadata(&path).unwrap()),stamp);
    println!("SELECTED_BOOK_OPEN_OK physical_max_bytes=67108864 write_bytes=0 no_allocation_or_reconciliation=true");
}

fn maintenance_database()->(Fixture,Value) {
    let mut f=database_fixture();
    let mut profile=f.policy["profiles"][0].clone();
    profile["name"]=json!("maintenance");profile["route"]=json!("maintenance");
    profile["parts"]=json!([profile["parts"][0]]);
    profile["parts"][0]["database_growth_bytes"]=json!(8192);
    profile["parts"][0]["slots"]=json!({"events":2,"attempts":0,"exchanges":0});
    f.policy["profiles"].as_array_mut().unwrap().push(profile);
    let mut owner=f.other();owner["route"]=json!("maintenance");
    (f,owner)
}

#[test]
fn maintenance_database_churn_rebuys_blocks_but_charges_retained_pages() {
    let (f,owner)=maintenance_database();let mut book=f.book();
    f.admitted(&book);admit_maintenance(&f,&book,&owner);
    let prior=book.lookup(&f.owner).unwrap();
    let receipt=book.admission_receipt(&owner).unwrap();
    let path=f.root.join("broker-data/broker.sqlite3");
    let usage=&f.usage["broker"];
    for _ in 0..20 {
        for pages in [3,2] {
            let write=book.start_accounted_write(&owner,"broker",65536,1,&"4".repeat(64),usage,usage).unwrap();
            header(&path,pages);
            if pages==3 {
                let file=OpenOptions::new().write(true).open(&path).unwrap();
                file.write_all_at(&[1;4096],8192).unwrap();file.sync_all().unwrap();
            }
            book=write.finish_accounted(usage).unwrap();
            let row=book.lookup(&owner).unwrap();let part=&row["parts"][0];
            assert_eq!(part["database_consumed"],4096);
            assert_eq!(part["remaining"],65536);
            book.part_extent(&original(&owner).unwrap(),part).unwrap().verify(65536).unwrap();
        }
        book.rearm_maintenance(&owner,"broker",usage).unwrap();
        drop(book);book=f.book();
        assert_eq!(book.admission_receipt(&owner).unwrap(),receipt);
        assert_eq!(book.lookup(&f.owner).unwrap(),prior);
    }
}

fn interrupted_growth()->(Fixture,Value,Value) {
    let (f,owner)=maintenance_database();let book=f.book();
    f.admitted(&book);admit_maintenance(&f,&book,&owner);
    let prior=book.lookup(&f.owner).unwrap();
    let usage=&f.usage["broker"];
    let write=book.start_accounted_write(&owner,"broker",65536,1,&"5".repeat(64),usage,usage).unwrap();
    let path=f.root.join("broker-data/broker.sqlite3");
    header(&path,3);
    let file=OpenOptions::new().write(true).open(&path).unwrap();
    file.write_all_at(&[1;4096],8192).unwrap();file.sync_all().unwrap();drop(file);
    drop(write);
    (f,owner,prior)
}

pub(super) fn recover_refill(book:&Book,owner:&Value,usage:&Value)->Result<()> {
    book.recover_storage_write_bound(owner,"broker",Some(&"5".repeat(64)),|_|{
        Ok(((),json!({"original":owner,"floor_sha256":usage["floor_sha256"],
            "receipt_sha256":"a".repeat(64),"outcome":"pending"})))
    })
}

#[test]
fn maintenance_database_refill_preserves_preexisting_margin_and_original() {
    let (f,owner,prior)=interrupted_growth();
    let mut book=f.book();
    // Simulate space taken by another allocator after the transfer began.
    book.policy["stores"][0]["protected"]["bytes"]=json!(i64::MAX);
    recover_refill(&book,&owner,&f.usage["broker"]).unwrap();
    drop(book);let book=f.book();let row=book.lookup(&owner).unwrap();
    assert_eq!(row["state"],"admitted");
    assert_eq!(row["parts"][0]["remaining"],61440);
    assert_eq!(row["parts"][0]["database_consumed"],4096);
    assert_eq!(book.lookup(&f.owner).unwrap(),prior);
}

#[test]
fn maintenance_database_kill_after_replenishment_resumes_original_once() {
    use std::os::unix::process::ExitStatusExt;
    let run=|index,mode| {
        let (f,owner,prior)=interrupted_growth();
        let child=std::mem::ManuallyDrop::new(Fixture{root:f.root.clone(),policy:f.policy.clone(),
            usage:f.usage.clone(),owner:owner.clone()});
        let result=capacity_child_job(&child,index,mode,true,true);
        (f,owner,prior,result)
    };
    let (baseline,_,_,trace)=run(0,"trace");
    assert!(trace.status.success(),"{}",String::from_utf8_lossy(&trace.stderr));
    let index=fs::read_to_string(baseline.root.join("edges.jsonl")).unwrap().lines()
        .map(|line|serde_json::from_str::<Value>(line).unwrap())
        .find(|v|v["label"]=="maintenance.bytes_durable").unwrap()["index"].as_u64().unwrap();
    let (f,owner,prior,killed)=run(index,"kill");
    assert_eq!(killed.status.signal(),Some(libc::SIGKILL));
    let book=f.book();let usage=&f.usage["broker"];
    assert_eq!(book.lookup(&owner).unwrap()["state"],"recovery_held");
    recover_refill(&book,&owner,usage).unwrap();
    assert!(recover_refill(&book,&owner,usage).is_err());
    drop(book);let book=f.book();let row=book.lookup(&owner).unwrap();
    assert_eq!(row["state"],"admitted");
    assert_eq!(row["parts"][0]["remaining"],65536);
    assert_eq!(row["parts"][0]["database_consumed"],4096);
    assert_eq!(book.lookup(&f.owner).unwrap(),prior);
}
