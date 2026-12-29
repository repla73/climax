//! Real-root bookkeeping entrance for the existing stopped installer.
//! Not exposed on runtime helper IPC, and never an execution/grant producer.
use super::*;

pub(super) fn reference(value:&Value,schema:&str)->Result<ProtectedRootRecord> {
    keys(value,&["path","sha256"])?;
    ProtectedRootRecord::open_owned(&path(&value["path"])?,text(&value["sha256"])?,0,schema)
}
fn lease_identity(m:&fs::Metadata)->Value {
    json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode(),"links":m.nlink(),"bytes":m.len()})
}
pub(super) fn provision_usage(provision:&Value,transaction_id:&Value)->Result<Value> {
    keys(provision,&["path"])?;
    // First publication has no leaf to canonicalize. NativeUsage validates
    // the canonical root-owned parent and checks or atomically creates the leaf.
    NativeUsage::provision(Path::new(text(&provision["path"])?),text(transaction_id)?)
}

/// The stopped installer preserves an entry for every native original. Closed
/// history is funded and retired sequentially from its authenticated owner
/// proof before unfinished originals are admitted. No receipt, settlement or
/// native execution is created here; all allocation/release transitions use
/// the existing Book journals and remain resumable under the same identity.
pub(super) fn admit_initial_originals(book:&Book,runtime:&Value,proof:&Value,
    mut check:impl FnMut()->Result<()>)->Result<Value> {
    let empty=Vec::new();
    let retirements=if let Some(rows)=proof.get("retirements") {
        keys(proof,&["usage","originals","retirements"])?;
        rows.as_array().ok_or("capacity_retirement_incomplete")?
    }else{keys(proof,&["usage","originals"])?;&empty};
    let usage=&proof["usage"];let originals=proof["originals"].as_array().ok_or("capacity_originals")?;
    need(originals.len()<=4096 && retirements.len()<=originals.len(),"capacity_owner_limit")?;
    let mut seen=std::collections::BTreeSet::new();
    for original in originals {
        let route=text(&original["route"])?;
        need(["ordinary","admin"].contains(&route),"capacity_route")?;
        let owner=if route=="ordinary"{"supervisor"}else{"admin"};
        need(original["native_owner"]==runtime["stores"][owner]["owner"]
            && !original["native_owner"].is_null(),"capacity_original_owner")?;
        need(seen.insert(super::original(original)?),"capacity_duplicate_original")?;
    }
    let mut completed=std::collections::BTreeMap::new();
    for proof in retirements {
        keys(proof,&["original","terminal","stdout_eof","stderr_eof","cleanup_complete","floor_published","uncertain","receipts_sha256"])?;
        let key=super::original(&proof["original"])?;
        need(originals.contains(&proof["original"]) && proof["uncertain"]==false
            && ["terminal","stdout_eof","stderr_eof","cleanup_complete","floor_published"].iter().all(|name|proof[*name]==true),
            "capacity_retirement_incomplete")?;
        climax_contracts::schema::validate(&proof["receipts_sha256"],"digest")?;
        need(completed.insert(key,proof).is_none(),"capacity_duplicate_original")?;
    }
    // Stable ordering is part of interruption recovery. Already retired entries
    // are checked against the same original proof and only finish their own
    // pending extent/inode release; they are never reallocated or re-admitted.
    let mut ordered=originals.iter().map(|original|Ok((super::original(original)?,original)))
        .collect::<Result<Vec<_>>>()?;
    ordered.sort_by(|(a,_),(b,_)|(!completed.contains_key(a),a).cmp(&(!completed.contains_key(b),b)));
    let mut receipts=Vec::new();
    for (key,original) in ordered {
        check()?;
        let name=text(&runtime["profiles"][text(&original["route"])?])?;
        let profile=book.qualified_profile(name)?;
        let selected=profile["parts"].as_array().ok_or("capacity_parts")?.iter()
            .map(|p|{let name=text(&p["store"])?;Ok((name.to_owned(),usage[name].clone()))})
            .collect::<Result<serde_json::Map<String,Value>>>()?;
        let selected=Value::Object(selected);
        let retained=book.begin(original,name,&selected)?;
        let retirement=completed.get(&key);
        if retained["state"]=="retired" {
            need(retirement.is_some_and(|proof|retained["retirement"]==**proof),"capacity_retirement_proof_changed")?;
        }else{
            need(["intent","allocated","admitted"].contains(&text(&retained["state"])?),
                "capacity_retirement_recovery_required")?;
            if retained["state"]!="admitted" {
                for part in profile["parts"].as_array().ok_or("capacity_parts")? {
                    book.allocate_part(original,text(&part["store"])?)?;check()?;
                }
            }
            book.admit(original,&selected)?;check()?;
            if let Some(proof)=retirement {book.retire(original,||Ok((**proof).clone()))?;check()?;}
        }
        if retirement.is_some() {
            for part in profile["parts"].as_array().ok_or("capacity_parts")? {
                book.release_retired_part(original,text(&part["store"])?)?;check()?;
            }
        }
        receipts.push(book.admission_receipt(original)?);
    }
    Ok(json!({"originals":originals.len(),"retired_originals":retirements.len(),
        "receipts_sha256":raw_digest(&canonical(&json!(receipts))?),
        "native_grants_created":false,"native_settlements_created":false}))
}

/// The immutable request is produced by the root installer after its actual
/// native observations. The only inherited description is its original gate;
/// every child keeps it locked and merely closes its duplicate on return.
pub fn installer_action(request:&Value,
    prepare_admin:impl FnOnce(&str,&Value,&dyn Fn()->Result<()>)->Result<Value>)->Result<Value> {
    need(rustix::process::getuid().is_root() && rustix::process::geteuid().is_root(),
        "capacity_real_installer_required")?;
    if request["action"]=="legacy_snapshot" {
        keys(request,&["action","mode"])?;
        let runtime=RuntimePolicy::open_fixed()?;let v=runtime.value();
        let book=Book::open(&path(&v["book"]["path"])?,text(&v["book"]["sha256"])?)?;
        let snapshot=book.legacy_requalification_snapshot(&runtime,text(&request["mode"])?)?;
        let value=json!({"snapshot":snapshot,"state":book.native_usage()?.legacy_status(&book)?,
            "qualification":book.qualified_legacy()?});
        runtime.check()?;book.check()?;return Ok(value);
    }
    if *request==json!({"action":"status"}) {
        // Read the fixed already selected policy. This path creates no request
        // record, journal, runtime selection or native identity.
        let runtime=RuntimePolicy::open_fixed()?;let v=runtime.value();
        let book=Book::open(&path(&v["book"]["path"])?,text(&v["book"]["sha256"])?)?;
        book.verify_runtime_policy(v)?;let usage=book.native_usage()?;
        let result=json!({"schema":"climax.storage-status/1","runtime":runtime.reference(),
            "book":book.policy_reference()?,"book_occupancy":book.owner_occupancy()?,"usage":usage.retained_for_recovery(&book)?,
            "legacy":usage.legacy_status(&book)?,"legacy_qualification":book.qualified_legacy()?,
            "floors_verified":usage.snapshot(&book).is_ok(),
            "database_observation":match book.database_existing_headroom(){
                Ok(v)=>json!({"observed":v}),Err(e)=>json!({"refusal":e})}});
        runtime.check()?;book.check()?;return Ok(result);
    }
    keys(request,&["record","action"])?;
    let record=reference(&request["record"],"climax.completion-installer/1")?;let v=record.value();
    keys(v,&["schema","transaction_id","lease","book","runtime","proof","provision"])?;
    climax_contracts::schema::validate(&v["transaction_id"],"id")?;
    keys(&v["lease"],&["path","identity"])?;
    let lease_path=path(&v["lease"]["path"])?;
    need(["/run/climax-installer/lock",crate::migration::INSTALLER_LEASE_PATH].iter()
        .any(|p|lease_path==Path::new(p)),"capacity_installer_lease")?;
    let raw=std::env::var(crate::migration::INSTALLER_DESCRIPTOR_ENV).map_err(|_|"capacity_installer_lease")?;
    need(!raw.is_empty() && raw.bytes().all(|b|b.is_ascii_digit()),"capacity_installer_lease")?;
    let gate=crate::host_custody::duplicate_fd(raw.parse().map_err(|_|"capacity_installer_lease")?)?;
    let check=||->Result<()> {
        record.check()?;let held=gate.metadata().map_err(err)?;let named=fs::symlink_metadata(&lease_path).map_err(err)?;
        need(held.is_file() && held.uid()==0 && held.gid()==0 && held.nlink()==1 && held.len()==0
            && held.mode()&0o7777==0o600 && lease_identity(&held)==v["lease"]["identity"]
            && lease_identity(&named)==v["lease"]["identity"],"capacity_installer_lease_changed")?;
        // try_lock on the same open description is idempotent, not a new lease.
        gate.try_lock().map_err(|_|"capacity_installer_busy")?;
        Ok(())
    };
    check()?;
    let action=text(&request["action"])?;
    if action=="prepare_admin_successor" {
        need(lease_path==Path::new(crate::migration::INSTALLER_LEASE_PATH)
            && v["book"].is_null() && v["runtime"].is_null() && v["proof"].is_null(),
            "capacity_installer_request")?;
        let result=prepare_admin(text(&v["transaction_id"])?,&v["provision"],&check)?;
        check()?;
        return Ok(result);
    }
    if action=="allocators" {
        keys(&v["provision"],&["paths"])?;
        need(v["book"].is_null() && v["runtime"].is_null() && v["proof"].is_null(),"capacity_installer_request")?;
        let paths=v["provision"]["paths"].as_array().ok_or("capacity_installer_paths")?;
        need(!paths.is_empty() && paths.len()<=16,"capacity_installer_paths")?;
        let mut observations=serde_json::Map::new();
        for p in paths {check()?;let p=path(p)?;
            need(fs::canonicalize(&p).map_err(err)?==p,"capacity_path")?;
            observations.insert(p.to_str().ok_or("capacity_path")?.to_owned(),allocation_identity(&p)?);
        }
        check()?;return Ok(Value::Object(observations));
    }
    if action=="provision_usage" {
        need(v["book"].is_null() && v["runtime"].is_null() && v["proof"].is_null(),"capacity_installer_request")?;
        let result=provision_usage(&v["provision"],&v["transaction_id"])?;
        check()?;return Ok(result);
    }
    need(v["provision"].is_null(),"capacity_installer_request")?;
    let book=Book::open(&path(&v["book"]["path"])?,text(&v["book"]["sha256"])?)?;
    if action=="retire_migration" {
        need(v["runtime"].is_null(),"capacity_installer_request")?;
        let completion=reference(&v["proof"],"climax.broker-storage-migration-result/1")?;
        need(completion.value()["transaction_id"]==v["transaction_id"],"capacity_original_required")?;
        let value=book.retire_migration(&completion)?;check()?;book.check()?;return Ok(value);
    }
    if action=="extend_maintenance" {
        let plan=reference(&v["proof"],super::maintenance_extension::PLAN)?;
        let runtime=RuntimePolicy::open_fixed()?;
        let selected=runtime.reference();
        need(plan.value()["transaction_id"]==v["transaction_id"]
            && v["runtime"]==json!({"path":selected["path"],"sha256":selected["sha256"]}),
            "capacity_extension_original_required")?;
        // A detached/new helper cannot change a Book whose selected native
        // readers still interpret only the original reservation record.
        let selected_manifest=path(&runtime.value()["release"]["manifest_path"])?;
        let selected_launcher=selected_manifest.parent().ok_or("capacity_runtime_release")?
            .join("bin/climax-workload-launcher");
        let executable=std::env::current_exe().map_err(err)?;
        need(executable==selected_launcher
            && raw_digest(&crate::read_regular(&selected_manifest,16_777_216)?)
                ==runtime.value()["release"]["sha256"]
            && raw_digest(&crate::read_regular(&executable,134_217_728)?)
                ==runtime.value()["launcher_sha256"],
            "capacity_extension_selected_launcher_required")?;
        check()?;let result=book.extend_maintenance(&runtime,&plan,check)?;
        return Ok(result);
    }
    let proof=if v["proof"].is_null(){None}else{Some(reference(&v["proof"],"climax.completion-native-proof/1")?)};
    let native=||->Result<Value> {
        check()?;let p=proof.as_ref().ok_or("capacity_native_proof_required")?;p.check()?;
        let p=p.value();keys(p,&["schema","transaction_id","book","producer","value"])?;
        need(p["transaction_id"]==v["transaction_id"] && p["book"]==v["book"],"capacity_native_proof_changed")?;
        keys(&p["producer"],&["release_sha256","image_sha256"])?;
        need(p["producer"]["release_sha256"]==book.qualification()?["release_sha256"],"capacity_native_producer")?;
        climax_contracts::schema::validate(&p["producer"]["image_sha256"],"digest")?;
        Ok(p["value"].clone())
    };
    let result=match action {
        "initialize_usage"=>{
            let usage=native()?;book.initialize_native_usage(text(&v["transaction_id"])?,&usage)?;
            need(native()?==usage,"capacity_native_proof_changed")?;book.native_usage()?.snapshot(&book)?
        },
        "status"=>{
            need(proof.is_none() && v["runtime"].is_null(),"capacity_installer_request")?;
            let usage=book.native_usage()?;
            json!({"book":book.policy_reference()?,"usage":usage.retained_for_recovery(&book)?,
                "legacy":usage.legacy_status(&book)?,"database_observation":match book.database_existing_headroom() {
                    Ok(value)=>json!({"observed":value}),Err(error)=>json!({"refusal":error})}})
        },
        "migration_usage"=>book.reconcile_migration_usage(native)?,
        "verify_runtime"=>{
            need(proof.is_none(),"capacity_installer_request")?;
            let runtime=reference(&v["runtime"],"climax.completion-runtime/1")?;
            book.verify_runtime_policy(runtime.value())?;runtime.check()?;
            json!({"verified":true,"book":book.policy_reference()?})
        },
        "legacy_snapshot_controlled"|"legacy_snapshot_degraded"|"legacy_snapshot_recovery_only"=>{
            need(proof.is_none(),"capacity_installer_request")?;
            let runtime=RuntimePolicy::open_fixed()?;
            need(v["runtime"]["path"]==runtime.reference()["path"]
                && v["runtime"]["sha256"]==runtime.reference()["sha256"],"capacity_runtime_changed")?;
            let mode=match action {"legacy_snapshot_controlled"=>"legacy_controlled",
                "legacy_snapshot_degraded"=>"legacy_degraded",_=>"legacy_recovery_only"};
            let snapshot=book.legacy_requalification_snapshot(&runtime,mode)?;
            json!({"snapshot":snapshot,"state":book.native_usage()?.legacy_status(&book)?,
                "qualification":book.qualified_legacy()?})
        },
        "legacy_requalify"=>{
            let runtime=RuntimePolicy::open_fixed()?;
            need(v["runtime"]["path"]==runtime.reference()["path"]
                && v["runtime"]["sha256"]==runtime.reference()["sha256"],"capacity_runtime_changed")?;
            let value=native()?;keys(&value,&["certificate","native"])?;
            let certificate=LegacyRequalification::open(&path(&value["certificate"]["path"])?,
                text(&value["certificate"]["sha256"])?)?;
            book.native_usage()?.requalify_legacy(&book,&runtime,&certificate,|_|{
                let current=native()?;need(current==value,"legacy_native_proof_changed")?;
                Ok(current["native"].clone())
            })?
        },
        "admit_maintenance"=>{
            let runtime=reference(&v["runtime"],"climax.completion-runtime/1")?;
            let value=runtime.value();book.verify_runtime_policy(value)?;
            let usage=book.native_usage()?.snapshot(&book)?;need(native()?==usage,"capacity_native_proof_changed")?;
            let mut receipts=serde_json::Map::new();
            for (name,store) in value["stores"].as_object().ok_or("capacity_runtime_stores")? {
                runtime.check()?;check()?;
                let original=&store["maintenance"]["original"];let profile=text(&store["maintenance"]["profile"])?;
                let selected=json!({name.clone():usage[name].clone()});
                let retained=book.begin(original,profile,&selected)?;
                if retained["state"]!="admitted" {book.allocate_part(original,name)?;}
                book.admit(original,&selected)?;
                receipts.insert(name.clone(),book.admission_receipt(original)?);
            }
            need(native()?==usage,"capacity_native_proof_changed")?;Value::Object(receipts)
        },
        "admit_originals"=>{
            let runtime=reference(&v["runtime"],"climax.completion-runtime/1")?;
            book.verify_runtime_policy(runtime.value())?;
            let proof=native()?;
            let usage=book.native_usage()?.snapshot(&book)?;
            need(proof["usage"]==usage,"capacity_native_proof_changed")?;
            let result=admit_initial_originals(&book,runtime.value(),&proof,||{check()?;runtime.check()})?;
            need(native()?==proof,"capacity_native_proof_changed")?;
            result
        },
        _=>return Err("capacity_installer_action".into()),
    };
    check()?;if let Some(p)=proof {p.check()?;}book.check()?;
    Ok(result)
}
