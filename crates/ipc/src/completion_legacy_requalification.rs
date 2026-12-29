//! Stopped-installer requalification of the same legacy reservation contract.
//! This entrance is real-root only and is deliberately absent from helper IPC.
//! The caller must retain the original installer/native writer leases throughout;
//! its callback revalidates those leases, complete history, and bounded checkpoint
//! before and after publication. A certificate alone cannot perform that replay.
use super::*;

pub struct LegacyRequalification(ProtectedRootRecord);
impl LegacyRequalification {
    pub fn open(path:&Path,digest:&str)->Result<Self> {
        installer_root()?;
        ProtectedRootRecord::open_owned(path,digest,0,"climax.legacy-requalification/1").map(Self)
    }
    pub fn check(&self)->Result<()> {self.0.check()}
    pub fn value(&self)->&Value {self.0.value()}
}

impl Book {
    /// Read-only under this Book's held global gate. Every original is retained
    /// in the digest, including retired entries; no credit or receipt is edited.
    pub fn legacy_requalification_snapshot(&self,runtime:&RuntimePolicy,mode:&str)->Result<Value> {
        installer_root()?;self.check()?;runtime.check()?;
        let target=rank(&json!(mode))?;
        need(target<3 && self.policy.get("legacy").is_some(),"legacy_requalification_mode")?;
        let selected=runtime.value();self.verify_runtime_policy(selected)?;let reference=self.policy_reference()?;
        need(selected["book"]["path"]==reference["path"]
            && selected["book"]["sha256"]==reference["sha256"]
            && selected["host"]==self.policy["host"] && selected["broker"]==self.policy["broker"],
            "legacy_requalification_book")?;
        let usage=self.native_usage()?.snapshot(self)?;
        measured_window(self,&usage,&usage["broker"])?;
        let mut originals=std::collections::BTreeMap::new();
        for file in fs::read_dir(&self.ledger).map_err(err)? {
            let file=file.map_err(err)?;let name=file.file_name();
            let name=name.to_str().ok_or("capacity_unknown_ledger")?;
            if name=="writer.lock"{continue;}
            let key=name.strip_suffix(".entry").ok_or("capacity_unknown_ledger")?;
            let entry=self.entry(key)?;let value=entry.value()?;
            self.verify(key,value)?;
            need(["allocated","admitted","retired"].contains(&text(&value["state"])?)
                && value["rearm"].is_null(),"capacity_reconciliation_required")?;
            if value["state"]!="retired" {self.revalidate_admission(value,&usage)?;}
            originals.insert(key.to_owned(),raw_digest(&canonical(value)?));
            need(originals.len() as u64<=integer(&self.policy["max_owners"])?,"capacity_owner_limit")?;
        }
        let databases=self.database_existing_headroom()?;
        let mut native=serde_json::Map::new();
        for store in self.policy["stores"].as_array().ok_or("capacity_stores")? {
            native.insert(text(&store["name"])?.into(),self.physical_inventory(store)?);
        }
        self.protected_margin()?;
        if target==0 {
            let stores=selected["stores"].as_object().ok_or("capacity_runtime_stores")?;
            for (name,window) in stores {
                let original=&window["maintenance"]["original"];
                let value=self.lookup(original)?;
                need(value["state"]=="admitted" && value["profile"]==window["maintenance"]["profile"],
                    "legacy_maintenance_required")?;
                let part=value["parts"].as_array().ok_or("capacity_parts")?.iter()
                    .find(|p|p["store"]==*name).ok_or("capacity_part")?;
                need(integer(&part["remaining"])?>=integer(&window["write_bytes"])?
                    && integer(&part["inodes"])?.checked_sub(integer(&part["inode_consumed"])?)
                        .is_some_and(|n|n>=window["write_inodes"].as_u64().unwrap_or(u64::MAX)),
                    "legacy_maintenance_required")?;
                // A complete current write window must fit both logical and
                // database obligations before ordinary admission can reopen.
                self.database_window(text(&value["key"])?,part,integer(&window["write_bytes"])?)?;
            }
            for route in ["ordinary","admin"] {
                let name=&selected["profiles"][route];if name.is_null(){continue;}
                let profile=self.qualified_profile(text(name)?)?;
                self.admission_headroom(&profile,&usage)?;
                self.database_admission(&profile,None)?;
                self.available_for(&profile)?;
            }
        }
        Ok(json!({"book":reference,"runtime":runtime.reference(),"usage":usage,
            "originals_sha256":raw_digest(&canonical(&json!(originals))?),
            "databases":databases,"native_sha256":raw_digest(&canonical(&Value::Object(native))?),
            "bounds_sha256":raw_digest(&canonical(&self.policy["legacy"])?)}))
    }
}

impl NativeUsage {
    /// Caller owns stopped native leases; verify_native must replay complete /1
    /// history and inspect a successful bounded checkpoint, never assert it from
    /// free-space or the last row alone. The typed root certificate binds that
    /// proof to the exact unchanged original inventory and runtime selection.
    pub fn requalify_legacy<F>(&mut self,book:&Book,runtime:&RuntimePolicy,
        certificate:&LegacyRequalification,mut verify_native:F)->Result<Value>
        where F:FnMut(&Value)->Result<Value>
    {
        installer_root()?;self.check(book)?;certificate.check()?;
        let record=certificate.value();
        keys(record,&["schema","transaction_id","expected_state_sha256","expected_generation",
            "mode","snapshot_sha256","native_proof"])?;
        climax_contracts::schema::validate(&record["transaction_id"],"id")?;
        for field in ["expected_state_sha256","snapshot_sha256"] {
            climax_contracts::schema::validate(&record[field],"digest")?;
        }
        let mode=text(&record["mode"])?;let target=rank(&record["mode"])?;
        need(target<3,"legacy_requalification_mode")?;
        let current=self.legacy_status(book)?;
        let cert_sha=raw_digest(&canonical(record)?);
        let next=integer(&record["expected_generation"])?.checked_add(1).ok_or("legacy_generation")?;
        let retry=current["requalification_sha256"]==cert_sha && current["generation"]==next
            && current["mode"]==record["mode"] && current["reason"]=="explicit_requalification";
        if !retry {
            need(raw_digest(&canonical(&current)?)==record["expected_state_sha256"]
                && current["generation"]==record["expected_generation"] && target<rank(&current["mode"])?,
                "legacy_requalification_stale")?;
        }
        let snapshot=book.legacy_requalification_snapshot(runtime,mode)?;
        need(raw_digest(&canonical(&snapshot)?)==record["snapshot_sha256"],"legacy_requalification_snapshot")?;
        let proof=&record["native_proof"];
        keys(proof,&["transaction_id","book","runtime","floor_sha256","usage_sha256",
            "originals_sha256","bounds_sha256","history_sha256","measurement_sha256","checkpoint_verified"])?;
        for field in ["floor_sha256","usage_sha256","originals_sha256","bounds_sha256","history_sha256","measurement_sha256"] {
            climax_contracts::schema::validate(&proof[field],"digest")?;
        }
        need(proof["transaction_id"]==record["transaction_id"] && proof["book"]==snapshot["book"]
            && proof["runtime"]==snapshot["runtime"]
            && proof["floor_sha256"]==snapshot["usage"]["broker"]["floor_sha256"]
            && proof["usage_sha256"]==raw_digest(&canonical(&snapshot["usage"])?)
            && proof["originals_sha256"]==snapshot["originals_sha256"]
            && proof["bounds_sha256"]==snapshot["bounds_sha256"] && proof["checkpoint_verified"]==true,
            "legacy_requalification_proof")?;
        need(verify_native(&snapshot)?==*proof,"legacy_native_proof_changed")?;
        certificate.check()?;runtime.check()?;self.check(book)?;
        need(book.legacy_requalification_snapshot(runtime,mode)?==snapshot
            && verify_native(&snapshot)?==*proof,"legacy_native_proof_changed")?;
        if retry {return Ok(current);}
        let state=json!({"mode":mode,"generation":next,"reason":"explicit_requalification",
            "evidence_sha256":raw_digest(&canonical(proof)?),
            "floor_sha256":snapshot["usage"]["broker"]["floor_sha256"],
            "qualification_sha256":current["qualification_sha256"],"requalification_sha256":cert_sha});
        validate(book,&state)?;
        let mut value=self.journal.value()?.clone();value["legacy"]=state.clone();
        self.journal.publish(value)?;self.check(book)?;
        let verified=(||->Result<()> {
            certificate.check()?;runtime.check()?;
            need(book.legacy_requalification_snapshot(runtime,mode)?==snapshot
                && verify_native(&snapshot)?==*proof,"legacy_native_proof_changed")
        })();
        if let Err(error)=verified {
            self.restrict_legacy(book,text(&current["mode"])?,"requalification_changed",&json!({"error":error}))?;
            return Err(error);
        }
        Ok(state)
    }
}
