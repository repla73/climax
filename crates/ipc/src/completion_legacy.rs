//! Persistent /1 admission state in the existing root usage journal.
//! Only restriction is automatic. Original grants, floors and physical Book
//! credits remain mandatory in every mode; this state never grants execution.
use super::*;
#[path="completion_legacy_requalification.rs"]
mod requalification;
pub use requalification::LegacyRequalification;
const MODES:[&str;4]=["legacy_controlled","legacy_degraded","legacy_recovery_only","legacy_operator_action_required"];
fn rank(v:&Value)->Result<usize> {MODES.iter().position(|m|v==*m).ok_or("legacy_mode".into())}
pub(super) fn layout(book:&Book)->Result<()> {
    let Some(q)=book.policy.get("legacy") else {
        return need(book.policy["stores"].as_array().ok_or("capacity_stores")?.iter()
            .all(|s|s["database"]["allocation_model"]!=LEGACY_DATABASE_MODEL),"legacy_qualification_required");
    };
    keys(q,&["schema","initial_mode","format","initial_floor_sha256","history_sha256","measurement_sha256","bounds"])?;
    need(q["schema"]=="climax.legacy-storage-qualification/1"
        && book.policy.get("native_usage").is_some(),"legacy_qualification")?;
    rank(&q["initial_mode"])?;
    for field in ["initial_floor_sha256","history_sha256","measurement_sha256"] {
        climax_contracts::schema::validate(&q[field],"digest")?;
    }
    let store=book.store(&json!("broker"))?;
    need(store["database"].get("allocation_model").is_none()
        || store["database"]["allocation_model"]==LEGACY_DATABASE_MODEL,"legacy_format_required")?;
    let f=&q["format"];keys(f,&["path","identity","sha256"])?;
    need(Path::new(text(&f["path"])?)==Path::new(text(&store["data"])?).join("FORMAT"),
        "legacy_format_required")?;
    keys(&f["identity"],&["dev","ino","uid","gid","mode"])?;
    need(f["identity"]["dev"]==store["data_identity"]["dev"]
        && f["identity"]["uid"]==store["data_identity"]["uid"]
        && f["identity"]["gid"]==store["data_identity"]["gid"]
        && integer(&f["identity"]["ino"])?>0,"legacy_format_identity")?;
    need(f["sha256"]==raw_digest(b"climax.broker-store/1\n"),"legacy_format_required")?;
    let b=&q["bounds"];
    if b.is_null(){return need(rank(&q["initial_mode"])?>=2,"legacy_measurement_required");}
    keys(b,&["image_bytes","wal_bytes","inspection_bytes","write_bytes","checkpoint_bytes","settlement_bytes","new_margin_bytes"])?;
    for field in ["image_bytes","wal_bytes","inspection_bytes","write_bytes","checkpoint_bytes","settlement_bytes","new_margin_bytes"] {
        need(integer(&b[field])?>0,"legacy_measured_bounds")?;
    }
    need(integer(&b["image_bytes"])?<=16*1024*1024
        && integer(&b["wal_bytes"])?<=integer(&b["inspection_bytes"])?,"legacy_measured_bounds")
}
pub(super) fn initial(book:&Book,usage:&Value)->Result<Value> {
    let Some(q)=book.policy.get("legacy") else{return Ok(Value::Null);};
    layout(book)?;
    need(q["initial_floor_sha256"]==usage["broker"]["floor_sha256"],"legacy_initial_floor")?;
    Ok(json!({"mode":q["initial_mode"],"generation":0,"reason":"initial_qualification",
        "evidence_sha256":q["measurement_sha256"],"floor_sha256":q["initial_floor_sha256"],
        "qualification_sha256":raw_digest(&canonical(q)?)}))
}
pub(super) fn validate(book:&Book,value:&Value)->Result<()> {
    validate_qualification(book.policy.get("legacy"),value)
}
pub(in crate::completion_capacity) fn validate_qualification(qualification:Option<&Value>,value:&Value)->Result<()> {
    let Some(q)=qualification else{return need(value.is_null(),"legacy_unqualified");};
    let mut fields=vec!["mode","generation","reason","evidence_sha256","floor_sha256","qualification_sha256"];
    if value.get("requalification_sha256").is_some(){fields.push("requalification_sha256");}
    keys(value,&fields)?;
    if let Some(digest)=value.get("requalification_sha256") {
        climax_contracts::schema::validate(digest,"digest")?;
        need(integer(&value["generation"])?>0,"legacy_initial_state")?;
    }
    rank(&value["mode"])?;integer(&value["generation"])?;
    let reason=text(&value["reason"])?;
    need(!reason.is_empty() && reason.len()<=128 && reason.bytes().all(|c|c.is_ascii_alphanumeric() || c==b'_'),
        "legacy_reason")?;
    for field in ["evidence_sha256","floor_sha256","qualification_sha256"] {
        climax_contracts::schema::validate(&value[field],"digest")?;
    }
    need(value["qualification_sha256"]==raw_digest(&canonical(q)?),"legacy_qualification_changed")?;
    if value["generation"]==0 {
        need(value["mode"]==q["initial_mode"] && value["reason"]=="initial_qualification"
            && value["evidence_sha256"]==q["measurement_sha256"]
            && value["floor_sha256"]==q["initial_floor_sha256"],"legacy_initial_state")?;
    }
    Ok(())
}
pub(in crate::completion_capacity) fn format(book:&Book)->Result<()> {
    let f=&book.policy["legacy"]["format"];
    // A prepared, root-sealed migration may retain this SAME /1 inode at
    // its exact alternate locator. The /2 candidate never proves /1 custody.
    let selected=selected_data(book.store(&json!("broker"))?)?;
    let owned=selected.join("FORMAT");let path=owned.as_path();
    let mut file=OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(path).map_err(err)?;
    let stamp=|m:&fs::Metadata|(Identity::of(m),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
    let m=file.metadata().map_err(err)?;
    need(m.is_file() && m.nlink()==1 && Identity::of(&m).value()==f["identity"]
        && m.mode()&0o022==0 && m.len()==b"climax.broker-store/1\n".len() as u64,"legacy_format_identity")?;
    let mut raw=Vec::new();(&mut file).take(65).read_to_end(&mut raw).map_err(err)?;
    need(raw==b"climax.broker-store/1\n" && raw_digest(&raw)==f["sha256"]
        && stamp(&m)==stamp(&file.metadata().map_err(err)?)
        && stamp(&m)==stamp(&fs::symlink_metadata(path).map_err(err)?),"legacy_format_changed")
}
fn measured_window(book:&Book,usage:&Value,after:&Value)->Result<()> {
    let b=&book.policy["legacy"]["bounds"];
            format(book)?;
            need(!b.is_null(),"legacy_measurement_required")?;
            let root=selected_data(book.store(&json!("broker"))?)?;
            let mut total=0u64;let mut wal=0;
            for name in ["broker.sqlite3","broker.sqlite3-wal","broker.sqlite3-shm"] {
                let n=match fs::symlink_metadata(root.join(name)) {
                    Ok(m)=>{need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1,"legacy_inspection_custody")?;m.len()},
                    Err(e) if e.kind()==std::io::ErrorKind::NotFound && name!="broker.sqlite3"=>0,
                    Err(e)=>return Err(err(e)),
                };
                total=total.checked_add(n).ok_or("capacity_overflow")?;
                if name=="broker.sqlite3-wal" {wal=n;}
            }
            let actual=usage["broker"]["head_bytes"].as_u64().ok_or("legacy_image_required")?;
            // Only broker observations carry head_bytes; other native routes
            // must still obey the shared broker admission stop.
            let next=after.get("head_bytes").map(integer).transpose()?.unwrap_or(actual);
            need(actual<=integer(&b["image_bytes"])? && next<=integer(&b["image_bytes"])?
                && wal<=integer(&b["wal_bytes"])? && total<=integer(&b["inspection_bytes"])?,
                "legacy_measured_window_exceeded")

}
impl NativeUsage {
    pub fn legacy_status(&self,book:&Book)->Result<Value> {
        self.check(book)?;Ok(self.journal.value()?.get("legacy").cloned().unwrap_or(Value::Null))
    }
    /// Durable worsening only, with no owner or reservation mutation. Repeating
    /// an already selected restriction is a no-op, including after restart.
    pub fn restrict_legacy(&mut self,book:&Book,mode:&str,reason:&str,evidence:&Value)->Result<Value> {
        self.check(book)?;let mut value=self.journal.value()?.clone();
        if book.policy.get("legacy").is_none(){return Ok(Value::Null);}
        let current=&value["legacy"];let next=rank(&json!(mode))?;
        need(next>=rank(&current["mode"])?,"legacy_requalification_required")?;
        if next==rank(&current["mode"])? {return Ok(current.clone());}
        let mut state=json!({"mode":mode,"generation":integer(&current["generation"])?.checked_add(1).ok_or("legacy_generation")?,
            "reason":reason,"evidence_sha256":raw_digest(&canonical(evidence)?),
            "floor_sha256":value["usage"]["broker"]["floor_sha256"],"qualification_sha256":current["qualification_sha256"]});
        if let Some(proof)=current.get("requalification_sha256") {state["requalification_sha256"]=proof.clone();}
        validate(book,&state)?;value["legacy"]=state.clone();
        self.journal.publish(value)?;self.check(book)?;Ok(state)
    }
    /// Current native file sizes are refusal observations, never reservations.
    /// Allocated owner extents already reduce free space; Book does not subtract
    /// them a second time. All actual allocations still use its common gate.
    pub fn check_legacy_write(&mut self,book:&Book,charge:&str,before:&Value,after:&Value)->Result<()> {
        self.check(book)?;
        let Some(q)=book.policy.get("legacy") else{return Ok(());};
        let mut state=self.legacy_status(book)?;let _=q;
        let measured=measured_window(book,&self.journal.value()?["usage"],after);
        if let Err(error)=measured {
            if rank(&state["mode"])?<2 {
                state=self.restrict_legacy(book,MODES[2],"measured_window_unavailable",&json!({"error":error}))?;
            }
            return Err(if rank(&state["mode"])?==3 {"legacy_operator_action_required"}else{"legacy_recovery_only"}.into());
        }
        let mode=rank(&state["mode"])?;
        need(mode<3,"legacy_operator_action_required")?;
        if ["admit","grant"].contains(&charge) {need(mode==0,"legacy_admission_closed")?;}
        if mode>=2 && charge=="maintenance" {need(before==after,"legacy_recovery_only")?;}
        Ok(())
    }
    /// A failed pre-write reservation never reopens on the next startup merely
    /// because free space increased. Unknown errors conservatively require the
    /// original recovery path; invalid request syntax is handled before this API.
    pub fn legacy_refusal(&mut self,book:&Book,error:&str,new_or_maintenance:bool)->Result<()> {
        let current=self.legacy_status(book)?;if current.is_null(){return Ok(());}
        if ["legacy_admission_closed","legacy_recovery_only","legacy_operator_action_required"].contains(&error){return Ok(());}
        let rank=if new_or_maintenance && ["capacity_protected_bytes_unavailable","capacity_protected_inodes_unavailable",
            "capacity_image_headroom","capacity_logical_limit","capacity_database_headroom","capacity_owner_limit",
            "capacity_grant_completion_minimum","capacity_completion_exhausted"].contains(&error){1}else{2};
        if rank>self::rank(&current["mode"])? {
            self.restrict_legacy(book,MODES[rank],"reservation_refused",&json!({"error":error}))?;
        }
        Ok(())
    }
}
