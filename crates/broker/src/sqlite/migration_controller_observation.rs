//! Dedicated non-default Controller observation build. Never compiled by the
//! normal release or the historical cfg(test) A21 call-failure module.
//! A cut after a successful call is lost-reply simulation, not syscall failure.
use super::*;
use climax_ipc::{Result as NativeResult,need,err,migration::MigrationAdmission};
use climax_contracts::canonical::canonical;
use serde_json::{Value,json};
use std::{fs::{self,File},io::{Read,Write},
    os::unix::fs::MetadataExt,path::{Path,PathBuf},
    sync::{OnceLock,atomic::{AtomicBool,Ordering}}};
const KEY:&str="CLIMAX_CONTROLLER_OBSERVATION_FD";
const FEATURE:&str="migration-fault-observation";
const LIMIT:u64=16384;
static REQUEST:OnceLock<Option<Value>>=OnceLock::new();
static AUTHENTICATED:AtomicBool=AtomicBool::new(false);
fn identity(m:&fs::Metadata)->Value {json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode()})}
fn stamp(m:&fs::Metadata)->Value {json!([identity(m),m.len(),m.nlink(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()])}
fn observed(path:&Path)->NativeResult<Option<Value>> {
    match fs::symlink_metadata(path) {
        Ok(m)=>{need(!m.file_type().is_symlink(),"observation_target_symlink")?;Ok(Some(identity(&m)))},
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(None),Err(e)=>Err(err(e)),
    }
}
fn text<'a>(v:&'a Value)->NativeResult<&'a str>{v.as_str().ok_or("observation_text".into())}
fn action(site:&str)->NativeResult<&'static str>{
    match site {
        "paths_retention_rename"|"paths_retention_sync"|"paths_retention_resync"|
        "paths_candidate_rename"|"paths_candidate_sync"=>Ok("paths"),
        _=>{
            let suffix=site.strip_prefix("selection_marker_").or_else(||site.strip_prefix("selection_floor_"))
                .ok_or("observation_site")?;
            need(matches!(suffix,"pending_create"|"pending_reopen"|"pending_read"|"pending_seek"|
                "prefix_write"|"remainder_write"|"file_sync"|"rename"|"directory_sync"|"selected_file_sync"|"selected_directory_sync"),"observation_site")?;
            Ok("select")
        }
    }
}
fn fields(v:&Value,names:&[&str])->NativeResult<()> {
    let o=v.as_object().ok_or("observation_fields")?;
    need(o.len()==names.len() && names.iter().all(|k|o.contains_key(*k)),"observation_fields")
}
fn check_identity(v:&Value,directory:bool)->NativeResult<()> {
    fields(v,&["dev","ino","uid","gid","mode"])?;
    for n in ["dev","ino","uid","gid","mode"] {need(v[n].as_u64().is_some(),"observation_identity_number")?;}
    let mode=v["mode"].as_u64().unwrap();
    need(v["ino"].as_u64().unwrap()>0 && v["uid"].as_u64().unwrap()<(1u64<<32)
        && v["gid"].as_u64().unwrap()<(1u64<<32) && mode<(1u64<<32),"observation_identity_range")?;
    need(if directory {mode&0o170000==0o040000} else {
        matches!(mode&0o170000,0o040000|0o100000)},"observation_identity_type")
}
fn validate(v:&Value)->NativeResult<()> {
    let expected=["schema","attempt","transaction_id","action","intent","reader_sha256","site",
        "timing","errno","target","evidence","source","feature","context","provenance"];
    let members=v.as_object().ok_or("observation_fields")?;
    need(members.len()==expected.len() && expected.iter().all(|k|members.contains_key(*k)),"observation_fields")?;
    need(v["schema"]=="climax.controller-native-observation/1" && v["feature"]==FEATURE,"observation_version")?;
    let transaction=text(&v["transaction_id"])?;
    need(!transaction.is_empty() && transaction.len()<=128,"observation_transaction")?;
    let attempt=text(&v["attempt"])?;
    need(attempt.len()==32 && attempt.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"observation_attempt")?;
    need(text(&v["action"])?==action(text(&v["site"])?)? &&
        matches!(text(&v["timing"])?,"before"|"after") && v["errno"]=="EIO","observation_selection")?;
    let selected=text(&v["site"])?.ends_with("_selected_file_sync") || text(&v["site"])?.ends_with("_selected_directory_sync");
    need(if selected {matches!(text(&v["context"])?,"selected_fresh"|"selected_recovered")}
        else {v["context"]=="operation"},"observation_context")?;
    if let Some(prior)=v["provenance"].get("predecessor") {
        fields(&v["provenance"],&["plan_sha256","composition_sha256","predecessor"])?;
        fields(prior,&["attempt","request_sha256","hit_sha256"])?;
        for (key,n) in [("attempt",32),("request_sha256",64),("hit_sha256",64)] {
            let s=text(&prior[key])?;
            need(s.len()==n && s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"observation_predecessor_digest")?;
        }
        need(prior["attempt"]!=v["attempt"],"observation_predecessor_self")?;
    } else {fields(&v["provenance"],&["plan_sha256","composition_sha256"])?;}
    for (value,n) in [(&v["provenance"]["plan_sha256"],64),(&v["provenance"]["composition_sha256"],64),
        (&v["reader_sha256"],64),(&v["intent"]["sha256"],64),
        (&v["source"]["head"],40),(&v["source"]["tree"],40)] {
        let s=text(value)?;need(s.len()==n && s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)) && (n!=40 || s.bytes().any(|b|b!=b'0')),"observation_digest")?;
    }
    for value in [&v["intent"]["path"],&v["target"]["path"],&v["evidence"]["path"]] {
        let p=Path::new(text(value)?);
        need(p.is_absolute() && p.components().collect::<PathBuf>()==p && p.to_str()==Some(text(value)?)
            && !text(value)?.contains("//") && !text(value)?.contains("/./") && !text(value)?.ends_with("/.")
            && (text(value)?=="/" || !text(value)?.ends_with("/"))
            && !p.components().any(|c|matches!(c,std::path::Component::ParentDir|std::path::Component::CurDir)),
            "observation_path")?;
    }
    fields(&v["intent"],&["path","sha256"])?;
    fields(&v["source"],&["head","tree"])?;
    fields(&v["target"],&["path","parent_identity","before_identity"])?;
    fields(&v["evidence"],&["path","identity","custody_root"])?;
    check_identity(&v["target"]["parent_identity"],true)?;
    if v["target"]["before_identity"].is_null() {
        need(text(&v["site"])?.ends_with("_pending_create"),"observation_absence_site")?;
    } else {check_identity(&v["target"]["before_identity"],false)?;}
    check_identity(&v["evidence"]["identity"],true)?;
    need(v["evidence"]["identity"]["uid"].as_u64().unwrap()>0 &&
        v["evidence"]["identity"]["mode"].as_u64().unwrap()&0o7777==0o700,"observation_evidence_mode")?;
    let evidence=Path::new(text(&v["evidence"]["path"])?);
    need(evidence.file_name().and_then(|s|s.to_str())==Some(attempt) &&
        evidence.parent().and_then(Path::file_name).and_then(|s|s.to_str())==Some("controller-observation"),
        "observation_evidence_attempt")?;
    fields(&v["evidence"]["custody_root"],&["path","identity"])?;
    let root=Path::new(text(&v["evidence"]["custody_root"]["path"])?);
    need(root.is_absolute() && evidence.starts_with(root) && !root.components().any(|c|
        matches!(c,std::path::Component::ParentDir|std::path::Component::CurDir)),"observation_custody_scope")?;
    let pin=&v["evidence"]["custody_root"]["identity"];check_identity(pin,true)?;
    need(pin["uid"]==0 && pin["gid"]==0 && matches!(pin["mode"].as_u64().unwrap()&0o7777,0o700|0o755),
        "observation_custody_identity")?;
    Ok(())
}
fn read_request()->NativeResult<Option<Value>> {
    let Some(raw)=std::env::var_os(KEY) else{return Ok(None)};
    let s=raw.to_str().ok_or("observation_descriptor")?;
    need(!s.is_empty() && s.bytes().all(|b|b.is_ascii_digit()),"observation_descriptor")?;
    let fd:i32=s.parse().map_err(|_|"observation_descriptor")?;need(fd>=3,"observation_descriptor")?;
    // Explicit proc descriptor reopening, not a caller-supplied pathname.
    let path=PathBuf::from(format!("/proc/self/fd/{fd}"));
    let before=fs::metadata(&path).map_err(err)?;
    need(before.is_file() && before.uid()==0 && before.gid()==0 && before.nlink()==1 &&
        before.mode()&0o7777==0o444 && before.len()>0 && before.len()<=LIMIT,"observation_request_custody")?;
    let mut held=File::open(&path).map_err(err)?;
    need(identity(&held.metadata().map_err(err)?)==identity(&before),"observation_descriptor_changed")?;
    let mut bytes=Vec::new();Read::by_ref(&mut held).take(LIMIT+1).read_to_end(&mut bytes).map_err(err)?;
    let after=held.metadata().map_err(err)?;
    need(bytes.len() as u64==before.len() && after.len()==before.len() &&
        stamp(&after)==stamp(&before) && stamp(&fs::metadata(&path).map_err(err)?)==stamp(&before),
        "observation_request_changed")?;
    let value:Value=serde_json::from_slice(&bytes).map_err(err)?;
    need(canonical(&value)?==bytes,"observation_request_canonical")?;validate(&value)?;Ok(Some(value))
}
/// Called before production::entry, only in the dedicated feature build.
pub(crate) fn entry()->NativeResult<()> {
    let request=read_request()?;
    if let Some(v)=&request {
        let arguments=std::env::args().skip(1).collect::<Vec<_>>();
        let argument=match text(&v["action"])? {"paths"=>"--publish-migration-paths",
            "select"=>"--select-migration-candidate",_=>return Err("observation_action".into())};
        need(arguments==vec![argument.to_owned()],"observation_arguments")?;
        need(option_env!("CLIMAX_OBSERVATION_SOURCE_HEAD")==Some(text(&v["source"]["head"])?)
          && option_env!("CLIMAX_OBSERVATION_SOURCE_TREE")==Some(text(&v["source"]["tree"])?),"observation_build_subject")?;
        let executable=std::env::current_exe().map_err(err)?;
        let mut held=climax_helper::workload::protected_path(&executable,0,false,false).map_err(err)?;
        let m=held.metadata().map_err(err)?;
        need(m.is_file() && m.mode()&0o7777==0o555 && m.nlink()==1 && m.len()<=268435456,"observation_reader_custody")?;
        let mut raw=Vec::new();Read::by_ref(&mut held).take(268435457).read_to_end(&mut raw).map_err(err)?;
        need(raw.len() as u64==m.len() && hash(&raw)==v["reader_sha256"],"observation_reader_digest")?;
    }
    REQUEST.set(request).map_err(|_|"observation_entry_repeated")?;
    Ok(())
}
pub(super) fn authenticate(admission:&MigrationAdmission,expected_action:&str)->NativeResult<()> {
    let Some(Some(v))=REQUEST.get() else{return Ok(())};
    need(v["action"]==expected_action && v["transaction_id"]==admission.value()["transaction_id"]
        && Path::new(text(&v["intent"]["path"])?)==admission.intent_path()
        && hash(&canonical(admission.value())?)==v["intent"]["sha256"]
        && admission.value()["reader"]["broker_image_sha256"]==v["reader_sha256"],"observation_intent_binding")?;
    admission.check()?;
    let evidence=PathBuf::from(text(&v["evidence"]["path"])?);
    need(evidence==admission.state().parent().ok_or("observation_state")?
        .join("controller-observation").join(text(&v["attempt"])?),"observation_evidence_scope")?;
    let boundary=Path::new(text(&v["evidence"]["custody_root"]["path"])?);
    need(admission.state().starts_with(boundary),"observation_custody_scope")?;
    let target=PathBuf::from(text(&v["target"]["path"])?);
    need(target.starts_with(admission.state()),"observation_target_scope")?;
    AUTHENTICATED.store(true,Ordering::Release);Ok(())
}
fn ancestor_policy(path:&Path,pin:&Value,inside:bool,uid:u32)->NativeResult<()> {
    check_identity(pin,true)?;
    let owner=pin["uid"].as_u64().unwrap();let group=pin["gid"].as_u64().unwrap();
    let mode=pin["mode"].as_u64().unwrap();
    let ordinary=mode&0o022==0 && if inside {owner==0 || owner==uid as u64} else {owner==0};
    // Only the real root-owned sticky /tmp may be above the authenticated
    // root-owned immutable fixture boundary. Never exempt descendants.
    let sticky=!inside && path==Path::new("/tmp") && owner==0 && group==0 && mode&0o7777==0o1777;
    need(ordinary||sticky,"observation_evidence_parent")
}
thread_local! {static CONTEXT:std::cell::Cell<&'static str>=const {std::cell::Cell::new("operation")};}
pub(super) fn selected_context<T>(name:&'static str,call:impl FnOnce()->NativeResult<T>)->NativeResult<T> {
    need(matches!(name,"selected_fresh"|"selected_recovered"),"observation_context")?;
    struct Restore(&'static str);
    impl Drop for Restore {fn drop(&mut self){CONTEXT.with(|c|c.set(self.0));}}
    let _restore=Restore(CONTEXT.with(|c|c.replace(name)));
    call()
}
pub(super) struct Boundary {request:Value,path:PathBuf,before:Option<Value>,parent:Value}
pub(super) fn before(site:&str,path:&Path,held:Option<&File>)->NativeResult<Option<Boundary>> {
    let Some(Some(v))=REQUEST.get() else{return Ok(None)};
    if v["site"]!=site{return Ok(None)}
    need(AUTHENTICATED.load(Ordering::Acquire),"observation_unauthenticated")?;
    need(CONTEXT.with(|c|c.get())==text(&v["context"])?,"observation_wrong_context")?;
    need(Path::new(text(&v["target"]["path"])?)==path,"observation_target")?;
    let parent=identity(&fs::symlink_metadata(path.parent().ok_or("observation_parent")?).map_err(err)?);
    let before=observed(path)?;
    if let Some(f)=held {need(before==Some(identity(&f.metadata().map_err(err)?)),"observation_held_target")?;}
    need(parent==v["target"]["parent_identity"] && json!(before)==v["target"]["before_identity"],"observation_target_identity")?;
    let out=Boundary{request:v.clone(),path:path.to_owned(),before,parent};
    if v["timing"]=="before"{out.emit("before",path,held)?;}
    Ok(Some(out))
}
impl Boundary {
    pub(super) fn after(self,path:&Path,held:Option<&File>)->NativeResult<()> {
        if self.request["timing"]=="after"{self.emit("after",path,held)?;}Ok(())
    }
    fn emit(&self,timing:&str,path:&Path,held_target:Option<&File>)->NativeResult<()> {
        need(identity(&fs::symlink_metadata(self.path.parent().ok_or("observation_parent")?).map_err(err)?)==self.parent,
            "observation_parent_changed")?;
        let target=observed(path)?;
        if let Some(f)=held_target {
            let m=f.metadata().map_err(err)?;
            need(target==Some(identity(&m)) && (!m.is_file() || m.nlink()==1),"observation_held_target")?;
        }
        if timing=="after" {
            if self.request["site"].as_str().is_some_and(|s|s.ends_with("_pending_create")) {
                let m=held_target.ok_or("observation_created_descriptor")?.metadata().map_err(err)?;
                need(self.before.is_none() && m.is_file() && m.uid()==rustix::process::geteuid().as_raw()
                    && m.mode()&0o7777==0o600,"observation_created_identity")?;
            } else {need(target==self.before,"observation_target_changed")?;}
        }
        let directory=PathBuf::from(text(&self.request["evidence"]["path"])?);
        // Walk every ancestor without following links. Native-private evidence
        // is separate from the operation target and cannot be an arbitrary path.
        let boundary=Path::new(text(&self.request["evidence"]["custody_root"]["path"])?);
        let boundary_pin=&self.request["evidence"]["custody_root"]["identity"];
        need(identity(&fs::symlink_metadata(boundary).map_err(err)?)==*boundary_pin,"observation_custody_changed")?;
        // Resolve from a held root directory using openat+NOFOLLOW for EVERY
        // component. Retain every parent FD, then recheck named/held pins.
        let mut held=File::open("/").map_err(err)?;
        let mut at=PathBuf::from("/");
        let mut ancestors=Vec::new();
        for component in directory.components() {
            match component {
                std::path::Component::RootDir=>(),
                std::path::Component::Normal(name)=>{
                    let next=rustix::fs::openat(&held,name,
                        rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::DIRECTORY|
                        rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC,
                        rustix::fs::Mode::empty()).map_err(err)?;
                    held=File::from(next);at.push(name);
                },
                _=>return Err("observation_evidence_path".into()),
            }
            let m=held.metadata().map_err(err)?;let pin=identity(&m);
            ancestor_policy(&at,&pin,at.starts_with(boundary),rustix::process::geteuid().as_raw())?;
            need(identity(&fs::symlink_metadata(&at).map_err(err)?)==pin,"observation_evidence_parent_changed")?;
            if at==boundary {need(pin==*boundary_pin,"observation_custody_changed")?;}
            ancestors.push((at.clone(),held.try_clone().map_err(err)?,pin));
        }
        let m=held.metadata().map_err(err)?;
        need(m.uid()==rustix::process::geteuid().as_raw() && m.mode()&0o7777==0o700
            && identity(&m)==self.request["evidence"]["identity"]
            && identity(&fs::symlink_metadata(&directory).map_err(err)?)==identity(&m),"observation_evidence_identity")?;
        let raw=canonical(&json!({"schema":"climax.controller-native-observation-hit/1",
            "request_sha256":hash(&canonical(&self.request)?),"request":self.request,
            "timing":timing,"call_returned_success":timing=="after","before_identity":self.before,
            "observed_path":path,"observed_identity":target,"kernel_fault_injected":false}))?;
        need(raw.len() as u64<=LIMIT,"observation_receipt_bound")?;
        let fd=rustix::fs::openat(&held,"hit.json",rustix::fs::OFlags::WRONLY|rustix::fs::OFlags::CREATE|
            rustix::fs::OFlags::EXCL|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(0o600)).map_err(err)?;
        let mut f=File::from(fd);f.write_all(&raw).map_err(err)?;f.sync_all().map_err(err)?;held.sync_all().map_err(err)?;
        need(identity(&fs::symlink_metadata(&directory).map_err(err)?)==identity(&m),"observation_evidence_changed")?;
        for (p,fd,pin) in ancestors {need(identity(&fd.metadata().map_err(err)?)==pin
            && identity(&fs::symlink_metadata(p).map_err(err)?)==pin,"observation_evidence_parent_changed")?;}
        Err(err(std::io::Error::from_raw_os_error(rustix::io::Errno::IO.raw_os_error())))
    }
}

#[cfg(test)]
mod tests {
 use super::*;
 fn sample()->Value {
  let dir=json!({"dev":1,"ino":2,"uid":1000,"gid":1001,"mode":0o40700});
  json!({"schema":"climax.controller-native-observation/1","attempt":"a".repeat(32),
   "transaction_id":"original","action":"paths","intent":{"path":"/protected/intent.json","sha256":"b".repeat(64)},
   "provenance":{"plan_sha256":"f".repeat(64),"composition_sha256":"9".repeat(64)},
   "reader_sha256":"c".repeat(64),"site":"paths_retention_sync","timing":"after","errno":"EIO","context":"operation",
   "target":{"path":"/native/state","parent_identity":dir,"before_identity":dir},
   "evidence":{"path":format!("/native/controller-observation/{}","a".repeat(32)),"identity":dir,
     "custody_root":{"path":"/native","identity":{"dev":1,"ino":3,"uid":0,"gid":0,"mode":0o40755}}},
   "source":{"head":"d".repeat(40),"tree":"e".repeat(40)},"feature":FEATURE})
 }
 #[test] fn exact_request_and_absence_contract() {
  validate(&sample()).unwrap();
  let mut v=sample();v["site"]=json!("selection_floor_pending_create");v["action"]=json!("select");
  v["target"]["before_identity"]=Value::Null;validate(&v).unwrap();
  v["site"]=json!("selection_floor_pending_reopen");assert!(validate(&v).is_err());
 }
 #[test] fn malformed_and_mixed_bindings_fail_closed() {
  let mut v=sample();v["target"]["parent_identity"]["ino"]=json!(true);assert!(validate(&v).is_err());
  let mut v=sample();v["evidence"]["identity"]["mode"]=json!(0o40777);assert!(validate(&v).is_err());
  let mut v=sample();v["action"]=json!("select");assert!(validate(&v).is_err());
  let mut v=sample();v["source"]["extra"]=json!(0);assert!(validate(&v).is_err());
  let mut v=sample();v["site"]=json!("unknown");assert!(validate(&v).is_err());
 }
 #[test] fn sticky_ancestor_exception_is_exact_and_outside_boundary_only() {
  let tmp=json!({"dev":1,"ino":2,"uid":0,"gid":0,"mode":0o41777});
  ancestor_policy(Path::new("/tmp"),&tmp,false,1000).unwrap();
  assert!(ancestor_policy(Path::new("/tmp"),&tmp,true,1000).is_err());
  assert!(ancestor_policy(Path::new("/other"),&tmp,false,1000).is_err());
  let mut wrong=tmp.clone();wrong["uid"]=json!(1000);
  assert!(ancestor_policy(Path::new("/tmp"),&wrong,false,1000).is_err());
  let mut plain=tmp;plain["mode"]=json!(0o40777);
  assert!(ancestor_policy(Path::new("/tmp"),&plain,false,1000).is_err());
 }
 #[test] fn zero_build_ids_and_wrong_selected_context_refuse() {
  for field in ["head","tree"] {let mut v=sample();v["source"][field]=json!("0".repeat(40));assert!(validate(&v).is_err());}
  let mut v=sample();v["site"]=json!("selection_marker_selected_file_sync");v["action"]=json!("select");
  assert!(validate(&v).is_err());
  for name in ["selected_fresh","selected_recovered"] {v["context"]=json!(name);validate(&v).unwrap();}
  let result:NativeResult<()>=selected_context("selected_recovered",||{
    assert_eq!(CONTEXT.with(|c|c.get()),"selected_recovered");Err("controlled".into())});
  assert!(result.is_err());assert_eq!(CONTEXT.with(|c|c.get()),"operation");
 }
 #[test] fn observation_module_does_not_reinterpret_historical_sites() {
  assert!(action("paths_retained").is_err());assert!(action("selection_marker_opened").is_err());
  assert_eq!(action("paths_retention_rename").unwrap(),"paths");
  assert_eq!(action("selection_marker_pending_reopen").unwrap(),"select");
 }
}
