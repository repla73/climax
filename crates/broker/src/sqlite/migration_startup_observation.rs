//! HOST-ONLY DRAFT. Compile only under migration-fault-observation.
//! Separate post-M6 prefix observation; never a MigrationAdmission or service.
//! Entry errors MUST terminate with a fixed label, before production::entry.
//! Pending independent review; no build/native execution performed.
use climax_ipc::{Result,need,err,migration::{ProtectedMigrationCompletion,require_root_unfenced,require_unfenced}};
use climax_contracts::canonical::canonical;
use serde_json::{Value,json};
use std::{fs::{self,File},io::{Read,Write},path::{Path,PathBuf},
    os::unix::fs::MetadataExt,sync::{Mutex,OnceLock}};
const KEY:&str="CLIMAX_CONTROLLER_STARTUP_OBSERVATION_FD";
const LIMIT:u64=16384;
static ACTIVE:OnceLock<Mutex<Option<Auth>>>=OnceLock::new();
fn text(v:&Value)->Result<&str>{v.as_str().ok_or("startup_observation_text".into())}
fn keys(v:&Value,n:&[&str])->Result<()> {let o=v.as_object().ok_or("startup_observation_fields")?;need(o.len()==n.len()&&n.iter().all(|x|o.contains_key(*x)),"startup_observation_fields")}
fn digest(raw:&[u8])->String {super::hash(raw)}
fn hex(v:&Value,n:usize)->Result<()> {let s=text(v)?;need(s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&s.bytes().any(|b|b!=b'0'),"startup_observation_digest")}
fn identity(m:&fs::Metadata)->Value {json!({"dev":m.dev(),"ino":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode()})}
fn stamp(m:&fs::Metadata)->Value {json!([identity(m),m.len(),m.nlink(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()])}
fn path(v:&Value)->Result<PathBuf>{let s=text(v)?;let p=PathBuf::from(s);need(p.is_absolute()&&!s.contains("//")&&!s.ends_with('/')&&!p.components().any(|c|matches!(c,std::path::Component::ParentDir|std::path::Component::CurDir))&&p.components().collect::<PathBuf>()==p,"startup_observation_path")?;Ok(p)}

// Pure contract functions below are called by the real entry/config path.
fn validate_mode(argv:&[String],old_fd_present:bool)->Result<()> {
 need(!old_fd_present&&argv==["--online".to_owned()],"startup_observation_mode")
}
fn validate_identity(v:&Value)->Result<()> {
 keys(v,&["dev","ino","uid","gid","mode"])?;
 for k in ["dev","ino","uid","gid","mode"] {need(v[k].as_u64().is_some(),"startup_observation_identity")?;}
 for k in ["uid","gid","mode"] {need(v[k].as_u64().unwrap()<=u32::MAX as u64,"startup_observation_identity")?;}
 need(v["ino"].as_u64().unwrap()>0,"startup_observation_identity")
}
fn match_identity(actual:&Value,expected:&Value)->Result<()> {
 validate_identity(expected)?;need(actual==expected,"startup_observation_mutation_identity")
}
fn validate_shape(v:&Value)->Result<()> {
 keys(v,&["schema","feature","attempt","transaction_id","source","reader_sha256","manifest","config_sha256","host_root","state","completion","plan","evidence","mutation"])?;
 need(v["schema"]=="climax.controller-startup-observation/1"&&v["feature"]=="migration-fault-observation","startup_observation_schema")?;
 keys(&v["source"],&["head","tree"])?;hex(&v["source"]["head"],40)?;hex(&v["source"]["tree"],40)?;hex(&v["attempt"],32)?;hex(&v["reader_sha256"],64)?;hex(&v["config_sha256"],64)?;

 let tx=text(&v["transaction_id"])?;need(!tx.is_empty()&&tx.len()<=64&&tx.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-'),"startup_observation_transaction")?;
 for k in ["manifest","completion","plan"] {keys(&v[k],&["path","sha256"])?;path(&v[k]["path"])?;hex(&v[k]["sha256"],64)?;}
 path(&v["host_root"])?;
 for k in ["state","evidence"] {keys(&v[k],&["path","identity"])?;path(&v[k]["path"])?;validate_identity(&v[k]["identity"])?;}
 let m=&v["mutation"];
 if !m.is_null() {
  keys(m,&["kind","baseline","current"])?;
  need(matches!(text(&m["kind"])?,"installation_release"|"activation_current"|"broker_floor_bridge"),"startup_observation_mutation")?;
  keys(&m["baseline"],&["path","sha256","identity"])?;keys(&m["current"],&["sha256","identity"])?;
  path(&m["baseline"]["path"])?;
  for k in ["baseline","current"] {hex(&m[k]["sha256"],64)?;validate_identity(&m[k]["identity"])?;}
 }
 Ok(())
}
fn validate_mutation(kind:&str,baseline:&Value,current:&Value)->Result<()> {
 let mut amended=baseline.clone();
 let (before,after)=match kind {
  "installation_release"=>(&baseline["release"],&current["release"]),
  "activation_current"=>(&baseline["current"],&current["current"]),
  "broker_floor_bridge"=>(&baseline["migration"]["sha256"],&current["migration"]["sha256"]),
  _=>return Err("startup_observation_mutation".into())};
 hex(before,64)?;hex(after,64)?;need(before!=after,"startup_observation_mutation_unchanged")?;
 match kind {"installation_release"=>amended["release"]=after.clone(),"activation_current"=>amended["current"]=after.clone(),"broker_floor_bridge"=>amended["migration"]["sha256"]=after.clone(),_=>unreachable!()};
 need(*current==amended,"startup_observation_mutation_scope")
}
fn validate_config(cfg:&Value,request:&Value)->Result<()> {
 need(digest(&canonical(cfg)?)==request["config_sha256"]&&cfg["state"]==request["state"]["path"],"startup_observation_config")
}

struct Held {path:PathBuf,file:File,pin:Value,raw:Vec<u8>,value:Value,parents:Vec<(PathBuf,Value)>}
impl Held {
 fn open(p:&Path,sha:&str,uid:u32,mode:u32,max:u64,json_file:bool)->Result<Self>{
  let mut parents=vec![];
  for a in p.parent().ok_or("startup_observation_parent")?.ancestors(){let m=fs::symlink_metadata(a).map_err(err)?;need(m.is_dir()&&!m.file_type().is_symlink()&&[0,uid].contains(&m.uid())&&(m.mode()&0o022==0||(a==Path::new("/tmp")&&m.uid()==0&&m.gid()==0&&m.mode()&0o7777==0o1777)),"startup_observation_ancestry")?;parents.push((a.to_owned(),identity(&m)));}
  need(fs::canonicalize(p).map_err(err)?==p,"startup_observation_alias")?;
  let before=fs::symlink_metadata(p).map_err(err)?;need(before.is_file()&&before.uid()==uid&&(uid!=0||before.gid()==0)&&before.mode()&0o7777==mode&&before.nlink()==1&&before.len()>0&&before.len()<=max,"startup_observation_custody")?;
  let mut file=File::from(rustix::fs::open(p,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC|rustix::fs::OFlags::NONBLOCK,rustix::fs::Mode::empty()).map_err(err)?);
  need(stamp(&file.metadata().map_err(err)?)==stamp(&before),"startup_observation_changed")?;
  let mut raw=vec![];Read::by_ref(&mut file).take(max+1).read_to_end(&mut raw).map_err(err)?;
  need(raw.len() as u64==before.len()&&digest(&raw)==sha,"startup_observation_hash")?;
  let value=if json_file {let v:Value=serde_json::from_slice(&raw).map_err(err)?;need(canonical(&v)?==raw,"startup_observation_canonical")?;v}else{Value::Null};
  let out=Self{path:p.into(),file,pin:stamp(&before),raw,value,parents};out.check()?;Ok(out)
 }
 fn check(&self)->Result<()> {for(p,pin)in &self.parents{need(identity(&fs::symlink_metadata(p).map_err(err)?)==*pin,"startup_observation_parent_changed")?;}need(stamp(&self.file.metadata().map_err(err)?)==self.pin&&stamp(&fs::symlink_metadata(&self.path).map_err(err)?)==self.pin,"startup_observation_changed")}
 fn reference(&self)->Result<Value>{let m=self.file.metadata().map_err(err)?;let mut i=identity(&m);i["links"]=json!(m.nlink());Ok(json!({"custody":"climax.root-custody-record/1","path":self.path,"sha256":digest(&self.raw),"identity":i}))}
}
struct Auth{request:Value,request_file:File,request_pin:Value,request_path:PathBuf,records:Vec<Held>,completion:ProtectedMigrationCompletion,state:PathBuf,state_pin:Value,evidence:File,evidence_path:PathBuf,evidence_pin:Value,evidence_parents:Vec<(PathBuf,File,Value)>,stage:&'static str,reported:bool,floor_baseline:Option<Value>}
impl Auth {
 fn check(&self)->Result<()> {
  need(stamp(&self.request_file.metadata().map_err(err)?)==self.request_pin&&stamp(&fs::metadata(&self.request_path).map_err(err)?)==self.request_pin,"startup_observation_request_changed")?;
  for r in &self.records{r.check()?;}self.completion.check()?;require_root_unfenced()?;require_unfenced(&self.state)?;
  need(identity(&fs::symlink_metadata(&self.state).map_err(err)?)==self.state_pin,"startup_observation_state_changed")?;
  for(p,fd,pin)in &self.evidence_parents {need(identity(&fs::symlink_metadata(p).map_err(err)?)==*pin&&identity(&fd.metadata().map_err(err)?)==*pin,"startup_observation_evidence_parent_changed")?;}
  need(identity(&self.evidence.metadata().map_err(err)?)==self.evidence_pin&&identity(&fs::symlink_metadata(&self.evidence_path).map_err(err)?)==self.evidence_pin,"startup_observation_evidence_changed")
 }
 fn emit(&mut self,outcome:&str,code:&str)->Result<()> {
  self.check()?;need(!self.reported,"startup_observation_repeated")?;
  let value=json!({"schema":"climax.controller-startup-observation-result/1","attempt":self.request["attempt"],"request_sha256":digest(&canonical(&self.request)?),"source":self.request["source"],"reader_sha256":self.request["reader_sha256"],"completion":self.request["completion"],"mutation":self.request["mutation"],"stage":self.stage,"outcome":outcome,"code":code,"durable_opened":false,"service_started":false,"config_scope":"persisted_prefix_inputs_with_synthetic_unused_transport"});
  let raw=canonical(&value)?;need(raw.len()<=4096,"startup_observation_report_bound")?;
  let fd=rustix::fs::openat(&self.evidence,"startup.json",rustix::fs::OFlags::WRONLY|rustix::fs::OFlags::CREATE|rustix::fs::OFlags::EXCL|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC,rustix::fs::Mode::from_raw_mode(0o600)).map_err(|_|"startup_observation_receipt_create")?;
  let mut file=File::from(fd);
  file.write_all(&raw).map_err(err)?;file.sync_all().map_err(err)?;self.evidence.sync_all().map_err(err)?;self.check()?;self.reported=true;Ok(())
 }
}
/// No-op without KEY. Invalid request never falls back to ordinary execution.
pub(crate) fn startup_entry()->Result<()> {
 let Some(rawfd)=std::env::var_os(KEY)else{return Ok(())};
 validate_mode(&std::env::args().skip(1).collect::<Vec<_>>(),std::env::var_os("CLIMAX_CONTROLLER_OBSERVATION_FD").is_some())?;
 let fdstr=rawfd.to_str().ok_or("startup_observation_fd")?;need(!fdstr.is_empty()&&fdstr.bytes().all(|b|b.is_ascii_digit()),"startup_observation_fd")?;let fd:i32=fdstr.parse().map_err(err)?;need(fd>=3,"startup_observation_fd")?;
 let proc=PathBuf::from(format!("/proc/self/fd/{fd}"));let before=fs::metadata(&proc).map_err(err)?;
 need(before.is_file()&&before.uid()==0&&before.gid()==0&&before.mode()&0o7777==0o444&&before.nlink()==1&&before.len()>0&&before.len()<=LIMIT,"startup_observation_request_custody")?;
 let mut held=File::open(&proc).map_err(err)?;need(stamp(&held.metadata().map_err(err)?)==stamp(&before),"startup_observation_request_changed")?;
 let mut raw=vec![];Read::by_ref(&mut held).take(LIMIT+1).read_to_end(&mut raw).map_err(err)?;let v:Value=serde_json::from_slice(&raw).map_err(err)?;
 need(raw.len()as u64==before.len()&&canonical(&v)?==raw&&stamp(&held.metadata().map_err(err)?)==stamp(&before),"startup_observation_request_changed")?;
 validate_shape(&v)?;
 need(option_env!("CLIMAX_OBSERVATION_SOURCE_HEAD")==Some(text(&v["source"]["head"])?)&&option_env!("CLIMAX_OBSERVATION_SOURCE_TREE")==Some(text(&v["source"]["tree"])?),"startup_observation_build")?;
 let uid=rustix::process::getuid().as_raw();need(uid!=0&&uid==rustix::process::geteuid().as_raw(),"startup_observation_owner")?;
 let exe=std::env::current_exe().map_err(err)?;let reader=Held::open(&exe,text(&v["reader_sha256"])?,0,0o555,268435456,false)?;
 let release=exe.parent().and_then(Path::parent).ok_or("startup_observation_release")?;
 need(exe==release.join("bin/climax-broker-service"),"startup_observation_executable")?;
 for key in ["manifest","completion","plan"]{keys(&v[key],&["path","sha256"])?;hex(&v[key]["sha256"],64)?;}
 need(path(&v["manifest"]["path"])?==release.join("manifest.json"),"startup_observation_manifest")?;
 let manifest=Held::open(&release.join("manifest.json"),text(&v["manifest"]["sha256"])?,0,0o444,8*1024*1024,true)?;
 let rows=manifest.value["files"].as_array().ok_or("startup_observation_manifest")?;let rows=rows.iter().filter(|r|r["path"]=="bin/climax-broker-service").collect::<Vec<_>>();
 need(rows.len()==1&&rows[0]["sha256"]==v["reader_sha256"]&&rows[0]["mode"]==0o555&&rows[0]["bytes"]==reader.raw.len(),"startup_observation_manifest_reader")?;
 let host=path(&v["host_root"])?;need(host==Path::new("/var/lib/climax/host"),"startup_observation_fixed_host")?;keys(&v["state"],&["path","identity"])?;let state=path(&v["state"]["path"])?;
 need(state==host.join("state"),"startup_observation_state_scope")?;let sm=fs::symlink_metadata(&state).map_err(err)?;
 need(sm.is_dir()&&!sm.file_type().is_symlink()&&sm.uid()==uid&&sm.mode()&0o7777==0o700&&identity(&sm)==v["state"]["identity"],"startup_observation_state_owner")?;
 let tx=text(&v["transaction_id"])?;need(!tx.is_empty()&&tx.len()<=64&&tx.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-'),"startup_observation_transaction")?;
 let cp=PathBuf::from(format!("/etc/climax/broker-migration-{tx}.completion.json"));need(path(&v["completion"]["path"])?==cp,"startup_observation_completion_path")?;
 let completion=ProtectedMigrationCompletion::open(&cp,text(&v["completion"]["sha256"])?)?;let c=completion.value();keys(c,&["schema","transaction_id","plan","intent","bridge","book","activation_sha256","installation_sha256","result","native_receipt_sha256","runtime_sha256","phase","old_history_retained"])?;
 need(c["phase"]=="M6"&&c["old_history_retained"]==true&&c["transaction_id"]==tx,"startup_observation_completion")?;
 let plan=Held::open(&path(&v["plan"]["path"])? ,text(&v["plan"]["sha256"])?,0,0o444,1048576,true)?;
 need(plan.value["schema"]=="climax.broker-storage-migration-plan/1"&&plan.value["transaction_id"]==tx&&plan.value["qualification"]["release_sha256"]==v["manifest"]["sha256"]&&c["plan"]==plan.reference()?,"startup_observation_plan")?;
 let mut records=vec![];
 let mut read_live=|kind:&str,p:PathBuf,expected:&Value,owner:u32,mode:u32|->Result<Value>{
  if !v["mutation"].is_null()&&v["mutation"]["kind"]==kind {
   let change=&v["mutation"];keys(change,&["kind","baseline","current"])?;
   keys(&change["baseline"],&["path","sha256","identity"])?;keys(&change["current"],&["sha256","identity"])?;for k in ["baseline","current"]{hex(&change[k]["sha256"],64)?;}
   need(change["baseline"]["sha256"]==*expected,"startup_observation_baseline_digest")?;
   let backup=p.parent().ok_or("startup_observation_parent")?.join(format!(".startup-{}.baseline",text(&v["attempt"])?));
   need(path(&change["baseline"]["path"])?==backup,"startup_observation_backup_scope")?;
   let baseline=Held::open(&backup,text(expected)?,owner,mode,1048576,true)?;
   let current=Held::open(&p,text(&change["current"]["sha256"])?,owner,mode,1048576,true)?;
   match_identity(&identity(&baseline.file.metadata().map_err(err)?),&change["baseline"]["identity"])?;
   match_identity(&identity(&current.file.metadata().map_err(err)?),&change["current"]["identity"])?;
   validate_mutation(kind,&baseline.value,&current.value)?;
   let result=baseline.value.clone();records.push(baseline);records.push(current);Ok(result)
  }else{let record=Held::open(&p,text(expected)?,owner,mode,1048576,true)?;let result=record.value.clone();records.push(record);Ok(result)}
 };
 if !v["mutation"].is_null(){need(matches!(text(&v["mutation"]["kind"])?,"installation_release"|"activation_current"|"broker_floor_bridge"),"startup_observation_mutation")?;}
 let activation=read_live("activation_current",host.join("lifecycle/activation.json"),&c["activation_sha256"],uid,0o600)?;
 let installed=read_live("installation_release",host.join("installation.json"),&c["installation_sha256"],uid,0o600)?;
 need(activation["current"]==v["manifest"]["sha256"]&&installed["release"]==v["manifest"]["sha256"]&&c["result"]["release"]==v["manifest"]["sha256"],"startup_observation_installed_release")?;
 let _runtime=read_live("runtime_activation",PathBuf::from("/etc/climax/completion-runtime.json"),&c["runtime_sha256"],0,0o444)?;
 let floor_baseline=if v["mutation"]["kind"]=="broker_floor_bridge" {
  let floor=read_live("broker_floor_bridge",host.join("state/broker-floor.json"),&v["mutation"]["baseline"]["sha256"],uid,0o600)?;
  need(floor["schema"]=="climax.broker-floor/2"&&floor["format"]=="climax.broker-store/2"&&floor["migration"]==c["bridge"],"startup_observation_floor_baseline")?;
  Some(floor)
 }else{None};
 drop(read_live);records.extend([reader,manifest,plan]);
 keys(&v["evidence"],&["path","identity"])?;let ep=path(&v["evidence"]["path"])?;
 need(ep==host.join("controller-startup-observation").join(text(&v["attempt"])?),"startup_observation_evidence_scope")?;
 let em=fs::symlink_metadata(&ep).map_err(err)?;need(em.is_dir()&&!em.file_type().is_symlink()&&em.uid()==uid&&em.mode()&0o7777==0o700&&identity(&em)==v["evidence"]["identity"],"startup_observation_evidence")?;
 let mut evidence_parents=vec![];let mut parent=File::open("/").map_err(err)?;let mut named=PathBuf::from("/");
 for part in ep.components().skip(1){let part=part.as_os_str().to_str().ok_or("startup_observation_path")?;
  let fd=rustix::fs::openat(&parent,part,rustix::fs::OFlags::RDONLY|rustix::fs::OFlags::DIRECTORY|rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC,rustix::fs::Mode::empty()).map_err(|_|"startup_observation_evidence_open")?;let next=File::from(fd);named.push(part);
  let m=next.metadata().map_err(err)?;need([0,uid].contains(&m.uid())&&m.mode()&0o022==0,"startup_observation_evidence_ancestry")?;
  evidence_parents.push((named.clone(),next.try_clone().map_err(err)?,identity(&m)));parent=next;
 }
 let evidence=parent;
 let auth=Auth{request:v,request_file:held,request_pin:stamp(&before),request_path:proc,records,completion,state,state_pin:identity(&sm),evidence,evidence_path:ep,evidence_pin:identity(&em),evidence_parents,stage:"entry",reported:false,floor_baseline};auth.check()?;
 ACTIVE.set(Mutex::new(Some(auth))).map_err(|_|"startup_observation_entry_repeated")?;Ok(())
}
pub(crate) fn startup_config(cfg:&Value)->Result<()> {let Some(lock)=ACTIVE.get()else{return Ok(())};let mut a=lock.lock().map_err(|_|"startup_observation_lock")?;let a=a.as_mut().ok_or("startup_observation_state")?;a.check()?;validate_config(cfg,&a.request)?;a.stage="config";Ok(())}
pub(crate) fn startup_stage(stage:&'static str)->Result<()> {let Some(lock)=ACTIVE.get()else{return Ok(())};let mut a=lock.lock().map_err(|_|"startup_observation_lock")?;let a=a.as_mut().ok_or("startup_observation_state")?;need(matches!(stage,"runtime"|"administrative"|"floor"),"startup_observation_stage")?;need(matches!((a.stage,stage),("config","runtime")|("runtime","administrative")|("administrative","floor")),"startup_observation_stage_order")?;a.check()?;a.stage=stage;Ok(())}
pub(crate) fn startup_floor_baseline(runtime:&climax_ipc::production::RuntimePin)->Result<()> {
 let Some(lock)=ACTIVE.get()else{return Ok(())};let mut a=lock.lock().map_err(|_|"startup_observation_lock")?;
 let a=a.as_mut().ok_or("startup_observation_state")?;
 need(a.stage=="administrative","startup_observation_stage_order")?;
 a.check()?;
 if let Some(floor)=a.floor_baseline.clone() {
  a.stage="baseline_auth";
  runtime.check_floor(&floor)?;
  a.check()?;
  a.stage="administrative";
 }
 Ok(())
}
pub(crate) fn startup_terminal()->Result<bool> {let Some(lock)=ACTIVE.get()else{return Ok(false)};let mut a=lock.lock().map_err(|_|"startup_observation_lock")?;let a=a.as_mut().ok_or("startup_observation_state")?;need(a.stage=="floor","startup_observation_prefix_incomplete")?;a.emit("accepted_stopped","none")?;Ok(true)}
pub(crate) fn startup_refusal(error:&str)->Result<bool> {let Some(lock)=ACTIVE.get()else{return Ok(false)};let mut a=lock.lock().map_err(|_|"startup_observation_lock")?;let code=match error{"activation_migration_floor"=>"activation_migration_floor","activation_selection"=>"activation_selection","activation_floor"=>"activation_floor","activation_transition_busy"=>"activation_transition_busy","native_selection_required"=>"native_selection_required","unready"=>"unready",_=>"unclassified"};let auth=a.as_mut().ok_or("startup_observation_state")?;let outcome=if auth.stage=="baseline_auth"{"baseline_auth_failed"}else{"refused"};auth.emit(outcome,code)?;Ok(true)}

#[cfg(test)]
mod tests {
 use super::*;
 fn pin()->Value {json!({"dev":1,"ino":2,"uid":1000,"gid":1001,"mode":33152})}
 fn request()->Value {
  let reference=json!({"path":"/fixed/record.json","sha256":"a".repeat(64)});
  json!({"schema":"climax.controller-startup-observation/1","feature":"migration-fault-observation",
   "attempt":"a".repeat(32),"transaction_id":"original-1","source":{"head":"b".repeat(40),"tree":"c".repeat(40)},
   "reader_sha256":"d".repeat(64),"manifest":reference,"config_sha256":"e".repeat(64),
   "host_root":"/var/lib/climax/host","state":{"path":"/var/lib/climax/host/state","identity":pin()},
   "completion":reference,"plan":reference,"evidence":{"path":"/fixed/evidence","identity":pin()},"mutation":null})
 }
 #[test] fn request_shape_rejects_malformed_and_zero_ids() {
  let good=request();assert!(validate_shape(&good).is_ok());
  for field in ["attempt","reader_sha256","config_sha256"] {let mut v=good.clone();v[field]=json!("0".repeat(if field=="attempt"{32}else{64}));assert!(validate_shape(&v).is_err());}
  for field in ["head","tree"] {let mut v=good.clone();v["source"][field]=json!("0".repeat(40));assert!(validate_shape(&v).is_err());}
  let mut v=good.clone();v["extra"]=json!(true);assert!(validate_shape(&v).is_err());
  let mut v=good.clone();v["state"]["identity"]["ino"]=json!(true);assert!(validate_shape(&v).is_err());
  let mut v=good;v["plan"]["path"]=json!("/fixed/../record");assert!(validate_shape(&v).is_err());
 }
 #[test] fn mode_is_exact_and_dual_fd_is_rejected() {
  assert!(validate_mode(&["--online".into()],false).is_ok());
  for args in [vec![],vec!["--paths".into()],vec!["--online".into(),"extra".into()]] {assert!(validate_mode(&args,false).is_err());}
  assert!(validate_mode(&["--online".into()],true).is_err());
 }
 #[test] fn mutations_reject_extra_changes_unknown_and_unchanged() {
  for (kind,key) in [("installation_release","release"),("activation_current","current")] {
   let mut base=json!({"preserved":7});base[key]=json!("a".repeat(64));let mut current=base.clone();current[key]=json!("b".repeat(64));
   assert!(validate_mutation(kind,&base,&current).is_ok());
   assert!(validate_mutation(kind,&base,&base).is_err());
   current["preserved"]=json!(8);assert!(validate_mutation(kind,&base,&current).is_err());
  }
  assert!(validate_mutation("runtime_activation",&json!({}),&json!({})).is_err());
  let mut v=request();v["mutation"]=json!({"kind":"runtime_activation","baseline":{},"current":{}});assert!(validate_shape(&v).is_err());
 }
 #[test] fn floor_mutation_changes_only_bridge_digest() {
  let base=json!({"schema":"climax.broker-floor/2","format":"climax.broker-store/2","revision":7,"migration":{"path":"/fixed/bridge.json","sha256":"a".repeat(64)}});
  let mut changed=base.clone();changed["migration"]["sha256"]=json!("b".repeat(64));
  assert!(validate_mutation("broker_floor_bridge",&base,&changed).is_ok());
  changed["revision"]=json!(8);assert!(validate_mutation("broker_floor_bridge",&base,&changed).is_err());
  changed=base.clone();changed["migration"]["path"]=json!("/another/bridge.json");assert!(validate_mutation("broker_floor_bridge",&base,&changed).is_err());
 }
 #[test] fn config_digest_and_state_are_both_bound() {
  let cfg=json!({"state":"/var/lib/climax/host/state","online":{"actual":true}});let mut v=request();v["config_sha256"]=json!(digest(&canonical(&cfg).unwrap()));
  assert!(validate_config(&cfg,&v).is_ok());let mut bad=cfg.clone();bad["online"]["actual"]=json!(false);assert!(validate_config(&bad,&v).is_err());
  v["state"]["path"]=json!("/another/state");assert!(validate_config(&cfg,&v).is_err());
 }
 #[test] fn held_metadata_identity_comparison_rejects_substitution() {
  let expected=pin();assert!(match_identity(&expected,&expected).is_ok());
  for key in ["dev","ino","uid","gid","mode"] {let mut changed=expected.clone();changed[key]=json!(expected[key].as_u64().unwrap()+1);assert!(match_identity(&changed,&expected).is_err());}
  let mut invalid=expected.clone();invalid["uid"]=json!(-1);assert!(match_identity(&expected,&invalid).is_err());
 }
}
