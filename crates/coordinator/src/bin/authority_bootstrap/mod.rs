//! Private prepared custody before native genesis. No secrets in stdout/argv.
//! Reuses the shared genesis publication discipline, not its broker-only token.
use super::*;
use climax_contracts::canonical::{canonical, committed};
use climax_host_channel::{Signed,hash};
use serde::{Deserialize,Serialize};
use serde_json::{Value,json};
use std::fs::File;

const DOMAIN:&str="climax.authority-prepared-root/1";
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Custody {
    schema:String, root:String, parent_binding:String, owner_uid:u32,
    plan_sha256:String, intent:String, authority:String, display_name:String,
    public_key:Vec<u8>, signing_key_hex:String, recovery:String, setup_claim:String,
}
impl Drop for Custody {fn drop(&mut self){
    for value in [&mut self.signing_key_hex,&mut self.recovery,&mut self.setup_claim] {
        let mut bytes=std::mem::take(value).into_bytes();bytes.fill(0);
    }
}}
fn digest(value:&str)->Result<()> {require(value.len()==64 && value.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c)),"prepared_digest")}
fn binding(path:&Path)->Result<String> {private(path)?;let m=fs::metadata(path).map_err(|_|"protected_path")?;Ok(format!("{}:{}:{}",path.display(),m.dev(),m.ino()))}
fn bytes(path:&Path)->Result<Vec<u8>> { bounded_bytes(path,16384) }
fn bounded_bytes(path:&Path,limit:u64)->Result<Vec<u8>> {
    private(path)?;let m=fs::symlink_metadata(path).map_err(|_|"protected_path")?;
    require(m.is_file()&&m.nlink()==1&&m.len()<=limit,"prepared_custody")?;
    let mut file=OpenOptions::new().read(true).custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path).map_err(|_|"prepared_custody")?;
    let held=file.metadata().map_err(|_|"prepared_custody")?;
    require(held.dev()==m.dev()&&held.ino()==m.ino()&&held.nlink()==1,"prepared_custody_changed")?;
    let mut raw=Vec::new();(&mut file).take(limit+1).read_to_end(&mut raw).map_err(|_|"prepared_custody")?;
    let after=file.metadata().map_err(|_|"prepared_custody")?;
    require(raw.len() as u64==m.len()&&after.mtime_nsec()==m.mtime_nsec()&&after.ctime_nsec()==m.ctime_nsec()
        &&after.mtime()==m.mtime()&&after.ctime()==m.ctime()&&after.len()==m.len(),"prepared_custody_changed")?;
    Ok(raw)
}
fn sync_handle(file:&File,path:&Path)->Result<()> {
    #[cfg(test)] {
        SYNC_EVENTS.with(|events|events.borrow_mut().push(path.to_path_buf()));
        let failed=SYNC_FAILURE.with(|failure|{
            let mut selected=failure.borrow_mut();
            if let Some((wanted,left))=selected.as_mut() {if wanted==path {
                if *left==0 {*selected=None;return true;} *left-=1;
            }} false
        });
        if failed{return Err("prepared_test_sync_fault");}
    }
    let _=path;file.sync_all().map_err(|_|"prepared_custody")
}
fn sync(parent:&Path)->Result<()> {
    private(parent)?;
    let file=OpenOptions::new().read(true).custom_flags((rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::DIRECTORY).bits() as i32)
        .open(parent).map_err(|_|"prepared_custody")?;
    sync_handle(&file,parent)
}
/// A visible exact file is not proof that its prior fsync/rename barrier succeeded.
/// Re-establish both barriers while preserving the existing bytes and inode.
fn durable_file(path:&Path,expected:&[u8])->Result<()> {
    require(bytes(path)?==expected,"prepared_custody_mismatch")?;
    let before=fs::symlink_metadata(path).map_err(|_|"prepared_custody")?;
    let mut file=OpenOptions::new().read(true).custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path).map_err(|_|"prepared_custody")?;
    let held=file.metadata().map_err(|_|"prepared_custody")?;
    require((before.dev(),before.ino(),before.len())==(held.dev(),held.ino(),held.len())&&held.nlink()==1,"prepared_custody_changed")?;
    let mut raw=Vec::new();(&mut file).take(16385).read_to_end(&mut raw).map_err(|_|"prepared_custody")?;
    let matches=raw==expected;raw.fill(0);require(matches,"prepared_custody_changed")?;
    sync_handle(&file,path)?;
    let after=fs::symlink_metadata(path).map_err(|_|"prepared_custody")?;
    require((held.dev(),held.ino(),held.len(),held.mtime(),held.mtime_nsec(),held.ctime(),held.ctime_nsec())==
        (after.dev(),after.ino(),after.len(),after.mtime(),after.mtime_nsec(),after.ctime(),after.ctime_nsec()),"prepared_custody_changed")?;
    sync(path.parent().ok_or("protected_path")?)
}
fn write_payload(file:&mut File,path:&Path,data:&[u8])->Result<()> {
    #[cfg(test)] {
        let cut=WRITE_FAILURE.with(|failure|{
            let mut selected=failure.borrow_mut();
            if selected.as_ref().is_some_and(|(wanted,_)|wanted==path){selected.take().map(|(_,cut)|cut)}else{None}
        });
        if let Some(cut)=cut {
            file.write_all(&data[..cut.min(data.len())]).map_err(|_|"prepared_custody")?;
            return Err("prepared_custody");
        }
    }
    let _=path;file.write_all(data).map_err(|_|"prepared_custody")
}
fn write_new(path:&Path,data:&[u8])->Result<()> {
    let mut f=OpenOptions::new().write(true).create_new(true).custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .mode(0o600).open(path).map_err(|_|"prepared_custody")?;
    write_payload(&mut f,path,data)?;sync_handle(&f,path)?;sync(path.parent().ok_or("protected_path")?)
}
/// Only the exact key already recovered from verified custody may continue a
/// private same-inode prefix. Unknown first-custody randomness is never remade.
fn write_custody_known(path:&Path,wanted:&[u8])->Result<()> {
    if !path.exists(){write_new(path,wanted)?;return durable_file(path,wanted);}
    let before=fs::symlink_metadata(path).map_err(|_|"prepared_custody")?;
    let mut prefix=bytes(path)?;
    let matches=wanted.starts_with(&prefix);let length=prefix.len();prefix.fill(0);
    require(matches,"prepared_custody_mismatch")?;
    let mut file=OpenOptions::new().append(true).custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path).map_err(|_|"prepared_custody")?;
    let held=file.metadata().map_err(|_|"prepared_custody")?;
    require((held.dev(),held.ino(),held.len(),held.nlink())==(before.dev(),before.ino(),length as u64,1),"prepared_custody_changed")?;
    write_payload(&mut file,path,&wanted[length..])?;sync_handle(&file,path)?;
    durable_file(path,wanted)
}
fn rename_new(source:&Path,destination:&Path)->Result<()> {
    #[cfg(test)]
    let failure=RENAME_FAILURE.with(|f|{let mut selected=f.borrow_mut();
        if selected.as_ref().is_some_and(|(wanted,_)|wanted==destination){selected.take().map(|(_,after)|after)}else{None}});
    #[cfg(test)]
    if failure==Some(false){return Err("prepared_custody");}
    rustix::fs::renameat_with(rustix::fs::CWD,source,rustix::fs::CWD,destination,rustix::fs::RenameFlags::NOREPLACE)
        .map_err(|_|"prepared_custody")?;
    #[cfg(test)]
    if failure==Some(true){return Err("prepared_custody");}
    Ok(())
}
fn lock(path:&Path)->Result<File> {
    let file=OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32).open(path).map_err(|_|"prepared_custody")?;
    private(path)?;let m=file.metadata().map_err(|_|"prepared_custody")?;
    require(m.is_file()&&m.nlink()==1&&m.len()==0,"prepared_custody")?;
    file.try_lock().map_err(|_|"prepared_busy")?;
    sync_handle(&file,path)?;sync(path.parent().ok_or("protected_path")?)?;Ok(file)
}
fn load(path:&Path,root:&Path,plan:Option<&str>)->Result<(Custody,SigningKey,String)> {
    let mut raw=bytes(path)?;let fingerprint=hash(&raw);
    let value:Custody=serde_json::from_value(committed(&raw)?).map_err(|_|"prepared_custody")?;raw.fill(0);
    require(value.schema=="climax.authority-prepared-custody/1" && value.root==root.to_string_lossy()
        && value.parent_binding==binding(root.parent().ok_or("protected_path")?)?
        && value.owner_uid==rustix::process::geteuid().as_raw()
        && plan.is_none_or(|p|p==value.plan_sha256),"prepared_custody_mismatch")?;
    digest(&value.plan_sha256)?;
    require([&value.intent,&value.authority].iter().all(|v|v.len()==32&&v.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c)))&&value.display_name.len()<=256&&!value.display_name.trim().is_empty(),"prepared_custody")?;
    let mut raw=unhex(&value.signing_key_hex)?;let key=SigningKey::from_pkcs8(&raw);raw.fill(0);let key=key?;
    require(key.public_key()==value.public_key,"prepared_custody_mismatch")?;
    secret(&json!(value.recovery))?;secret(&json!(value.setup_claim))?;
    Ok((value,key,fingerprint))
}
fn receipt(c:&Custody,fingerprint:&str)->Value {json!({"schema":"climax.authority-prepared-receipt/1",
    "root":c.root,"authority":c.authority,"public_key":c.public_key,"plan_sha256":c.plan_sha256,
    "intent":c.intent,"custody_sha256":fingerprint})}
fn paths(root:&Path,custody:&Path)->Result<()> {
    require(root.is_absolute()&&custody.is_absolute()&&!custody.starts_with(root)
        && root.parent().is_some()&&custody.parent().is_some(),"prepared_path")?;
    private(root.parent().unwrap())?;private(custody.parent().unwrap())?;
    require([root.to_path_buf(),custody.to_path_buf(),custody.with_extension("lock"),custody.with_extension("pending")]
        .iter().collect::<std::collections::BTreeSet<_>>().len()==4,"prepared_path_collision")?;
    require(root.file_name().is_some()&&root.to_string_lossy().len()<4096,"prepared_path")
}
pub(super) fn prepare(root:&Path,custody:&Path,input:&Value)->Result<Value> {
    paths(root,custody)?;
    require(input.as_object().is_some_and(|v|v.len()==2&&v.contains_key("plan_sha256")&&v.contains_key("display_name")),"schema_invalid")?;
    let plan=input["plan_sha256"].as_str().ok_or("schema_invalid")?;digest(plan)?;
    let display=input["display_name"].as_str().ok_or("schema_invalid")?;
    require(!display.trim().is_empty()&&display.len()<=256,"schema_invalid")?;
    let _lease=lock(&custody.with_extension("lock"))?;
    let pending=custody.with_extension("pending");
    if custody.exists() {
        let (saved,_,fingerprint)=load(custody,root,Some(plan))?;
        require(saved.display_name==display,"prepared_custody_mismatch")?;
        let mut raw=bytes(custody)?;let durable=durable_file(custody,&raw);raw.fill(0);durable?;
        if pending.exists(){require(bytes(&pending)?==bytes(custody)?,"prepared_pending_conflict")?;fs::remove_file(&pending).map_err(|_|"prepared_custody")?;sync(custody.parent().unwrap())?;}
        return Ok(receipt(&saved,&fingerprint));
    }
    require(!root.exists(),"fresh_root_required")?;
    if pending.exists(){let (saved,_,_)=load(&pending,root,Some(plan)).map_err(|_|"prepared_initial_custody_unavailable")?;require(saved.display_name==display,"prepared_custody_mismatch")?;}
    else {
        let document=aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).map_err(|_|"crypto")?;
        let signing=SigningKey::from_pkcs8(document.as_ref())?;
        let c=Custody{schema:"climax.authority-prepared-custody/1".into(),root:root.to_string_lossy().into_owned(),parent_binding:binding(root.parent().unwrap())?,
            owner_uid:rustix::process::geteuid().as_raw(),plan_sha256:plan.into(),intent:hex(&Secret::random()?.expose()[..16]),
            authority:hex(&Secret::random()?.expose()[..16]),display_name:display.into(),public_key:signing.public_key(),
            signing_key_hex:hex(document.as_ref()),recovery:hex(Secret::random()?.expose()),setup_claim:hex(Secret::random()?.expose())};
        let mut raw=canonical(&serde_json::to_value(&c).map_err(|_|"schema_invalid")?)?;write_new(&pending,&raw)?;raw.fill(0);
    }
    let mut raw=bytes(&pending)?;let durable=durable_file(&pending,&raw);raw.fill(0);durable?;
    fault("after_custody_pending")?;
    rename_new(&pending,custody)?;sync(custody.parent().unwrap())?;
    fault("after_custody")?;
    let (saved,_,fingerprint)=load(custody,root,Some(plan))?;Ok(receipt(&saved,&fingerprint))
}

fn root_intent(root:&Path,observed:&Path,saved:&Custody,fingerprint:&str)->Result<Value> {
    private(observed)?;let m=fs::metadata(observed).map_err(|_|"protected_path")?;
    Ok(json!({"schema":DOMAIN,"intent":saved.intent,"authority":saved.authority,"public_key":saved.public_key,
        "root_binding":format!("{}:{}:{}",root.display(),m.dev(),m.ino()),"custody_sha256":fingerprint,"plan_sha256":saved.plan_sha256}))
}
fn verify_root(root:&Path,saved:&Custody,key:&SigningKey,fingerprint:&str)->Result<Value> {
    let intent=root_intent(root,root,saved,fingerprint)?;
    let signed:Signed=serde_json::from_value(committed(&bytes(&root.join("SETUP-INTENT"))?)?).map_err(|_|"prepared_root_unbound")?;
    require(signed.verify::<Value>(DOMAIN,&key.public_key())?==intent,"prepared_root_unbound")?;Ok(intent)
}
fn prepared_root(root:&Path,saved:&Custody,key:&SigningKey,fingerprint:&str)->Result<Value> {
    let stage=root.with_file_name(format!(".{}-{}",root.file_name().ok_or("prepared_path")?.to_string_lossy(),saved.intent));
    if root.exists(){
        require(!stage.exists(),"prepared_pending_conflict")?;
        let intent=verify_root(root,saved,key,fingerprint)?;
        durable_file(&root.join("SETUP-INTENT"),&bytes(&root.join("SETUP-INTENT"))?)?;
        sync(root.parent().unwrap())?;
        require(verify_root(root,saved,key,fingerprint)?==intent,"prepared_root_unbound")?;return Ok(intent);
    }
    if !stage.exists(){
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&stage).map_err(|_|"prepared_root_unbound")?;
    }
    private(&stage)?;sync(&stage)?;sync(stage.parent().unwrap())?;fault("after_root_reservation")?;
    for entry in fs::read_dir(&stage).map_err(|_|"protected_path")? {
        let entry=entry.map_err(|_|"protected_path")?;
        require(entry.file_name()=="SETUP-INTENT"||entry.file_name()=="SETUP-INTENT.pending","prepared_root_unbound")?;
    }
    let intent=root_intent(root,&stage,saved,fingerprint)?;
    let wanted=canonical(&serde_json::to_value(key.sign(DOMAIN,&intent)?).map_err(|_|"schema_invalid")?)?;
    let marker=stage.join("SETUP-INTENT");let pending=stage.join("SETUP-INTENT.pending");
    if marker.exists(){require(bytes(&marker)?==wanted&&!pending.exists(),"prepared_root_unbound")?;}
    else {
        if pending.exists(){
            let original=fs::symlink_metadata(&pending).map_err(|_|"prepared_root_unbound")?;
            let before=bytes(&pending)?;require(wanted.starts_with(&before),"prepared_root_unbound")?;
            let mut file=OpenOptions::new().append(true).custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32).open(&pending).map_err(|_|"prepared_root_unbound")?;
            let held=file.metadata().map_err(|_|"prepared_root_unbound")?;
            require((held.dev(),held.ino(),held.len(),held.nlink())==(original.dev(),original.ino(),before.len() as u64,1),"prepared_root_unbound")?;
            write_payload(&mut file,&pending,&wanted[before.len()..])?;sync_handle(&file,&pending)?;
        }else{write_new(&pending,&wanted)?;}
        durable_file(&pending,&wanted)?;
        fault("after_root_proof")?;
        rename_new(&pending,&marker)?;
        sync(&stage)?;
    }
    durable_file(&marker,&wanted)?;
    fault("before_root_publication")?;
    rename_new(&stage,root)?;
    sync(root.parent().unwrap())?;fault("after_root_publication")?;verify_root(root,saved,key,fingerprint)
}
pub(super) fn initialize(root:&Path,custody:&Path,input:&Value)->Result<Value> {
    paths(root,custody)?;
    require(input.as_object().is_some_and(|v|v.len()==2&&v.contains_key("custody_sha256")&&v.contains_key("clock_uncertainty_ms")),"schema_invalid")?;
    let expected=input["custody_sha256"].as_str().ok_or("schema_invalid")?;digest(expected)?;
    let uncertainty=input["clock_uncertainty_ms"].as_u64().ok_or("schema_invalid")?;
    let _lease=lock(&custody.with_extension("lock"))?;
    let (saved,key,fingerprint)=load(custody,root,None)?;require(fingerprint==expected,"prepared_custody_mismatch")?;
    let mut custody_raw=bytes(custody)?;let durable=durable_file(custody,&custody_raw);custody_raw.fill(0);durable?;
    let intent=prepared_root(root,&saved,&key,&fingerprint)?;
    for entry in fs::read_dir(root).map_err(|_|"protected_path")? {let entry=entry.map_err(|_|"protected_path")?;
        require(["SETUP-INTENT","signing.pk8","data","protection","GENESIS","GENESIS.pending"].iter().any(|name|entry.file_name()==*name),"prepared_root_changed")?;}
    let signing_path=root.join("signing.pk8");let mut raw=unhex(&saved.signing_key_hex)?;
    let durable=write_custody_known(&signing_path,&raw);raw.fill(0);durable?;
    let recovery=secret(&json!(saved.recovery))?;let claim=secret(&json!(saved.setup_claim))?;
    let (stream,_)=UnixStream::pair().map_err(|_|"authentication")?;let peer=LocalPeer::from_stream(&stream)?;
    fault("before_genesis")?;
    let mut core=ControlAuthority::create_prepared(&root.join("data"),&root.join("protection"),&peer,
        key.clone(),Box::new(ReleasedProviders),&saved.authority,&recovery,&intent)?;
    fault("after_genesis")?;
    let owner=core.setup_prepared(&peer,&saved.authority,&recovery,&saved.intent,&claim,&saved.display_name,now(uncertainty)?)?;
    fault("after_owner")?;
    let mut result=receipt(&saved,&fingerprint);result["owner"]=serde_json::to_value(owner).map_err(|_|"schema_invalid")?;
    result["floor"]=serde_json::to_value(core.floor()).map_err(|_|"schema_invalid")?;
    fault("before_publication")?;Ok(result)
}
#[cfg(test)]
thread_local! {static FAULT:std::cell::Cell<Option<&'static str>>=const{std::cell::Cell::new(None)};}
#[cfg(test)]
thread_local! {
    static SYNC_FAILURE:std::cell::RefCell<Option<(std::path::PathBuf,usize)>>=const{std::cell::RefCell::new(None)};
    static SYNC_EVENTS:std::cell::RefCell<Vec<std::path::PathBuf>>=const{std::cell::RefCell::new(Vec::new())};
    static WRITE_FAILURE:std::cell::RefCell<Option<(std::path::PathBuf,usize)>>=const{std::cell::RefCell::new(None)};
    static RENAME_FAILURE:std::cell::RefCell<Option<(std::path::PathBuf,bool)>>=const{std::cell::RefCell::new(None)};
}
fn fault(stage:&str)->Result<()> {#[cfg(test)]{if FAULT.with(|f|f.get()==Some(stage)){return Err("prepared_test_fault");}}let _=stage;Ok(())}

/// Pure native structural/ceiling meet. No store or permission is created.
pub(super) fn check_maximum(input:&Value)->Result<Value> {
    require(input.as_object().is_some_and(|v|v.len()==1&&v.contains_key("profiles")),"schema_invalid")?;
    let rows=input["profiles"].as_array().ok_or("schema_invalid")?;
    require(!rows.is_empty()&&rows.len()<=64,"bounds_exceeded")?;
    let mut identities=std::collections::BTreeSet::new();let mut bounds=Vec::new();
    for row in rows {
        let profile:climax_coordinator::control::installed_profile::NativeProfile=serde_json::from_value(row.clone()).map_err(|_|"schema_invalid")?;
        let fields=["host_ref","host_generation","workspace","run_as","profile","broker"];
        require(profile.identity.as_object().is_some_and(|v|v.len()==fields.len()&&fields.iter().all(|f|v.contains_key(*f))),"schema_invalid")?;
        let mut identity=profile.identity.clone();
        // Same structural sentinel as the native broker. It is never persisted
        // or used as an actor; the real principal comes from native owner setup.
        identity["principal"]=json!({"schema":"climax.native-subject/1","authority_id":"00000000000000000000000000000000","principal_id":"00000000000000000000000000000000"});
        for name in ["principal_generation","policy_epoch","membership_revision","authority_generation"]{identity[name]=json!("1");}
        climax_contracts::native::validate(&identity,"identity")?;
        require(identities.insert(canonical(&profile.identity)?),"ambiguous_profile")?;
        let bound=climax_contracts::authorization::intersect(&profile.ceiling,&[profile.workspace_ceiling,profile.run_as_ceiling])?;
        require(bound["run_as"]==identity["run_as"]["ref"]&&bound["profile_digest"]==identity["profile"]["policy_digest"]
            &&bound["scope"]["host_ref"]==identity["host_ref"],"binding_mismatch")?;
        if bound["scope"]["kind"]=="workspace" {require(bound["scope"]["workspace_ref"]==identity["workspace"]["ref"],"binding_mismatch")?;}
        bounds.push(bound);
    }
    Ok(json!({"profiles_sha256":hash(&canonical(&input["profiles"])?),"bounds":bounds}))
}

fn prepared_request_id(value:&Value,intent:&str,revision:u64,begin:bool)->bool {
    let Some(id)=value.as_str()else{return false;};
    // Current prepared attempts commit the full approved review digest without
    // exceeding the native scalar length. No historical-attempt adapter.
    let prefix=format!("{intent}-h-{revision}-");
    id.strip_prefix(&prefix).and_then(|v|v.strip_suffix(if begin{"-b"}else{"-r"}))
        .is_some_and(|v|digest(v).is_ok())
}
fn command_allowed(plan:&Value,saved:&Custody,owner:&str,command:&Value,host:Option<&Value>)->Result<()> {
    require(plan["schema"]=="climax.bootstrap-plan/1"&&plan["installation"]["layout"]["authority_root"]==saved.root
        &&plan["choices"]["display_name"]==saved.display_name&&hash(&canonical(plan)?)==saved.plan_sha256,"prepared_custody_mismatch")?;
    match command["command"].as_str() {
        Some("status")=>Ok(()),
        Some("inspect")=>require(["enrollment","principals","hosts","installation"].contains(&command["view"].as_str().unwrap_or(""))
            &&command["principal"].is_null()&&command["after"].is_null(),"prepared_operation_denied"),
        Some("manage")=>{
            let h=host.ok_or("prepared_host_custody")?;
            let target=json!({"host_ref":plan["identity"]["host_ref"],"host_generation":plan["identity"]["host_generation"],
                "broker_ref":plan["identity"]["broker"]["ref"],"broker_generation":plan["identity"]["broker"]["generation"]});
            require(h["schema"]=="climax.host-prepared-custody/1"&&h["plan_sha256"]==saved.plan_sha256
                &&h["authority"]==saved.authority&&h["authority_public_key"]==json!(saved.public_key)
                &&h["principal"]==owner&&h["target"]==target,"prepared_host_custody")?;
            check_maximum(&json!({"profiles":plan["profiles"]}))?;
            let revision=command["expected_revision"].as_u64().ok_or("schema_invalid")?;
            let mutation=&command["mutation"];
            match mutation["operation"].as_str() {
                Some("begin_host_enrollment")=>{
                    require(prepared_request_id(&command["request_id"],&saved.intent,revision,true)
                        &&mutation["target"]==target&&mutation["evidence_key"]==h["evidence_key"],"prepared_operation_denied")
                },
                Some("register_host")=>{
                    let original=revision.checked_sub(1).ok_or("prepared_operation_denied")?;
                    let registration=&mutation["registration"];let enrollment=&registration["enrollment"];
                    let certificate=unhex(h["certificates"]["host.der"].as_str().ok_or("prepared_host_custody")?)?;
                    require(prepared_request_id(&command["request_id"],&saved.intent,original,false)
                        &&registration["evidence_key"]==h["evidence_key"]&&registration["channel_fingerprint"]==hash(&certificate)
                        &&registration["supported_modes"]==json!(["online"])
                        &&enrollment["schema"]=="climax.host-enrollment/3"&&enrollment["target"]==target
                        &&enrollment["local_ceiling_digest"]==hash(&canonical(&plan["profiles"])? )
                        &&enrollment["legacy_bootstrap"].is_null()&&enrollment["mode"]=="online"
                        &&enrollment["supported_contracts"]==json!(["climax.control-policy-update/1"]),"prepared_operation_denied")
                },
                _=>Err("prepared_operation_denied"),
            }
        },
        _=>Err("prepared_operation_denied"),
    }
}
fn completed_challenge_allowed(plan:&Value,command:&Value,hosts:&Value)->Result<()> {
    require(hosts["next"].is_null(),"prepared_operation_denied")?;
    for row in hosts["items"].as_array().ok_or("prepared_operation_denied")? {
        if row["id"]==plan["identity"]["host_ref"] {
            // Completed bootstrap permits only its original native receipt.
            let revision=command["expected_revision"].as_u64().ok_or("schema_invalid")?;
            require(row["value"]["registration"]["enrollment"]["policy"]["control_revision"]==revision.checked_add(1).ok_or("prepared_operation_denied")?.to_string(),"prepared_operation_denied")?;
        }
    }
    Ok(())
}
// Read only the authenticated owner's registration outcome for this persisted
// review. Neither a caller-selected receipt ID nor its payload crosses this API.
fn registration_probe(custody:&Path,saved:&Custody,plan:&Value,command:&Value)->Result<(String,u64,String)> {
    require(command.as_object().is_some_and(|v|v.len()==3),"schema_invalid")?;
    let attempt=command["attempt"].as_str().ok_or("schema_invalid")?;
    require(attempt.len()==32 && attempt.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c)),"schema_invalid")?;
    let expected=command["review_sha256"].as_str().ok_or("schema_invalid")?;
    digest(expected)?;
    let directory=custody.parent().ok_or("prepared_path")?.join("setup");
    private(&directory)?;
    let raw=bounded_bytes(&directory.join(format!("host-review-{attempt}.json")),262144)?;
    let review=committed(&raw)?;
    let identity=&plan["identity"];
    let target=json!({"host_ref":identity["host_ref"],"host_generation":identity["host_generation"],
        "broker_ref":identity["broker"]["ref"],"broker_generation":identity["broker"]["generation"]});
    require(hash(&raw)==expected && review["schema"]=="climax.host-bootstrap-review/1"
        && review["review_attempt"]==attempt && review["plan_sha256"]==saved.plan_sha256
        && review["authority"]==saved.authority && review["target"]==target,"prepared_custody_mismatch")?;
    let revision=review["revision"].as_u64().ok_or("schema_invalid")?;
    let principal=review["principal"].as_str().ok_or("schema_invalid")?.to_owned();
    Ok((principal,revision,expected.to_owned()))
}

pub(super) fn control(root:&Path,custody:&Path,input:&Value)->Result<Value> {
    paths(root,custody)?;
    require(input.as_object().is_some_and(|v|v.len()==2&&v.contains_key("plan")&&v.contains_key("command")),"schema_invalid")?;
    let _lease=lock(&custody.with_extension("lock"))?;
    let(saved,key,fingerprint)=load(custody,root,None)?;
    // This path never creates a root or recovers genesis implicitly.
    verify_root(root,&saved,&key,&fingerprint)?;
    // Check the plan and operation allowlist before any source writer opens.
    let plan=&input["plan"];let command=&input["command"];
    require(hash(&canonical(plan)?)==saved.plan_sha256,"prepared_custody_mismatch")?;
    let(stream,_)=UnixStream::pair().map_err(|_|"authentication")?;let peer=LocalPeer::from_stream(&stream)?;
    let uncertainty=plan["choices"]["clock_uncertainty_ms"].as_u64().ok_or("untrusted_time")?;
    let time=now(uncertainty)?;
    if command["command"]=="host_registration_status" {
        let (principal,revision,review_sha)=registration_probe(custody,&saved,plan,command)?;
        return ControlAuthority::prepared_registration_observed(&root.join("data"),&root.join("protection"),&key,&peer,
            &saved.authority,&secret(&json!(saved.recovery))?,&saved.intent,&secret(&json!(saved.setup_claim))?,
            &saved.display_name,&principal,revision,&review_sha,time);
    }
    require(["status","inspect","manage"].contains(&command["command"].as_str().unwrap_or("")),"prepared_operation_denied")?;
    let host=if command["command"]=="manage"{Some(committed(&bytes(&custody.with_file_name("host-custody.json"))?)?)}else{None};
    let provisional_owner=host.as_ref().and_then(|h|h["principal"].as_str()).unwrap_or("");
    command_allowed(plan,&saved,provisional_owner,command,host.as_ref())?;
    let request=|body:Value|serde_json::from_value::<climax_coordinator::control::service::Request>(json!({"schema":"climax.control-service/1","session":null,"body":body})).map_err(|_|"schema_invalid");
    let incoming=request(command.clone())?;
    let mut core=ControlAuthority::open(&root.join("data"),&root.join("protection"),key,Box::new(ReleasedProviders))?;
    let status=core.dispatch(&peer,Lane::Local,request(json!({"command":"status"}))?,time)?;
    require(status["installation"]["initialized"]==true,"prepared_owner_required")?;
    let owner=core.setup_prepared(&peer,&saved.authority,&secret(&json!(saved.recovery))?,&saved.intent,
        &secret(&json!(saved.setup_claim))?,&saved.display_name,time)?;
    let owner=owner.object_ids.first().ok_or("prepared_owner_required")?;
    command_allowed(plan,&saved,owner,command,host.as_ref())?;
    if command["command"]=="manage"&&command["mutation"]["operation"]=="begin_host_enrollment" {
        let hosts=core.dispatch(&peer,Lane::Local,request(json!({"command":"inspect","view":"hosts","principal":null,"after":null}))?,time)?;
        completed_challenge_allowed(plan,command,&hosts)?;
    }
    core.dispatch(&peer,Lane::Local,incoming,time)
}

#[cfg(test)]
mod tests;
