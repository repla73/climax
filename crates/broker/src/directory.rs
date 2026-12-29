//! The separated host owns one private file directory per enrolled workspace.
//! Only the broker writer publishes names. An immutable object is durable before
//! the existing broker transaction compares and publishes its version and receipt.
//! No path or descriptor from a caller is used as a filesystem locator.
use crate::{broker::Broker, decisions::require, online::{host_action_authorization, host_result_key, workspace_resource}, store::DomainStore};
use climax_contracts::{Result, authorization::Time, canonical::{canonical, hex, raw_digest, unhex}};
use climax_host_channel::{Signed, online::{ActionRequest, FileAction, FILE_BYTES}};
use rustix::fs::{self, Mode, OFlags};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs::File, io::{Read,Write}, os::unix::fs::MetadataExt, path::Path};

const DIRECTORY: &str = ".climax-files";
const RECEIPT: &str = "climax.file-receipt/1";
const PAGE: usize = 16;
// Includes any unpublished objects left by interrupted transactions.
const MAX_OBJECTS: usize = 1024;
// Receipts share the broker image with operational history. Bound their
// aggregate separately from the blobs, including deletes and deduplicated
// writes. Production still accounts for the full encoded successor and all
// outstanding Book obligations before committing any change.
const MAX_RECEIPT_BYTES: usize = 256 * 1024;

fn check_budget(policy: &Value) -> Result<()> {
    let mut remaining = MAX_RECEIPT_BYTES;
    for (id, row) in policy["results"].as_object().ok_or("file_history")? {
        if row["result"]["schema"] == RECEIPT {
            let bytes = crate::execution_diagnostic::entry_bytes(id, row)?;
            remaining = remaining.checked_sub(bytes).ok_or("file_capacity")?;
        }
    }
    Ok(())
}

fn io<T,E>(_: E) -> Result<T> { Err("file_storage") }
fn check(file:&File, directory:bool, device:u64)->Result<()> {
    let m=file.metadata().or_else(io)?;
    require(m.dev()==device && m.uid()==rustix::process::geteuid().as_raw()
        && if directory {m.is_dir() && m.mode() & 0o7777 == 0o700}
           else {m.is_file() && m.nlink()==1 && m.mode() & 0o7777 == 0o600 && m.len()<=FILE_BYTES as u64},
        "file_custody")
}
fn directory(root:&Path, create:bool)->Result<File>{
    climax_ipc::private_root(root).map_err(|_|"file_custody")?;
    let flags=OFlags::DIRECTORY|OFlags::NOFOLLOW|OFlags::CLOEXEC|OFlags::RDONLY;
    let base=File::from(fs::open(root,flags,Mode::empty()).or_else(io)?);
    let device=base.metadata().or_else(io)?.dev();
    check(&base,true,device)?;
    if create {
        match fs::mkdirat(&base,DIRECTORY,Mode::from_bits_truncate(0o700)) {
            Ok(())|Err(rustix::io::Errno::EXIST)=>{},
            Err(_)=>return Err("file_storage")
        }
        base.sync_all().or_else(io)?;
    }
    let dir=File::from(fs::openat(&base,DIRECTORY,flags,Mode::empty()).or_else(io)?);
    check(&dir,true,device)?;
    Ok(dir)
}

fn load(dir:&File, digest:&str)->Result<Vec<u8>> {
    climax_contracts::schema::validate(&json!(digest),"digest")?;
    let file=File::from(fs::openat(dir,digest,OFlags::RDONLY|OFlags::NOFOLLOW|OFlags::CLOEXEC|OFlags::NONBLOCK,Mode::empty()).or_else(io)?);
    check(&file,false,dir.metadata().or_else(io)?.dev())?;
    let mut bytes=Vec::new();
    file.take(FILE_BYTES as u64+1).read_to_end(&mut bytes).or_else(io)?;
    require(bytes.len()<=FILE_BYTES && raw_digest(&bytes)==digest,"file_identity")?;
    Ok(bytes)
}

fn stage(dir:&File,digest:&str,data:&[u8])->Result<()> {
    require(data.len()<=FILE_BYTES && raw_digest(data)==digest,"file_identity")?;
    let dev=dir.metadata().or_else(io)?.dev();
    // At most one uncommitted staging name, never a selected object. A crash
    // after rename can leave a verified object usable on original resume.
    let pending=".pending";
    let flags=OFlags::NOFOLLOW|OFlags::CLOEXEC|OFlags::NONBLOCK;
    match fs::openat(dir,pending,flags|OFlags::RDONLY,Mode::empty()) {
        Ok(fd)=>{
            check(&File::from(fd),false,dev)?;
            fs::unlinkat(dir,pending,fs::AtFlags::empty()).or_else(io)?;
        }
        Err(rustix::io::Errno::NOENT)=>{},
        Err(_)=>return Err("file_custody"),
    }
    match fs::statat(dir, digest, fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => {
            require(load(dir, digest)? == data, "file_identity")?;
            return dir.sync_all().or_else(io);
        }
        Err(rustix::io::Errno::NOENT) => (),
        Err(_) => return Err("file_storage"),
    }
    let mut occupied = 0;
    for entry in fs::Dir::read_from(dir).or_else(io)? {
        let entry = entry.or_else(io)?;
        if matches!(entry.file_name().to_bytes(), b"." | b"..") { continue; }
        occupied += 1;
        require(occupied < MAX_OBJECTS, "file_capacity")?;
    }
    let mut tmp=File::from(fs::openat(dir,pending,flags|OFlags::WRONLY|OFlags::CREATE|OFlags::EXCL,Mode::from_bits_truncate(0o600)).or_else(io)?);
    check(&tmp,false,dev)?;
    tmp.write_all(data).or_else(io)?;
    tmp.sync_all().or_else(io)?;
    drop(tmp);
    match fs::renameat_with(dir,pending,dir,digest,fs::RenameFlags::NOREPLACE) {
        Ok(())=>{},
        Err(rustix::io::Errno::EXIST)=>{
            require(load(dir,digest)?==data,"file_identity")?;
            fs::unlinkat(dir,pending,fs::AtFlags::empty()).or_else(io)?;
        }
        Err(_)=>return Err("file_storage"),
    }
    dir.sync_all().or_else(io)
}

pub(crate) fn validate_receipt(key: &str, row: &Value) -> Result<Option<u64>> {
    let receipt = &row["result"];
    if receipt["schema"] != RECEIPT { return Ok(None); }
    let id = receipt["request_id"].as_str().ok_or("file_history")?;
    let name = receipt["name"].as_str().ok_or("file_history")?;
    let revision = receipt["revision"].as_u64().ok_or("file_history")?;
    climax_contracts::schema::validate(&receipt["request_id"], "id")?;
    climax_contracts::native::validate(&receipt["resource"], "resource")?;
    FileAction::Read { name: name.to_owned() }.validate()?;
    if receipt["digest"].is_null() {
        require(receipt.get("digest") == Some(&Value::Null)
            && receipt.get("bytes") == Some(&Value::Null), "file_history")?;
    } else {
        climax_contracts::schema::validate(&receipt["digest"], "digest")?;
        require(receipt["bytes"].as_u64().is_some_and(|n| n <= FILE_BYTES as u64), "file_history")?;
    }
    require(receipt.as_object().is_some_and(|v| v.len() == 8)
        && revision > 0 && receipt["resource"]["kind"] == "workspace"
        && host_result_key(&row["actor"], id)? == key
        && receipt["version"] == raw_digest(&canonical(&json!([key, row["request_digest"]]))?),
        "file_history")?;
    Ok(Some(revision))
}

fn view<'a>(policy:&'a Value, resource:&Value)->Result<BTreeMap<&'a str,&'a Value>> {
    let mut files=BTreeMap::new();
    for record in policy["results"].as_object().ok_or("file_history")?.values() {
        let r=&record["result"];
        if r["schema"]!=RECEIPT || r["resource"]!=*resource {continue;}
        let name=r["name"].as_str().ok_or("file_history")?;
        let seq=r["revision"].as_u64().ok_or("file_history")?;
        if files.get(name).is_none_or(|prev:&&Value|prev["revision"].as_u64()<Some(seq)) {
            files.insert(name,r);
        }
    }
    Ok(files)
}

impl<S: DomainStore> Broker<S> {
    pub fn file_online(&mut self, revision:u64, q:&ActionRequest, signed:&Signed,
                       content:&Value, enrollment:&Value, time:Time)->Result<Value> {
        q.validate()?;
        let action=q.file.as_ref().ok_or("schema_invalid")?;
        require(enrollment["schema"]=="climax.packaged-native-host/2"
            && workspace_resource(&enrollment["identity"]).as_ref()==Some(&q.resource),"file_scope")?;
        let root=Path::new(enrollment["workspace"].as_str().ok_or("file_scope")?);
        let digest=match action {
            FileAction::Create{digest,..}|FileAction::Replace{digest,..}=>Some(digest),
            _=>None,
        };
        let body=if let Some(digest)=digest {
            let encoded=content.as_str().filter(|s|s.len()<=FILE_BYTES*2).ok_or("bounds_exceeded")?;
            let bytes=unhex(encoded)?;
            require(raw_digest(&bytes)==*digest,"file_identity")?;
            Some(bytes)
        }else{require(content.is_null(),"schema_invalid")?;None};
        self.store_mut().transaction(revision, |s| {
            let p=s.native_policy.as_mut().ok_or("not_initialized")?;
            let a=host_action_authorization(p,q,signed,time)?;
            let effect = if q.action == "files.write" { "workspace_mutate" } else { "observe" };
            let mut identity = enrollment["identity"].clone();
            let local = identity.as_object_mut().ok_or("file_scope")?;
            for key in ["principal", "principal_generation", "membership_revision", "authority_generation", "policy_epoch"] {
                local.remove(key);
            }
            require(p["profiles"].as_array().is_some_and(|rows| rows.iter().any(|r|
                r["identity"] == identity && ["ceiling", "workspace_ceiling", "run_as_ceiling"].iter().all(|k|
                    r[*k]["effects"].as_array().is_some_and(|values| values.iter().any(|v| v == effect))))),
                "file_scope")?;
            if let FileAction::Status{original}=action {
                let key=host_result_key(&a.actor["subject"],original)?;
                let old=&p["results"][key];
                require(old["actor"]==a.actor["subject"] && old["result"]["schema"]==RECEIPT
                    && old["result"]["resource"]==q.resource && old["result"]["request_id"]==*original,
                    "file_unconfirmed")?;
                return Ok(old["result"].clone());
            }
            let key=host_result_key(&a.actor["subject"],&q.request_id)?;
            if let Some(old)=p["results"].get(&key) {
                require(old["actor"]==a.actor["subject"] && old["request_digest"]==a.request_digest
                    && old["result"]["schema"]==RECEIPT,"retry_conflict")?;
                return Ok(old["result"].clone());
            }
            let files=view(p,&q.resource)?;
            let live=|r:&&Value|!r["digest"].is_null();
            let (name, expected)=match action {
                FileAction::Status{..}=>return Err("schema_invalid"),
                FileAction::List{prefix,after}=>{
                    let entries:Vec<_>=files.iter().filter(|(k,r)|k.starts_with(prefix) && **k>after.as_str() && live(r))
                        .take(PAGE+1).map(|(k,r)|json!({"name":k,"version":r["version"],"digest":r["digest"],"bytes":r["bytes"]})).collect();
                    return Ok(json!({"request_id":q.request_id,"resource":q.resource,
                        "more":entries.len()>PAGE,"entries":&entries[..entries.len().min(PAGE)]}));
                }
                FileAction::Read{name}=>{
                    let r=files.get(name.as_str()).copied().filter(live).ok_or("file_missing")?;
                    let bytes=load(&directory(root,false)?,r["digest"].as_str().ok_or("file_history")?)?;
                    require(r["bytes"]==bytes.len(),"file_identity")?;
                    return Ok(json!({"request_id":q.request_id,"resource":q.resource,"name":name,
                        "version":r["version"],"digest":r["digest"],"content_hex":hex(&bytes)}));
                }
                FileAction::Create{name,..}=>(name,None),
                FileAction::Replace{name,expected,..}|FileAction::Delete{name,expected}=>(name,Some(expected)),
            };
            let prior=files.get(name.as_str()).copied().filter(live);
            require(match expected {
                Some(expected)=>prior.is_some_and(|r|r["version"]==*expected),
                None=>prior.is_none(),
            },"file_conflict")?;
            let dir=directory(root,prior.is_none())?;
            if let Some(old)=prior {
                load(&dir,old["digest"].as_str().ok_or("file_history")?)?;
            }
            let version=raw_digest(&canonical(&json!([key,a.request_digest]))?);
            let result=json!({"schema":RECEIPT,"resource":q.resource,"request_id":q.request_id,
                "name":name,"revision":revision.checked_add(1).ok_or("bounds_exceeded")?,
                "version":version,"digest":digest,"bytes":body.as_ref().map(Vec::len)});
            p["results"][key]=json!({"actor":a.actor["subject"],"request_digest":a.request_digest,"result":result});
            check_budget(p)?;
            p["last_now_ms"]=json!(time.now_ms);
            if let (Some(data),Some(digest))=(&body,digest) {stage(&dir,digest,data)?;}
            Ok(result)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_repeated_content_is_charged_per_original() {
        let mut policy = json!({"results":{}});
        let digest = raw_digest(b"same bytes");
        for n in 0..1024 {
            let id = raw_digest(&n.to_string().into_bytes());
            let record = json!({"result":{"schema":RECEIPT, "name":"a", "request_id":id,
                "digest":digest, "bytes":10, "revision":n+1}});
            policy["results"][&id] = record;
            if check_budget(&policy) == Err("file_capacity") {
                assert!(n > 1);
                policy["results"].as_object_mut().unwrap().remove(&id);
                assert_eq!(check_budget(&policy), Ok(()));
                return;
            }
        }
        panic!("file receipts did not reach the independent limit");
    }
}
