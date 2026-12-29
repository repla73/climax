//! Side-effect-free consumer validation for an explicitly reviewed root update.
//! This is not an admission, installer, policy publisher or execution entrance.
use super::{keys, launcher::validate_policy};
use crate::{Result, need};
use climax_contracts::{authorization, canonical::{canonical, committed, raw_digest}};
use serde_json::{Value, json};
use std::io::{Read, Write};

const POLICY_LIMIT:usize=1_048_576;
const REQUEST_LIMIT:usize=2*POLICY_LIMIT+1024;

pub fn check(old:&Value,new:&Value,operation:&str)->Result<Value> {
    need(["enable","disable","narrow"].contains(&operation),"admin_update_operation")?;
    let old_raw=canonical(old)?;let new_raw=canonical(new)?;
    need(old_raw.len()<=POLICY_LIMIT&&new_raw.len()<=POLICY_LIMIT,"admin_update_bounds")?;
    validate_policy(old)?;validate_policy(new)?;
    let old_enabled=old["enabled"]==true;let new_enabled=new["enabled"]==true;
    need(match operation {
        "enable"=>!old_enabled&&new_enabled,
        "disable"=>!new_enabled&&old["installation"]["ceiling"]==new["installation"]["ceiling"],
        "narrow"=>old_enabled||!new_enabled,
        _=>false,
    },"admin_update_operation")?;
    // Retain every independently installed image, activation, target and durable
    // owner pin. Do not normalize stale policy into current state or permit a
    // target migration under the name of a ceiling reduction.
    let mut permitted=old.clone();
    permitted["enabled"]=new["enabled"].clone();
    permitted["installation"]["enabled"]=new["installation"]["enabled"].clone();
    permitted["installation"]["ceiling"]=new["installation"]["ceiling"].clone();
    need(permitted==*new,"admin_update_immutable")?;
    authorization::within(&new["installation"]["ceiling"],&old["installation"]["ceiling"])?;
    Ok(json!({"valid":true,"old_sha256":raw_digest(&old_raw),"new_sha256":raw_digest(&new_raw),"operation":operation}))
}

pub(crate) fn request(raw:&[u8])->Result<Value> {
    need(!raw.is_empty()&&raw.len()<=REQUEST_LIMIT,"admin_update_bounds")?;
    let value=committed(raw)?;
    keys(&value,&["old_policy","new_policy","operation"])?;
    check(&value["old_policy"],&value["new_policy"],value["operation"].as_str().ok_or("admin_update_operation")?)
}

pub(crate) fn entry()->Result<()> {
    // In particular, the nonroot setuid broker entrance cannot select this mode.
    // No file path, owner store, current policy or process is opened here.
    need(rustix::process::getuid().is_root()&&rustix::process::geteuid().is_root(),"admin_update_root_required")?;
    let mut raw=Vec::new();std::io::stdin().take((REQUEST_LIMIT+1)as u64).read_to_end(&mut raw)?;
    let result=request(&raw)?;
    std::io::stdout().write_all(&canonical(&result)?)?;
    Ok(())
}
