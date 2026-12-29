//! Read-only inspection across the existing installer's M6 activation journal.
//! This root record never grants a writer, removes a guard, or declares an
//! original operation settled. The broker still replays its actual selected SQL.
use super::*;
use crate::{keys,text,uint};
pub(super) const ACTIVATION:&str="climax.broker-migration-activation/1";

#[derive(Debug)]
pub(super) struct ActivationInspection {
    record:ProtectedRootRecord,root:PathBuf,fence:Value,
}
fn native_record(path:&Path)->Result<Value> {
    let raw=crate::read_regular(path,MAX_BRIDGE as usize)?;
    let m=fs::symlink_metadata(path).map_err(err)?;
    need(m.nlink()==1 && m.mode()&0o7777==0o600,"migration_activation_custody")?;
    let value=parse(&raw)?;need(canonical(&value)?==raw,"migration_activation_canonical")?;Ok(value)
}
impl ActivationInspection {
    pub(super) fn open(intent:&ProtectedRootRecord,root:&Path,fence:&Value)->Result<Option<Self>> {
        let path=intent.path.with_extension("activation.json");
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
            Err(e)=>return Err(err(e)),Ok(_)=>(),
        }
        let raw=crate::read_regular(&path,MAX_BRIDGE as usize)?;
        let record=ProtectedRootRecord::open_owned(&path,&raw_digest(&raw),0,ACTIVATION)?;
        let v=record.value();keys(v,&["schema","intent","bridge","original_fence","request"])?;
        need(v["intent"]==intent.reference(),"migration_activation_original_intent")?;
        keys(&v["bridge"],&["custody","path","sha256","identity"])?;
        let bridge=ProtectedBridge::open(Path::new(text(&v["bridge"]["path"])?),text(&v["bridge"]["sha256"])?)?;
        need(bridge.reference()==v["bridge"] && bridge.value()["transaction_id"]==intent.value()["transaction_id"]
            && bridge.value()["owner"]==intent.value()["owner"] && bridge.value()["reader"]==intent.value()["reader"],
            "migration_activation_bridge")?;
        keys(&v["original_fence"],&["identity","sha256"])?;
        keys(&v["original_fence"]["identity"],&["dev","ino","uid","gid","mode","links","bytes"])?;
        need(v["original_fence"]["sha256"]==raw_digest(&canonical(fence)?)
            && v["original_fence"]["sha256"]==intent.value()["lifecycle"]["fence_sha256"],
            "migration_activation_fence")?;
        let p=&v["original_fence"]["identity"];
        need(uint(&p["dev"])?==uint(&intent.value()["lifecycle"]["writer"]["dev"])?
            && uint(&p["ino"])?>0 && p["uid"]==intent.value()["source"]["root"]["uid"]
            && p["mode"]==0o100600 && p["links"]==1 && p["bytes"]==canonical(fence)?.len() as u64,
            "migration_activation_fence")?;
        let request=&v["request"];
        need(request.is_object() && request["schema"]=="climax.activation-request/1"
            && request["transaction_id"]==intent.value()["transaction_id"]
            && request["current"]==intent.value()["reader"]["release_sha256"]
            && request["candidate"]==request["current"] && request["fallback"].is_null()
            && ["active","recovery_only"].contains(&request["mode"].as_str().unwrap_or("")),
            "migration_activation_request")?;
        let tx=text(&request["transaction_id"])?;
        need(!tx.is_empty() && tx.len()<=96 && tx.bytes().all(|b|b.is_ascii_alphanumeric() || b==b'_' || b==b'-'),
            "migration_activation_request")?;
        let out=Self{record,root:root.into(),fence:fence.clone()};out.check()?;Ok(Some(out))
    }
    pub(super) fn bridge(&self)->&Value {&self.record.value()["bridge"]}
    fn activation(&self,value:&Value)->Result<String> {
        let request=&self.record.value()["request"];
        need(value["schema"]=="climax.production-activation/1" && value["root"].as_str()==self.root.to_str()
            && value["transaction_id"]==request["transaction_id"] && uint(&value["epoch"])?>0
            && ["current","candidate","fallback","mode"].iter().all(|k|value[*k]==request[*k]),
            "migration_activation_selection")?;
        Ok(raw_digest(&canonical(value)?))
    }
    pub(super) fn check(&self)->Result<()> {
        self.record.check()?;crate::private_root(&self.root)?;crate::private_root(&self.root.join("lifecycle"))?;
        let request=&self.record.value()["request"];let path=self.root.join("lifecycle/transition.json");
        match fs::symlink_metadata(&path) {
            Ok(m)=>{
                let value=native_record(&path)?;
                if value==self.fence {
                    need(super::admission::lease_identity(&m)==self.record.value()["original_fence"]["identity"],
                        "migration_activation_fence_changed")?;
                } else {
                    keys(&value,&["schema","request","old","new","previous","activation","inputs","proofs"])?;
                    need(value["schema"]=="climax.activation-transition/1" && value["request"]==*request,
                        "migration_activation_original_request")?;
                    let digest=self.activation(&value["activation"])?;
                    need(value["new"]["schema"]=="climax.installation/3"
                        && value["new"]["activation_digest"]==digest
                        && value["new"]["activation_epoch"]==value["activation"]["epoch"]
                        && value["new"]["release"]==request["current"],"migration_activation_selection")?;
                }
            },
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                // Existing activation removes its intent only after publishing
                // these exact native records. Absence alone is never completion.
                let receipt=native_record(&self.root.join("lifecycle/transactions").join(format!("{}.json",text(&request["transaction_id"])?)))?;
                keys(&receipt,&["request","result"])?;
                need(receipt["request"]==*request,"migration_activation_original_request")?;
                let value=native_record(&self.root.join("lifecycle/activation.json"))?;
                let digest=self.activation(&value)?;
                let installed=native_record(&self.root.join("installation.json"))?;
                need(installed["schema"]=="climax.installation/3" && installed["release"]==request["current"]
                    && installed["activation_digest"]==digest && installed["activation_epoch"]==value["epoch"],
                    "migration_activation_selection")?;
                let floor=native_record(&self.root.join("lifecycle/floor.json"))?;
                need(floor==json!({"schema":"climax.activation-floor/1","epoch":value["epoch"],"activation_digest":digest}),
                    "migration_activation_selection")?;
                need(receipt["result"]==json!({"schema":"climax.activation-result/1","transaction_id":request["transaction_id"],
                    "epoch":value["epoch"],"activation_digest":digest,"release":request["current"],"mode":request["mode"],
                    "durable_release":installed["durable_release"]}),"migration_activation_receipt")?;
            },
            Err(e)=>return Err(err(e)),
        }
        self.record.check()
    }
}
