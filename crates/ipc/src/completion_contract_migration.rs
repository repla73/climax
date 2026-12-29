//! Forward-only storage-contract succession. The original gate, ledger,
//! extents, profiles and admission identities are retained. A root-sealed
//! bridge is required to replace the broker database; it is not a refund or
//! permission to rewrite an original reservation.
use super::*;
use crate::migration::{ProtectedBridge, ProtectedRootRecord};

const TRANSITION:&str="climax.completion-contract-transition/1";
pub(super) struct Inheritance {
    policies:Vec<ProtectedRootRecord>, transitions:Vec<ProtectedRootRecord>,
    bridge:Option<ProtectedBridge>,
}
fn record(reference:&Value,schema:&str)->Result<ProtectedRootRecord> {
    keys(reference,&["custody","path","sha256","identity"])?;
    let result=ProtectedRootRecord::open_owned(&path(&reference["path"])?,text(&reference["sha256"])?,0,schema)?;
    need(result.reference()==*reference,"capacity_predecessor_changed")?;Ok(result)
}
fn by_name<'a>(rows:&'a Value,name:&Value)->Result<&'a Value> {
    let rows=rows.as_array().ok_or("capacity_contract_shape")?;
    let found=rows.iter().filter(|r|r["name"]==*name).collect::<Vec<_>>();
    need(found.len()==1,"capacity_contract_ambiguous")?;Ok(found[0])
}
fn unchanged_except(old:&Value,next:&Value,allowed:&[&str])->Result<()> {
    let mut a=old.clone();let mut b=next.clone();
    for key in allowed {a.as_object_mut().ok_or("capacity_contract_shape")?.remove(*key);
        b.as_object_mut().ok_or("capacity_contract_shape")?.remove(*key);}
    need(a==b,"capacity_original_contract_changed")
}
fn extends(old:&Value,next:&Value)->Result<()> {
    let a=old.as_array().ok_or("capacity_contract_shape")?;
    let b=next.as_array().ok_or("capacity_contract_shape")?;
    need(a.iter().all(|v|b.contains(v)),"capacity_original_contract_changed")
}
// Preparation precedes final intent publication: allocation receipts are
// inputs to that immutable intent. Only this exact future leaf may be absent.
// Selected contracts and every other capacity path retain existing-path checks.
pub(super) fn transition_intent_path(transition:&Value)->Result<PathBuf> {
    if transition["kind"]!="prepare_migration" {return path(&transition["intent_path"]);}
    climax_contracts::schema::validate(&transition["transaction_id"],"id")?;
    let expected=Path::new("/etc/climax").join(format!("broker-migration-{}.json",text(&transition["transaction_id"])?));
    let selected=PathBuf::from(text(&transition["intent_path"])?);
    need(selected==expected,"capacity_contract_intent_path")?;
    let parent=selected.parent().ok_or("capacity_contract_intent_path")?;
    need(fs::canonicalize(parent).map_err(err)?==parent,"capacity_contract_intent_path")?;
    for ancestor in parent.ancestors() {
        let m=fs::symlink_metadata(ancestor).map_err(err)?;
        need(m.is_dir() && !m.file_type().is_symlink() && m.uid()==0 && m.mode()&0o022==0,
            "capacity_contract_intent_custody")?;
    }
    match fs::symlink_metadata(&selected) {
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),
        Err(e)=>return Err(err(e)),
        Ok(m)=>{
            need(m.is_file() && !m.file_type().is_symlink() && m.uid()==0 && m.nlink()==1
                && [0o400,0o444].contains(&(m.mode()&0o7777)),"capacity_contract_intent_custody")?;
            need(fs::canonicalize(&selected).map_err(err)?==selected,"capacity_contract_intent_path")?;
        }
    }
    Ok(selected)
}

fn validate_step(old:&Value,next:&Value,transition:&Value,bridge:Option<&ProtectedBridge>)->Result<()> {
    keys(transition,&["schema","kind","transaction_id","intent_path","contract_sha256","bridge"])?;
    need(transition["schema"]==TRANSITION,"capacity_contract_transition")?;
    climax_contracts::schema::validate(&transition["transaction_id"],"id")?;
    transition_intent_path(transition)?;
    let mut contract=next.clone();contract.as_object_mut().ok_or("capacity_policy")?.remove("predecessor");
    need(transition["contract_sha256"]==raw_digest(&canonical(&contract)?),"capacity_contract_digest")?;
    unchanged_except(old,next,&["predecessor","stores","profiles","qualification","legacy"])?;
    // Every original profile, including unused physical/database/logical
    // credit, stays byte-identical and addressable under its original name.
    for profile in old["profiles"].as_array().ok_or("capacity_profiles")? {
        need(by_name(&next["profiles"],&profile["name"])?==profile,"capacity_original_profile_changed")?;
    }
    let selecting=transition["kind"]=="select_migration";
    need(selecting || transition["kind"]=="prepare_migration","capacity_contract_transition")?;
    if !selecting {need(old.get("legacy")==next.get("legacy") && transition["bridge"].is_null(),"capacity_legacy_contract_changed")?;}
    else {need(next.get("legacy").is_none(),"capacity_selected_legacy_contract")?;}
    for store in old["stores"].as_array().ok_or("capacity_stores")? {
        let successor=by_name(&next["stores"],&store["name"])?;
        if store["name"]!="broker" {need(store==successor,"capacity_original_store_changed")?;continue;}
        if !selecting {
            unchanged_except(store,successor,&["data_alternatives","publication_gap","files"])?;
            extends(&store["files"],&successor["files"])?;
            if let Some(old)=store.get("data_alternatives") {extends(old,&successor["data_alternatives"])?;}
            if let Some(old)=store.get("publication_gap") {need(successor.get("publication_gap")==Some(old),"capacity_original_store_changed")?;}
        } else {
            unchanged_except(store,successor,&["data_identity","data_alternatives","publication_gap","database","files"])?;
            extends(&store["files"],&successor["files"])?;
            need(successor.get("data_alternatives").is_none() && successor.get("publication_gap").is_none(),"capacity_selected_path_alias")?;
            let bridge=bridge.ok_or("capacity_migration_bridge_required")?;let b=bridge.value();let target=&b["target"];
            need(b["transaction_id"]==transition["transaction_id"] && b["owner"]==next["broker"]
                && b["conversion"]==1 && b["phase"]=="M3" && b["source"]["path"]==store["data"]
                && ["dev","ino","uid","gid","mode"].iter().all(|name|b["source"]["root"][*name]==store["data_identity"][*name])
                && target["path"]==successor["data"] && target["root"]==successor["data_identity"]
                && target["format"]=="climax.broker-store/2"
                && successor["database"]["identity"]==target["files"]["broker.sqlite3"]
                && successor["database"]["allocation_model"]==MIGRATED_CHECKPOINT_POOL_MODEL,
                "capacity_migration_bridge_binding")?;
            for name in ["revision","sequence","claims","attempts"] {
                need(b["old_floor"][name]==target["floor"][name],"capacity_migration_floor_mapping")?;
            }
            need(b["old_floor"]["digest"]!=target["floor"]["digest"],"capacity_migration_floor_mapping")?;
        }
    }
    if selecting {need(old["stores"].as_array().ok_or("capacity_stores")?.len()==next["stores"].as_array().ok_or("capacity_stores")?.len(),"capacity_original_store_changed")?;}
    else {
        for store in next["stores"].as_array().ok_or("capacity_stores")? {
            if old["stores"].as_array().unwrap().iter().any(|s|s["name"]==store["name"]){continue;}
            need(["candidate","archive","inspection","installer"].iter().any(|name|store["name"]==*name),"capacity_migration_store")?;
        }
    }
    Ok(())
}
impl Inheritance {
    pub(super) fn load(policy:&Value)->Result<Self> {
        let mut policies:Vec<ProtectedRootRecord>=Vec::new();let mut transitions:Vec<ProtectedRootRecord>=Vec::new();let mut bridge=None;
        let mut child=policy.clone();let mut seen=std::collections::BTreeSet::new();
        while let Some(reference)=child.get("predecessor") {
            // One prepare extension and one selected conversion. Subsequent
            // code-only requalification uses the existing unchanged-Book path.
            need(policies.len()<2,"capacity_contract_chain_bound")?;
            keys(reference,&["policy","transition"])?;
            let parent=record(&reference["policy"],SCHEMA)?;
            let transition=record(&reference["transition"],TRANSITION)?;
            need(seen.insert(text(&parent.reference()["sha256"])?.to_owned()),"capacity_contract_cycle")?;
            let selecting=transition.value()["kind"]=="select_migration";
            if selecting {
                need(bridge.is_none() && policies.is_empty(),"capacity_contract_not_forward")?;
                let r=&transition.value()["bridge"];
                let opened=ProtectedBridge::open(&path(&r["path"])?,text(&r["sha256"])?)?;
                need(opened.reference()==*r,"capacity_migration_bridge_changed")?;bridge=Some(opened);
            }
            validate_step(parent.value(),&child,transition.value(),if selecting {bridge.as_ref()}else{None})?;
            if let Some(first)=transitions.first() {
                let first:&ProtectedRootRecord=first;
                need(first.value()["transaction_id"]==transition.value()["transaction_id"]
                    && first.value()["intent_path"]==transition.value()["intent_path"]
                    && !selecting,"capacity_contract_transaction_changed")?;
            }
            child=parent.value().clone();policies.push(parent);transitions.push(transition);
        }
        if policy["stores"].as_array().is_some_and(|s|s.iter().any(|s|s["database"]["allocation_model"]==MIGRATED_CHECKPOINT_POOL_MODEL)) {
            need(bridge.is_some(),"capacity_migration_bridge_required")?;
        }
        let out=Self{policies,transitions,bridge};out.check()?;Ok(out)
    }
    pub(super) fn accepts(&self,digest:&Value)->bool {self.policies.iter().any(|p|*digest==p.reference()["sha256"])}
    pub(super) fn prepares(&self)->bool {self.bridge.is_none() && !self.transitions.is_empty()}
    pub(super) fn parent(&self)->Result<&ProtectedRootRecord> {
        self.policies.first().ok_or("capacity_migration_bridge_required".into())
    }
    pub(super) fn check(&self)->Result<()> {
        for record in self.policies.iter().chain(&self.transitions) {record.check()?;}
        if let Some(bridge)=&self.bridge {bridge.check()?;}
        else if let Some(transition)=self.transitions.first() {
            let raw=crate::read_regular(Path::new(crate::migration::ROOT_GUARD),1_048_576)?;
            let guard=ProtectedRootRecord::open_owned(Path::new(crate::migration::ROOT_GUARD),&raw_digest(&raw),0,crate::migration::GUARD_SCHEMA)?;
            need(guard.value()["transaction_id"]==transition.value()["transaction_id"]
                && guard.value()["intent"]==transition.value()["intent_path"],"capacity_original_migration_required")?;
        }
        Ok(())
    }
    pub(super) fn selected(&self)->Result<(&ProtectedRootRecord,&ProtectedBridge)> {
        let transition=self.transitions.first().ok_or("capacity_migration_bridge_required")?;
        need(transition.value()["kind"]=="select_migration","capacity_migration_bridge_required")?;
        Ok((transition,self.bridge.as_ref().ok_or("capacity_migration_bridge_required")?))
    }
}

impl Book {
    /// A migration has no subprocess stdout/stderr owner to settle. Retire
    /// only this storage original using the genuine root M6 receipt, without
    /// inventing terminal/EOF facts for any retained command reservation.
    pub(super) fn retire_migration(&self,completion:&ProtectedRootRecord)->Result<Value> {
        need(rustix::process::getuid().is_root() && rustix::process::geteuid().is_root(),
            "capacity_real_installer_required")?;
        completion.check()?;self.check()?;
        let (transition,bridge)=self.inheritance.selected()?;
        let value=completion.value();
        keys(value,&["schema","transaction_id","plan","intent","bridge","book","activation_sha256","installation_sha256",
            "result","native_receipt_sha256","runtime_sha256","phase","old_history_retained"])?;
        let intent=record(&value["intent"],crate::migration::INTENT)?;
        let original=&intent.value()["capacity"]["original"];
        need(value["schema"]=="climax.broker-storage-migration-result/1" && value["phase"]=="M6"
            && value["old_history_retained"]==true && value["book"]==self.policy_reference()?
            && value["bridge"]==bridge.reference() && value["transaction_id"]==transition.value()["transaction_id"]
            && intent.value()["transaction_id"]==value["transaction_id"]
            && original["route"]=="migration" && original["operation_id"]==value["transaction_id"],
            "capacity_migration_completion_changed")?;
        let activation_path=path(&value["intent"]["path"])?.with_extension("activation.json");
        let raw=crate::read_regular(&activation_path,1_048_576)?;
        let selected=ProtectedRootRecord::open_owned(&activation_path,&raw_digest(&raw),0,
            "climax.broker-migration-activation/1")?;
        need(selected.value()["intent"]==value["intent"] && selected.value()["bridge"]==value["bridge"]
            && value["result"]["transaction_id"]==value["transaction_id"]
            && value["result"]["activation_digest"]==value["activation_sha256"]
            && value["result"]["release"]==selected.value()["request"]["current"]
            && value["native_receipt_sha256"]==raw_digest(&canonical(&json!({
                "request":selected.value()["request"],"result":value["result"]}))?),
            "capacity_migration_original_receipt")?;
        for field in ["activation_sha256","installation_sha256","runtime_sha256"] {
            climax_contracts::schema::validate(&value[field],"digest")?;
        }
        let (_,mut entry)=self.get(original)?;let mut saved=entry.value()?.clone();
        let proof=json!({"schema":"climax.migration-capacity-retirement/1","original":original,
            "completion":completion.reference(),"native_receipt_sha256":value["native_receipt_sha256"]});
        if saved["state"]=="retired" {
            need(saved["retirement"]==proof,"capacity_migration_completion_changed")?;
        } else {
            need(saved["state"]=="admitted" && saved["rearm"].is_null(),"capacity_retirement_recovery_required")?;
            saved["retirement"]=proof;saved["state"]=json!("retired");
            completion.check()?;intent.check()?;selected.check()?;entry.publish(saved)?;
        }
        // Only unused physical extents/inode slots. Archive files, old history,
        // the selected database, original receipts and consumed credits remain.
        let domains=entry.value()?["parts"].as_array().ok_or("capacity_parts")?.iter()
            .map(|p|text(&p["store"]).map(str::to_owned)).collect::<Result<Vec<_>>>()?;
        for name in domains {
            self.release_retired_part(original,&name)?;
        }
        completion.check()?;intent.check()?;selected.check()?;self.lookup(original)
    }
}
