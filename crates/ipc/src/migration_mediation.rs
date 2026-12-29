//! Root-selected stopped-cohort bookkeeping code. This is neither an execution
//! grant nor a replacement for the native migration leases or source proof.
use super::*;
use crate::{keys,text};
pub const MEDIATION_SCHEMA:&str="climax.broker-migration-mediation/1";
pub struct MigrationMediation(ProtectedRootRecord);
fn dependencies(value:&Value)->Result<()> {
    need(value.as_array().is_some_and(|a|!a.is_empty() && a.len()<=128),"migration_mediation_dependencies")?;
    for row in value.as_array().unwrap() {
        keys(row,&["path","sha256"])?;climax_contracts::schema::validate(&row["sha256"],"digest")?;
    }
    Ok(())
}

#[cfg(test)]
mod receipt_limit_tests {
    use super::*;
    #[test]
    fn accepts_the_receipt_limit_and_rejects_more() {
        let row=json!({"path":"/usr/lib/example.so","sha256":"a".repeat(64)});
        assert!(dependencies(&json!(vec![row.clone();128])).is_ok());
        assert!(dependencies(&json!(vec![row;129])).is_err());
        assert!(dependencies(&json!([])).is_err());
    }
}

impl MigrationMediation {
    pub fn open(admission:&MigrationAdmission)->Result<Self> {
        admission.check()?;
        let path=admission.intent_path().with_extension("capacity.json");
        let raw=crate::read_regular(&path,MAX_BRIDGE as usize)?;
        let out=Self(ProtectedRootRecord::open_owned(&path,&raw_digest(&raw),0,MEDIATION_SCHEMA)?);
        let v=out.value();let i=admission.value();
        let mut fields=vec!["schema","transaction_id","guard_sha256","intent","reader","release_manifest","launcher","host_runtime"];
        if v.get("runtime_receipt").is_some(){fields.push("runtime_receipt");}
        keys(v,&fields)?;
        need(v["transaction_id"]==i["transaction_id"] && v["guard_sha256"]==i["guard_sha256"]
            && v["intent"]==json!(admission.intent_path()) && v["reader"]==i["reader"],"migration_mediation_binding")?;
        keys(&v["release_manifest"],&["path","sha256"])?;
        keys(&v["launcher"],&["path","sha256"])?;
        need(v["release_manifest"]["sha256"]==i["reader"]["release_sha256"],"migration_mediation_release")?;
        for r in [&v["release_manifest"],&v["launcher"]] {
            let p=Path::new(text(&r["path"])?);
            need(p.is_absolute() && p.components().skip(1).all(|c|matches!(c,std::path::Component::Normal(_))),"migration_mediation_path")?;
            climax_contracts::schema::validate(&r["sha256"],"digest")?;
        }
        dependencies(&v["host_runtime"])?;
        out.check()?;admission.check()?;Ok(out)
    }
    pub fn check(&self)->Result<()> {self.0.check()}
    pub fn value(&self)->&Value {self.0.value()}
}
