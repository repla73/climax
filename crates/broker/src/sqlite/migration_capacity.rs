//! Production migration always uses the root-owned shared Book. The direct
//! Book variant exists only for the older isolated storage primitive fixtures.
use climax_ipc::{Result,need,migration::MigrationAdmission};
use serde_json::Value;
use std::path::Path;
pub(super) enum MigrationBook<'a> {
    Mediated(climax_helper::capacity::MigrationBook<'a>),
    #[cfg(test)] Fixture(climax_ipc::completion_capacity::Book),
}
macro_rules! query {
    ($name:ident($($arg:ident:$ty:ty),*)->$out:ty) => {
        pub fn $name(&self,$($arg:$ty),*)->Result<$out> {
            match self {Self::Mediated(b)=>b.$name($($arg),*),
                #[cfg(test)] Self::Fixture(b)=>b.$name($($arg),*)}
        }
    };
}
impl<'a> MigrationBook<'a> {
    pub fn open(a:&'a MigrationAdmission,allocation:bool)->Result<Self> {
        need((a.stage()=="allocation")==allocation,"migration_capacity_stage")?;
        #[cfg(test)] {
            // Test builds explicitly opt into mediation by provisioning its
            // root record. No fallback exists in a production broker image.
            if std::fs::symlink_metadata(a.intent_path().with_extension("capacity.json"))
                .is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound) {
                return Ok(Self::Fixture(if allocation {a.allocation_capacity()?}else{a.capacity()?}));
            }
        }
        Ok(Self::Mediated(climax_helper::capacity::MigrationBook::open(a)?))
    }
    query!(qualification()->Value);
    query!(policy_reference()->Value);
    query!(lookup(original:&Value)->Value);
    query!(profile(original:&Value)->Value);
    query!(admission_receipt(original:&Value)->Value);
    query!(qualified_profile(name:&str)->Value);
    query!(qualified_limits(store:&str)->Value);
    query!(begin(original:&Value,profile:&str,usage:&Value)->Value);
    query!(allocate_part(original:&Value,store:&str)->Value);
    query!(admit(original:&Value,usage:&Value)->Value);
    query!(verify_native_store(original:&Value,store:&str,data:&Path,owner:&Value)->());
    pub fn floor_domain(&self,admission:&MigrationAdmission,original:&Value)->Result<&'static str> {
        let profile=self.profile(original)?;
        let uses_broker=profile["parts"].as_array().ok_or("capacity_parts")?.iter().any(|p|p["store"]=="broker");
        if uses_broker {
            // Production /1 contracts already charge the external floor to
            // the broker. Its original allocation domain must survive the
            // migration; the inspection domain accounts only for renames.
            let reference=self.policy_reference()?;
            let policy=climax_ipc::completion_capacity::ProtectedCapacityPolicy::open(
                Path::new(climax_ipc::text(&reference["path"])?),climax_ipc::text(&reference["sha256"])?)?;
            need(policy.reference()==reference,"migration_capacity_policy_changed")?;
            let stores=policy.value()["stores"].as_array().ok_or("capacity_stores")?;
            let broker=stores.iter().find(|s|s["name"]=="broker").ok_or("capacity_store")?;
            let files=broker["auxiliary_files"].as_array().ok_or("migration_floor_capacity_required")?;
            for name in ["broker-floor.json","broker-floor.pending"] {
                let path=admission.state().join(name);
                need(files.iter().any(|row|row["path"].as_str()==path.to_str()),"migration_floor_capacity_required")?;
            }
            let inspection=stores.iter().find(|s|s["name"]=="inspection").ok_or("capacity_store")?;
            need(inspection["directory_only"]==true,"migration_floor_capacity_overlap")?;
            self.verify_native_store(original,"broker",&admission.source_location()?,&admission.value()["owner"])?;
            policy.check()?;admission.check()?;Ok("broker")
        } else {
            // Retained isolated primitive fixtures use a dedicated floor
            // domain. Book overlap validation still forbids shared files.
            self.verify_native_store(original,"inspection",admission.state(),&admission.value()["owner"])?;
            Ok("inspection")
        }
    }
    pub fn write_bound<T>(&self,original:&Value,store:&str,peak:u64,inodes:u64,digest:Option<&str>,
        write:impl FnOnce()->Result<T>)->Result<T> {
        match self {Self::Mediated(b)=>b.write_bound(original,store,peak,inodes,digest,write),
            #[cfg(test)] Self::Fixture(b)=>b.write_bound(original,store,peak,inodes,digest,write)}
    }
    pub fn recover_storage_write_bound<T>(&self,original:&Value,store:&str,digest:Option<&str>,
        recover:impl FnOnce(&Value)->Result<(T,Value)>)->Result<T> {
        match self {Self::Mediated(b)=>b.recover_storage_write_bound(original,store,digest,recover),
            #[cfg(test)] Self::Fixture(b)=>b.recover_storage_write_bound(original,store,digest,recover)}
    }
}
