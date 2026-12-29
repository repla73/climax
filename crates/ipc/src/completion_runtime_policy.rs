//! One runtime shape and Book-window validator, shared by active mediation
//! and real-root legacy requalification. A root record does not turn an
//! omitted route or unfunded maintenance window into a valid capacity profile.
use super::*;
use std::collections::BTreeSet;
fn runtime_path(value:&Value)->Result<&Path> {
    let value=text(value)?;let p=Path::new(value);
    need(p.is_absolute() && p.components().skip(1).all(|c|matches!(c,std::path::Component::Normal(_)))
        && p.components().collect::<PathBuf>().as_os_str()==p.as_os_str(),"capacity_runtime_path")?;
    Ok(p)
}
fn digest(value:&Value)->Result<()> {climax_contracts::schema::validate(value,"digest").map_err(err)}
pub fn validate_runtime_policy(v:&Value)->Result<()> {
    let mut fields=vec!["schema","book","host","broker","launcher_sha256","activation","release","host_runtime","stores","profiles"];
    if let Some(record)=v.get("requalification") {
        fields.push("requalification");keys(record,&["path","sha256"])?;
        runtime_path(&record["path"])?;digest(&record["sha256"])?;
    }
    keys(v,&fields)?;
    need(v["schema"]=="climax.completion-runtime/1","capacity_runtime_policy")?;
    keys(&v["book"],&["path","sha256"])?;runtime_path(&v["book"]["path"])?;digest(&v["book"]["sha256"])?;
    keys(&v["host"],&["host_ref","host_generation"])?;
    climax_contracts::schema::validate(&v["host"]["host_ref"],"id")?;
    climax_contracts::schema::validate(&v["host"]["host_generation"],"generation")?;
    climax_contracts::schema::validate(&v["broker"],"component")?;
    digest(&v["launcher_sha256"])?;
    keys(&v["activation"],&["path","sha256","uid"])?;
    runtime_path(&v["activation"]["path"])?;digest(&v["activation"]["sha256"])?;
    need(uint(&v["activation"]["uid"])?<u32::MAX as u64,"capacity_runtime_uid")?;
    keys(&v["release"],&["manifest_path","sha256"])?;
    runtime_path(&v["release"]["manifest_path"])?;digest(&v["release"]["sha256"])?;
    let runtime=v["host_runtime"].as_array().ok_or("capacity_runtime_dependencies")?;
    need(!runtime.is_empty() && runtime.len()<=128,"capacity_runtime_dependencies")?;
    let mut paths=BTreeSet::new();
    for row in runtime {
        keys(row,&["path","sha256"])?;need(paths.insert(runtime_path(&row["path"])?),"capacity_runtime_alias")?;digest(&row["sha256"])?;
    }
    let stores=v["stores"].as_object().ok_or("capacity_runtime_stores")?;
    need((2..=3).contains(&stores.len()) && stores.contains_key("broker") && stores.contains_key("supervisor")
        && stores.keys().all(|k|["broker","supervisor","admin"].contains(&k.as_str())),"capacity_runtime_stores")?;
    for (name,store) in stores {
        let mut fields=vec!["owner","peer","limits","image_limit_bytes","write_bytes","write_inodes","maintenance"];
        if store.get("scratch").is_some(){fields.push("scratch");}
        keys(store,&fields)?;
        climax_contracts::schema::validate(&store["owner"],"component")?;
        if name=="broker"{need(store["owner"]==v["broker"],"capacity_runtime_owner")?;}
        keys(&store["peer"],&["uid","gid","image_sha256","asset"])?;
        for field in ["uid","gid"] {
            let id=uint(&store["peer"][field])?;
            need(id<u32::MAX as u64 && (id>0 || name=="admin"),"capacity_runtime_uid")?;
        }
        if name=="admin"{need(store["peer"]["uid"]==0,"capacity_runtime_uid")?;}
        digest(&store["peer"]["image_sha256"])?;
        need(store["peer"]["asset"]==match name.as_str(){
            "broker"=>"bin/climax-broker-service","supervisor"=>"bin/climax-supervisor-service",
            "admin"=>"bin/climax-admin-launcher",_=>unreachable!()},"capacity_runtime_asset")?;
        keys(&store["limits"],&["events","attempts","exchanges"])?;
        for field in ["events","attempts","exchanges"] {need(uint(&store["limits"][field])?<=i64::MAX as u64,"capacity_runtime_limits")?;}
        if name=="broker" {
            let limit=uint(&store["image_limit_bytes"])?;
            need(limit>0 && limit<=16*1024*1024,"capacity_runtime_image_limit")?;
        } else {need(store["image_limit_bytes"].is_null(),"capacity_runtime_image_limit")?;}
        let bytes=uint(&store["write_bytes"])?;
        need(bytes>0 && bytes<=i64::MAX as u64 && bytes%4096==0
            && (1..=128).contains(&uint(&store["write_inodes"])?),"capacity_runtime_write_bound")?;
        keys(&store["maintenance"],&["original","profile"])?;
        climax_contracts::schema::validate(&store["maintenance"]["profile"],"id")?;
        let original=&store["maintenance"]["original"];
        keys(original,&["host","broker","operation_id","request_digest","retry_digest","route","generation","native_owner"])?;
        need(original["host"]==v["host"] && original["broker"]==v["broker"]
            && original["native_owner"]==store["owner"] && original["route"]=="maintenance"
            && uint(&original["generation"])?>0,"capacity_runtime_maintenance_owner")?;
        climax_contracts::schema::validate(&original["operation_id"],"id")?;
        digest(&original["request_digest"])?;digest(&original["retry_digest"])?;
    }
    keys(&v["profiles"],&["ordinary","admin"])?;
    climax_contracts::schema::validate(&v["profiles"]["ordinary"],"id")?;
    if stores.contains_key("admin"){climax_contracts::schema::validate(&v["profiles"]["admin"],"id")?;}
    else{need(v["profiles"]["admin"].is_null(),"capacity_runtime_admin_absent")?;}
    Ok(())
}

impl Book {
    pub fn verify_runtime_policy(&self,v:&Value)->Result<()> {
        validate_runtime_policy(v)?;self.check()?;
        need(self.installation_binding()?==json!({"host":v["host"],"broker":v["broker"]}),
            "capacity_runtime_book_changed")?;
        let expected=self.policy_reference()?;
        need(v["book"]["path"]==expected["path"] && v["book"]["sha256"]==expected["sha256"],
            "capacity_runtime_book_changed")?;
        let legacy=self.qualified_legacy()?;
        if !legacy.is_null() && !legacy["bounds"].is_null() {
            let bounds=&legacy["bounds"];
            need(uint(&v["stores"]["broker"]["write_bytes"])?>=
                uint(&bounds["write_bytes"])?.max(uint(&bounds["checkpoint_bytes"])?),
                "legacy_write_window_unqualified")?;
            for route in ["ordinary","admin"] {
                if v["profiles"][route].is_null(){continue;}
                let profile=self.qualified_profile(text(&v["profiles"][route])?)?;
                let broker=profile["completion_minimum"]["parts"].as_array().ok_or("capacity_completion_minimum")?
                    .iter().find(|p|p["store"]=="broker").ok_or("capacity_completion_minimum")?;
                need(uint(&broker["bytes"])?>=uint(&bounds["settlement_bytes"])?,
                    "legacy_settlement_unqualified")?;
            }
        }
        for (name,store) in v["stores"].as_object().ok_or("capacity_runtime_stores")? {
            need(self.qualified_database(name)?.is_object(),"capacity_native_database_required")?;
            need(self.qualified_allocation_owner(name)?==json!({"uid":store["peer"]["uid"],"gid":store["peer"]["gid"]}),
                "capacity_runtime_allocator_changed")?;
            need(self.qualified_limits(name)?==store["limits"]
                && self.qualified_image_limit(name)?==store["image_limit_bytes"],"capacity_runtime_limits_changed")?;
            if let Some(scratch)=store.get("scratch") {
                self.verify_snapshot_policy(name,scratch,uint(&store["write_bytes"])?,uint(&store["write_inodes"])?)?;
            }
            let profile=self.qualified_profile(text(&store["maintenance"]["profile"])?)?;
            need(profile["route"]=="maintenance" && profile["parts"].as_array().is_some_and(|p|p.len()==1)
                && profile["parts"][0]["store"]==*name
                && uint(&profile["parts"][0]["bytes"])?>=uint(&store["write_bytes"])?
                && uint(&profile["parts"][0]["inodes"])?>=uint(&store["write_inodes"])?,
                "capacity_runtime_maintenance_profile")?;
        }
        for route in ["ordinary","admin"] {
            if v["profiles"][route].is_null(){continue;}
            let profile=self.qualified_profile(text(&v["profiles"][route])?)?;
            let parts=profile["parts"].as_array().ok_or("capacity_parts")?;
            let native=if route=="ordinary"{"supervisor"}else{"admin"};
            need(profile.get("completion_minimum").is_some(),"capacity_completion_minimum_required")?;
            need(profile["route"]==route && parts.len()==2
                && parts.iter().any(|p|p["store"]=="broker") && parts.iter().any(|p|p["store"]==native),
                "capacity_runtime_route_profile")?;
            for part in parts {
                let store=v["stores"].get(text(&part["store"])?).ok_or("capacity_runtime_store")?;
                need(uint(&part["bytes"])?>=uint(&store["write_bytes"])?
                    && uint(&part["inodes"])?>=uint(&store["write_inodes"])?, "capacity_runtime_write_bound")?;
            }
        }
        self.native_usage()?;Ok(())
    }
}
