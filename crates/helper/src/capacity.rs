//! Finite completion bookkeeping through the existing workload helper.
//! It cannot authorize execution, acquire a user credential, or select a path
//! from an IPC request. Native producers retain effect/floor/replay authority.
use crate::{Result,need};
use climax_contracts::canonical::{canonical,raw_digest};
use climax_ipc::{keys,text,uint};
use climax_ipc::completion_capacity::{Book,RuntimePolicy,RuntimeRequalification};
use serde_json::{Value,json};
use std::{fs::{self,File},os::unix::fs::MetadataExt,path::{Path,PathBuf}};
pub const LAUNCHER:&str="/usr/libexec/climax/climax-workload-launcher";
pub const BROKER_CAPABILITY:&str="broker.completion-capacity/1";
pub const OUTPUT_COLLECTION_CAPABILITY:&str="broker.output-collection/1";
pub const SUPERVISOR_CAPABILITY:&str="supervisor.completion-capacity/1";

fn path(value:&Value)->Result<&Path> {
    let value=text(value)?;let p=Path::new(value);
    need(p.is_absolute() && p.components().skip(1).all(|c|matches!(c,std::path::Component::Normal(_)))
        && p.components().collect::<PathBuf>().as_os_str()==p.as_os_str(),"capacity_runtime_path")?;
    Ok(p)
}
fn digest(value:&Value)->Result<()> {Ok(climax_contracts::schema::validate(value,"digest")?)}
fn read(file:&File,limit:usize)->Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let n:usize=file.metadata()?.len().try_into()?;
    need(n<=limit,"capacity_runtime_file_bounds")?;let mut raw=vec![0;n];file.read_exact_at(&mut raw,0)?;Ok(raw)
}
fn actual(file:&File)->Result<String>{Ok(raw_digest(&read(file,134_217_728)?))}
fn same(a:&File,b:&File)->Result<()> {
    let a=a.metadata()?;let b=b.metadata()?;
    need((a.dev(),a.ino(),a.uid(),a.gid(),a.mode(),a.nlink(),a.len())==
        (b.dev(),b.ino(),b.uid(),b.gid(),b.mode(),b.nlink(),b.len()),"capacity_runtime_inode_changed")
}

/// Bind the runtime projection to the authenticated activation's stopped-cohort
/// receipt. Legacy activations without a receipt retain the original manifest pin.
pub(crate) fn runtime_dependencies(activation:&Value,manifest:&Value,release:&Value)->Result<Value> {
    match activation.get("runtime_host").filter(|v|!v.is_null()) {
        None=>Ok(manifest["host_dependencies"].clone()),
        Some(receipt)=>{
            need(receipt["schema"]=="climax.linux-runtime-host/1"
                && receipt["manifest_sha256"]==*release
                && receipt["platform"]==manifest["platform"]
                && receipt["contract_sha256"]==manifest["runtime_host_contract"]["sha256"]
                && manifest["runtime_host_contract"]["schema"]=="climax.linux-runtime-abi/1",
                "capacity_runtime_receipt")?;
            let dependencies=receipt["dependencies"].as_array().ok_or("capacity_runtime_receipt")?;
            need(!dependencies.is_empty() && dependencies.len()<=128,"capacity_runtime_receipt")?;
            let mut paths=std::collections::BTreeSet::new();let mut result=Vec::new();
            for row in dependencies {
                let p=path(&row["path"])?;digest(&row["sha256"])?;
                need(paths.insert(p.to_path_buf()),"capacity_runtime_receipt")?;
                result.push(json!({"path":row["path"],"sha256":row["sha256"]}));
            }
            Ok(Value::Array(result))
        }
    }
}

#[cfg(test)]
mod runtime_receipt_tests {
    use super::*;
    #[test]
    fn runtime_dependencies_bind_the_selected_activation_receipt() {
        let manifest=json!({"platform":"linux-x86_64-glibc","host_dependencies":[{"path":"/old","sha256":"a".repeat(64)}],
            "runtime_host_contract":{"schema":"climax.linux-runtime-abi/1","sha256":"b".repeat(64)}});
        let release=json!("c".repeat(64));
        let receipt=json!({"schema":"climax.linux-runtime-host/1","manifest_sha256":release,
            "platform":"linux-x86_64-glibc","contract_sha256":"b".repeat(64),
            "dependencies":[{"path":"/guest","sha256":"d".repeat(64),"identity":{}}]});
        assert_eq!(runtime_dependencies(&json!({}),&manifest,&release).unwrap(),manifest["host_dependencies"]);
        let activation=json!({"runtime_host":receipt});
        assert_eq!(runtime_dependencies(&activation,&manifest,&release).unwrap(),json!([{"path":"/guest","sha256":"d".repeat(64)}]));
        for field in ["schema","manifest_sha256","platform","contract_sha256"] {
            let mut changed=activation.clone();changed["runtime_host"][field]=json!("invalid");
            assert!(runtime_dependencies(&changed,&manifest,&release).is_err(),"{field}");
        }
        let mut duplicate=activation.clone();duplicate["runtime_host"]["dependencies"].as_array_mut().unwrap().push(receipt["dependencies"][0].clone());
        assert!(runtime_dependencies(&duplicate,&manifest,&release).is_err());
    }
}

/// A shape check only. Runtime still pins root custody, installed selection,
/// executable images, the OS parent and the shared native activation lease.
pub fn validate_policy(v:&Value)->Result<()> {
    Ok(climax_ipc::completion_capacity::validate_runtime_policy(v)?)
}

#[path="capacity_requalification.rs"]
mod requalification;
pub struct Runtime {policy:RuntimePolicy,requalification:Option<RuntimeRequalification>}
impl Runtime {
    pub fn open()->Result<Self> {
        let policy=RuntimePolicy::open_fixed()?;validate_policy(policy.value())?;
        let requalification=if let Some(r)=policy.value().get("requalification") {
            Some(RuntimeRequalification::open(path(&r["path"])?,text(&r["sha256"])?)?)
        }else{None};
        let out=Self{policy,requalification};out.check()?;Ok(out)
    }
    pub fn value(&self)->&Value {self.policy.value()}
    pub fn check(&self)->Result<()> {
        self.policy.check()?;if let Some(record)=&self.requalification {record.check()?;}Ok(())
    }
    pub fn store(&self,name:&str)->Result<&Value> {
        self.check()?;self.value()["stores"].get(name).ok_or("capacity_runtime_store".into())
    }
    pub fn book(&self)->Result<Book> {
        self.check()?;let v=self.value();
        let book=Book::open(path(&v["book"]["path"])?,text(&v["book"]["sha256"])?)?;
        need(book.installation_binding()?==json!({"host":v["host"],"broker":v["broker"]}),
            "capacity_runtime_book_changed")?;
        requalification::verify(v,&book.qualification()?,self.requalification.as_ref().map(|r|r.value()))?;
        book.verify_runtime_policy(v)?;
        book.native_usage()?;Ok(book)
    }
}

/// Active runtime only. Migration uses its original stopped-cohort lease chain;
/// it must never impersonate this shared-lease entrance.
pub(crate) struct Pins {
    runtime:Runtime,peer:Value,parent:climax_ipc::Peer,domain:String,
    launcher:File,activation:File,release:File,lease:File,
}
impl Pins {
    pub(crate) fn load(control:&std::os::unix::net::UnixStream,domain:&str)->Result<Self> {
        need(["broker","supervisor"].contains(&domain),"capacity_runtime_peer")?;
        let runtime=Runtime::open()?;
        let c=rustix::net::sockopt::socket_peercred(control)?;
        let parent=rustix::process::getppid().ok_or("capacity_runtime_parent")?;
        let pid=parent.as_raw_nonzero().get() as u32;
        let raw=fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let ticks=raw.rsplit_once(')').ok_or("capacity_runtime_parent")?.1.split_whitespace()
            .nth(19).ok_or("capacity_runtime_parent")?.parse::<u64>()?;
        let peer=json!({"pid":pid,"uid":c.uid.as_raw(),"gid":c.gid.as_raw(),"start_ticks":ticks});
        let pinned=climax_ipc::Peer::pin_root_owner_parent(&peer,control)?;
        let store=runtime.store(domain)?;
        need(store["peer"]["uid"]==peer["uid"] && store["peer"]["gid"]==peer["gid"],
            "capacity_runtime_peer")?;
        let v=runtime.value();
        let launcher=crate::workload::protected_path(Path::new(LAUNCHER),0,false,false)?;
        need(fs::read_link("/proc/self/exe")?==Path::new(LAUNCHER)
            && launcher.metadata()?.mode()&0o7777==0o4755,"capacity_runtime_helper")?;
        same(&launcher,&File::open("/proc/self/exe")?)?;
        let activation=crate::workload::protected_path(path(&v["activation"]["path"])?,
            uint(&v["activation"]["uid"])?.try_into()?,false,false)?;
        let release=crate::workload::protected_path(path(&v["release"]["manifest_path"])?,0,false,false)?;
        let lease=crate::admin::launcher::activation_lease(v,&activation)?;
        let out=Self{runtime,peer,parent:pinned,domain:domain.into(),launcher,activation,release,lease};
        out.check()?;Ok(out)
    }
    pub(crate) fn check(&self)->Result<()> {
        self.runtime.check()?;self.parent.alive()?;let v=self.runtime.value();
        let store=self.runtime.store(&self.domain)?;
        let parent=rustix::process::getppid().ok_or("capacity_runtime_parent")?.as_raw_nonzero().get() as u32;
        need(self.peer["pid"]==parent
            && actual(&File::open(format!("/proc/{parent}/exe"))?)?==store["peer"]["image_sha256"],
            "capacity_runtime_peer_changed")?;
        for (held,p,uid) in [(&self.launcher,Path::new(LAUNCHER),0),
            (&self.activation,path(&v["activation"]["path"])?,uint(&v["activation"]["uid"])?.try_into()?),
            (&self.release,path(&v["release"]["manifest_path"])?,0)] {
            same(held,&crate::workload::protected_path(p,uid,false,false)?)?;
        }
        need(actual(&self.launcher)?==v["launcher_sha256"]
            && raw_digest(&read(&self.activation,16_777_216)?)==v["activation"]["sha256"]
            && raw_digest(&read(&self.release,16_777_216)?)==v["release"]["sha256"],"capacity_runtime_code_changed")?;
        let activation:Value=serde_json::from_slice(&read(&self.activation,16_777_216)?)?;
        let manifest:Value=serde_json::from_slice(&read(&self.release,16_777_216)?)?;
        crate::admin::launcher::check_activation_selection(v,&activation,&self.lease)?;
        need(activation["schema"]=="climax.production-activation/1" && activation["mode"]=="active"
            && activation["current"]==v["release"]["sha256"]
            && runtime_dependencies(&activation,&manifest,&v["release"]["sha256"])?==v["host_runtime"],"capacity_runtime_selection")?;
        let assets=manifest["files"].as_array().ok_or("capacity_runtime_assets")?;
        for (name,hash) in [("bin/climax-workload-launcher",&v["launcher_sha256"]),
            (text(&store["peer"]["asset"])?,&store["peer"]["image_sha256"])] {
            let matching=assets.iter().filter(|row|row["path"]==name).collect::<Vec<_>>();
            need(matching.len()==1 && matching[0]["sha256"]==*hash,"capacity_runtime_image")?;
        }
        crate::workload::committed_runtime_files(&v["host_runtime"])?;
        climax_ipc::runtime_host::NativeLibraries::running()?;
        for (domain,capability) in [("broker",BROKER_CAPABILITY),("broker",OUTPUT_COLLECTION_CAPABILITY),("supervisor",SUPERVISOR_CAPABILITY)] {
            need(activation["requirements"]["domains"][domain]["enabled_writes"].as_array()
                .is_some_and(|v|v.contains(&json!(capability))),"capacity_runtime_reader_required")?;
        }
        Ok(())
    }
}

#[path="capacity_transport.rs"]
mod transport;
pub use transport::{Client,PrepareError,entry};
#[path="capacity_migration.rs"]
mod migration;
pub use migration::MigrationBook;
pub use migration::entry as migration_entry;

pub(crate) use transport::{admin_write,admin_startup};

/// Apply the root-prepared database allowance on the native connection. This
/// changes a connection limit, not the persistent schema or authentication floor.
pub fn limit_database(connection:&rusqlite::Connection,maximum:Option<u64>)->Result<()> {
    apply_database_limit(connection,maximum,256*1024*1024)
}

/// Only the already authenticated broker /1 path may call this entrance, with
/// the finite maximum in its root-prepared original transfer receipt. Schema
/// identity is checked again here; other native stores keep their hard caps.
pub fn limit_broker_legacy_database(connection:&rusqlite::Connection,maximum:Option<u64>)->Result<()> {
    if maximum.is_none(){return Ok(());}
    let app:i64=connection.query_row("PRAGMA application_id",[],|r|r.get(0))?;
    let version:i64=connection.query_row("PRAGMA user_version",[],|r|r.get(0))?;
    need(app==1129073972 && [1,2].contains(&version),"capacity_legacy_database_required")?;
    apply_database_limit(connection,maximum,climax_ipc::completion_capacity::SQLITE_MAX_DATABASE_BYTES)
}
fn apply_database_limit(connection:&rusqlite::Connection,maximum:Option<u64>,ceiling:u64)->Result<()> {
    let Some(bytes)=maximum else{return Ok(());};
    need(bytes>=4096 && bytes%4096==0 && bytes<=ceiling,"capacity_database_limit")?;
    let size:i64=connection.query_row("PRAGMA page_size",[],|r|r.get(0))?;
    let pages:i64=connection.query_row("PRAGMA page_count",[],|r|r.get(0))?;
    need(size==4096 && pages>=0 && pages as u64<=bytes/4096,"capacity_database_changed")?;
    connection.pragma_update(None,"max_page_count",(bytes/4096) as i64)?;
    let applied:i64=connection.query_row("PRAGMA max_page_count",[],|r|r.get(0))?;
    need(applied>=0 && applied as u64==bytes/4096,"capacity_database_limit")
}
