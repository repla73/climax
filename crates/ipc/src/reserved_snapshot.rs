//! Fixed, root-qualified disposable replay slot. Its bytes are paid by the
//! caller's already-held original completion transfer; this is not admission.
use super::*;
use crate::{keys,text,uint,completion_capacity::{RuntimePolicy,allocation_identity},capacity_extent::Identity};
use std::collections::BTreeMap;

pub(super) struct Reserved {
    policy:Option<RuntimePolicy>,
    spec:Value,
    directory:File,
    gate:File,
}
fn target(value:&Value)->Result<PathBuf> {
    let path=PathBuf::from(text(value)?);
    need(path.is_absolute() && path.components().skip(1).all(|c|matches!(c,std::path::Component::Normal(_)))
        && fs::canonicalize(&path).map_err(snapshot_io)?==path,"snapshot_reserved_path")?;
    Ok(path)
}
fn identity(path:&Path,pin:&Value,directory:bool)->Result<()> {
    keys(pin,&["dev","ino","uid","gid","mode"])?;
    let m=fs::symlink_metadata(path).map_err(snapshot_io)?;
    need(!m.file_type().is_symlink() && if directory {m.is_dir()} else {m.is_file() && m.nlink()==1 && m.len()==0},
        "snapshot_reserved_custody")?;
    need(Identity::of(&m).value()==*pin && m.uid()==rustix::process::geteuid().as_raw()
        && m.mode()&0o7777==if directory{0o700}else{0o600},"snapshot_reserved_custody")
}
impl Reserved {
    pub fn runtime(domain:&str)->Result<Self> {
        need(["broker","supervisor","admin"].contains(&domain),"snapshot_reserved_domain")?;
        let policy=RuntimePolicy::open_fixed()?;
        let spec=policy.value()["stores"][domain].get("scratch").cloned().ok_or("snapshot_reservation_required")?;
        let expected=match domain {"broker"=>"broker.sqlite3","supervisor"=>"physical.sqlite3",_=>"helper.sqlite3"};
        need(spec["database"]==expected,"snapshot_database")?;
        Self::open(spec,Some(policy))
    }
    fn open(spec:Value,policy:Option<RuntimePolicy>)->Result<Self> {
        keys(&spec,&["source","directory","gate","database","filesystem","source_files","source_total_bytes","files"])?;
        for field in ["source","directory","gate"] {keys(&spec[field],&["path","identity"])?;}
        let source=target(&spec["source"]["path"])?;let slot=target(&spec["directory"]["path"])?;
        let gate_path=target(&spec["gate"]["path"])?;
        need(source!=slot && !source.starts_with(&slot) && !slot.starts_with(&source)
            && gate_path==slot.join("writer.lock"),"snapshot_reserved_overlap")?;
        identity(&source,&spec["source"]["identity"],true)?;
        identity(&slot,&spec["directory"]["identity"],true)?;
        identity(&gate_path,&spec["gate"]["identity"],false)?;
        let database=text(&spec["database"])?;
        need(["broker.sqlite3","physical.sqlite3","helper.sqlite3"].contains(&database),"snapshot_database")?;
        let allowed=spec["files"].as_object().ok_or("snapshot_reserved_files")?;
        let names=[database.to_owned(),format!("{database}-wal"),format!("{database}-shm")];
        need(allowed.len()==3 && names.iter().all(|n|allowed.contains_key(n)),"snapshot_reserved_files")?;
        for bound in allowed.values() {need(uint(bound)?>0 && uint(bound)?<=i64::MAX as u64,"snapshot_limit")?;}
        need(uint(&allowed[&names[2]])?<=1_048_576,"snapshot_limit")?;
        let source_files=spec["source_files"].as_object().ok_or("snapshot_limit")?;
        need(!source_files.is_empty() && source_files.len()<=16
            && source_files.get("writer.lock")==Some(&serde_json::json!(0))
            && source_files.get(database)==allowed.get(database),"snapshot_limit")?;
        if let Some(wal)=source_files.get(&names[1]) {need(Some(wal)==allowed.get(&names[1]),"snapshot_limit")?;}
        for (name,bound) in source_files {
            need(!name.is_empty() && !name.contains('/') && name!="." && name!=".."
                && uint(bound)?<=i64::MAX as u64,"snapshot_limit")?;
        }
        need(uint(&spec["source_total_bytes"])?>0 && uint(&spec["source_total_bytes"])?<=i64::MAX as u64,"snapshot_limit")?;
        let root=FileStamp::of(&fs::symlink_metadata(&source).map_err(snapshot_io)?);
        let (_,directory)=snapshot_parent(&source,&root,&slot)?;
        let gate=OpenOptions::new().read(true).write(true)
            .custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(&gate_path).map_err(snapshot_io)?;
        gate.try_lock().map_err(|_|"snapshot_reserved_busy")?;
        let out=Self{policy,spec,directory,gate};out.check()?;Ok(out)
    }
    pub fn source(&self)->Result<PathBuf>{target(&self.spec["source"]["path"])}
    pub fn path(&self)->Result<PathBuf>{target(&self.spec["directory"]["path"])}
    pub fn database(&self)->Result<String>{Ok(text(&self.spec["database"])?.into())}
    pub fn limits(&self)->Result<(BTreeMap<String,u64>,u64)> {
        let fields=self.spec["source_files"].as_object().ok_or("snapshot_limit")?.iter()
            .map(|(name,bound)|Ok((name.clone(),uint(bound)?))).collect::<Result<_>>()?;
        Ok((fields,uint(&self.spec["source_total_bytes"])?))
    }
    pub fn check(&self)->Result<()> {
        if let Some(policy)=&self.policy {policy.check()?;}
        let source=self.source()?;let slot=self.path()?;
        identity(&source,&self.spec["source"]["identity"],true)?;
        identity(&slot,&self.spec["directory"]["identity"],true)?;
        identity(&slot.join("writer.lock"),&self.spec["gate"]["identity"],false)?;
        need(Identity::of(&self.directory.metadata().map_err(snapshot_io)?).value()==self.spec["directory"]["identity"]
            && Identity::of(&self.gate.metadata().map_err(snapshot_io)?).value()==self.spec["gate"]["identity"],
            "snapshot_reserved_changed")?;
        need(allocation_identity(&source)?==self.spec["filesystem"] && allocation_identity(&slot)?==self.spec["filesystem"],
            "snapshot_reserved_filesystem")?;
        Ok(())
    }
    fn inventory(&self)->Result<Vec<(String,FileStamp)>> {
        self.check()?;let mut files=Vec::new();let slot=self.path()?;
        for entry in fs::read_dir(&slot).map_err(snapshot_io)? {
            let entry=entry.map_err(snapshot_io)?;
            let name=entry.file_name().into_string().map_err(|_|"snapshot_reserved_files")?;
            if name=="writer.lock" {continue;}
            let maximum=self.spec["files"].get(&name).ok_or("snapshot_reserved_files")?;
            let m=fs::symlink_metadata(entry.path()).map_err(snapshot_io)?;
            need(m.is_file() && !m.file_type().is_symlink() && m.nlink()==1
                && m.uid()==rustix::process::geteuid().as_raw() && m.mode()&0o7777==0o600
                && m.dev()==uint(&self.spec["filesystem"]["device"])? && m.len()<=uint(maximum)?,
                "snapshot_reserved_files")?;
            files.push((name,FileStamp::of(&m)));
        }
        need(files.len()<=3,"snapshot_reserved_files")?;Ok(files)
    }
    /// Only these qualified disposable copies may be retired. Never recurse or
    /// remove the slot/lease, and never treat a partial copy as native evidence.
    pub fn clear(&self)->Result<()> {
        let files=self.inventory()?;let slot=self.path()?;
        for (name,stamp) in files {
            self.check()?;
            need(FileStamp::of(&fs::symlink_metadata(slot.join(&name)).map_err(snapshot_io)?)==stamp,
                "snapshot_reserved_changed")?;
            rustix::fs::unlinkat(&self.directory,name.as_str(),rustix::fs::AtFlags::empty()).map_err(err)?;
            #[cfg(test)] crate::capacity_extent::edge(&slot.join(&name),"snapshot.copy_retired")?;
        }
        self.directory.sync_all().map_err(snapshot_io)?;
        #[cfg(test)] crate::capacity_extent::edge(&slot,"snapshot.directory_durable")?;
        self.check()?;need(self.inventory()?.is_empty(),"snapshot_reserved_files")
    }
    pub fn copied(&self)->Result<()> {self.inventory().map(|_|())}
}

#[cfg(test)]
#[path="reserved_snapshot_tests.rs"]
mod tests;
