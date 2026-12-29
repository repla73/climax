//! Exact signed-lease publication. The caller authenticates freshness before
//! this storage boundary; retained bytes never establish a new time anchor.
use super::*;
use serde_json::{Value,json};
use std::io::Read;
use std::os::unix::fs::FileExt;
use climax_contracts::canonical::canonical;
const LIMIT:usize=1_048_576;
fn stamp(m:&fs::Metadata)->Value {
    json!([m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink(),m.len(),
        m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()])
}
fn present(path:&Path)->Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_)=>Ok(true),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(_)=>Err("unready")
    }
}
struct Held {file:File,stamp:Value,bytes:Vec<u8>}
impl Held {
    fn open(path:&Path,write:bool)->Result<Self> {
        let mut file=io(OpenOptions::new().read(true).write(write)
            .custom_flags((rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC|rustix::fs::OFlags::NONBLOCK).bits() as i32).open(path))?;
        let m=io(file.metadata())?;
        require(m.is_file() && m.nlink()==1 && m.uid()==rustix::process::geteuid().as_raw()
            && m.mode()&0o7777==0o600 && m.len()<=LIMIT as u64,"offline_lease_custody")?;
        let mut bytes=Vec::new();io((&mut file).take(LIMIT as u64+1).read_to_end(&mut bytes))?;
        require(bytes.len() as u64==m.len(),"snapshot_inconclusive")?;
        let held=Self{file,stamp:stamp(&m),bytes};held.check(path)?;Ok(held)
    }
    fn check(&self,path:&Path)->Result<()> {
        require(stamp(&io(self.file.metadata())?)==self.stamp
            && stamp(&io(fs::symlink_metadata(path))?)==self.stamp,"snapshot_inconclusive")
    }
}
pub(crate) struct LeaseWrite {path:PathBuf,pending:PathBuf,expected:Vec<u8>,old:Option<Held>,partial:Option<Held>}
impl LeaseWrite {
    pub fn publish(mut self)->Result<()> {
        if let Some(old)=&self.old {old.check(&self.path)?;}
        else {require(!present(&self.path)?,"snapshot_inconclusive")?;}
        let file=if let Some(partial)=self.partial.take() {
            partial.check(&self.pending)?;
            // Continue only this caller-authenticated value's exact prefix.
            // An unrelated interrupted candidate is never deleted or replaced.
            require(self.expected.starts_with(&partial.bytes),"offline_lease_recovery_required")?;
            io(partial.file.write_all_at(&self.expected[partial.bytes.len()..],partial.bytes.len() as u64))?;
            partial.file
        }else{
            let mut file=io(OpenOptions::new().write(true).create_new(true).mode(0o600)
                .custom_flags((rustix::fs::OFlags::NOFOLLOW|rustix::fs::OFlags::CLOEXEC).bits() as i32).open(&self.pending))?;
            io(file.write_all(&self.expected))?;file
        };
        io(file.sync_all())?;
        let held=io(file.metadata())?;let actual=io(fs::symlink_metadata(&self.pending))?;
        require(held.is_file() && held.nlink()==1 && held.len()==self.expected.len() as u64
            && stamp(&held)==stamp(&actual),"snapshot_inconclusive")?;
        if let Some(old)=&self.old {
            old.check(&self.path)?;io(fs::rename(&self.pending,&self.path))?;
        }else{
            rustix::fs::renameat_with(rustix::fs::CWD,&self.pending,rustix::fs::CWD,&self.path,
                rustix::fs::RenameFlags::NOREPLACE).map_err(|_|"offline_lease_publication_uncertain")?;
        }
        sync_dir(self.path.parent().ok_or("quarantined")?)
    }
}
impl SqliteStore {
    pub(crate) fn prepare_offline_lease(&self,revision:u64,lease:&climax_contracts::native::Record)
        ->Result<Option<LeaseWrite>> {
        require(!self.poisoned.get(),"quarantined")?;
        require(self.snapshot()?.revision()==revision,"invalid_transition")?;
        require(lease.definition()=="signed-evidence" && lease.value()["kind"]=="policy-lease","schema_invalid")?;
        let expected=canonical(lease.value())?;
        require(expected.len()<=LIMIT,"bounds_exceeded")?;
        let path=self.path.join("offline-lease.json");let pending=path.with_extension("pending");
        let old=if present(&path)? {
            let old=Held::open(&path,false)?;
            climax_contracts::native::Record::decode(&old.bytes,"signed-evidence",true)?;
            Some(old)
        }else{None};
        let partial=if present(&pending)? {
            let held=Held::open(&pending,true)?;
            require(expected.starts_with(&held.bytes),"offline_lease_recovery_required")?;Some(held)
        }else{None};
        if partial.is_none() && old.as_ref().is_some_and(|old|old.bytes==expected) {return Ok(None);}
        Ok(Some(LeaseWrite{path,pending,expected,old,partial}))
    }
}
