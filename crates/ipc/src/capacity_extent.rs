//! Physical completion slack and preallocated ledger slots. Not native grants.
//! Only the coordinated reservation owner may use these primitives while holding
//! its common admission lease. No extent is unlinked, adopted, or TTL-expired.
use crate::{Result,need,err};
use climax_contracts::canonical::{canonical,parse,raw_digest};
use serde_json::Value;
use std::{fs::{self,File,OpenOptions},io::{Read,Seek,SeekFrom,Write},
    os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::{Path,PathBuf}};

pub(super) const SLOT:usize=64*1024;
const HEADER:usize=84;
const MAGIC:&[u8;8]=b"CLXCRED1";

#[derive(Clone,Debug,PartialEq,Eq)]
pub(super) struct Identity {pub dev:u64,pub ino:u64,pub uid:u32,pub gid:u32,pub mode:u32}
impl Identity {
    pub fn of(m:&fs::Metadata)->Self {Self{dev:m.dev(),ino:m.ino(),uid:m.uid(),gid:m.gid(),mode:m.mode()}}
    pub fn value(&self)->Value {serde_json::json!({"dev":self.dev,"ino":self.ino,"uid":self.uid,"gid":self.gid,"mode":self.mode})}
}
fn custody(m:&fs::Metadata,uid:u32)->Result<()> {
    need(m.is_file() && m.nlink()==1 && m.uid()==uid && m.mode()&0o7777==0o600,"capacity_file_custody")
}
fn allocated(m:&fs::Metadata)->Result<u64> {m.blocks().checked_mul(512).ok_or("capacity_overflow".into())}
fn allocate(file:&File,path:&Path,bytes:u64)->Result<()> {
    #[cfg(test)] edge(path,"allocation.before")?;
    #[cfg(not(test))] let _=path;
    need(bytes>0 && bytes<=i64::MAX as u64,"capacity_extent_bounds")?;
    // Fallocate without KEEP_SIZE allocates real blocks; st_size alone is never
    // an allocation receipt. Unsupported filesystems fail closed.
    rustix::fs::fallocate(file,rustix::fs::FallocateFlags::empty(),0,bytes).map_err(err)?;
    #[cfg(test)] edge(path,"allocation.allocated")?;
    file.sync_all().map_err(err)?;
    #[cfg(test)] edge(path,"allocation.durable")?;
    let m=file.metadata().map_err(err)?;
    need(m.len()==bytes && allocated(&m)?>=bytes,"capacity_physical_allocation")
}
fn open(path:&Path,uid:u32,create:bool)->Result<File> {
    let f=OpenOptions::new().read(true).write(true).create_new(create).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC).open(path).map_err(err)?;
    custody(&f.metadata().map_err(err)?,uid)?;
    #[cfg(test)] if create {edge(path,"inode.created")?;}
    Ok(f)
}

fn create_owned(path:&Path,uid:u32,gid:u32)->Result<File> {
    let current=rustix::process::geteuid();
    need(current.is_root() || (current.as_raw()==uid && rustix::process::getegid().as_raw()==gid),
        "capacity_native_mediation_required")?;
    let file=open(path,current.as_raw(),true)?;
    if (file.metadata().map_err(err)?.uid(),file.metadata().map_err(err)?.gid())!=(uid,gid) {
        rustix::fs::fchown(&file,Some(rustix::process::Uid::from_raw(uid)),
            Some(rustix::process::Gid::from_raw(gid))).map_err(err)?;
        #[cfg(test)] edge(path,"inode.quota_owner")?;
    }
    let m=file.metadata().map_err(err)?;custody(&m,uid)?;
    need(m.gid()==gid && m.len()==0,"capacity_allocation_owner_changed")?;
    file.sync_all().map_err(err)?;sync_parent(path)?;Ok(file)
}

fn sync_parent(path:&Path)->Result<()> {
    File::open(path.parent().ok_or("capacity_path")?).map_err(err)?.sync_all().map_err(err)?;
    #[cfg(test)] edge(path,"parent.durable")?;
    Ok(())
}

/// One original ledger inode; alternating fixed, physically allocated slots.
/// The last acknowledged valid record survives an interrupted successor write.
/// No fallback after a native write is inferred here: the durable `consuming`
/// record must be published before transferring any owned physical blocks.
pub(super) struct Journal {path:PathBuf,file:File,identity:Identity,sequence:u64,value:Value,poisoned:bool}
impl Journal {
    /// First real-root installer record: publish a completely allocated,
    /// authenticated inode, never a named zero/partial journal. Before the
    /// link there is no acknowledged identity to recover; after it, the same
    /// original may reopen the valid record and repeat both durability barriers.
    pub fn create_root_atomic(path:&Path,value:Value)->Result<Self> {
        need(rustix::process::getuid().is_root() && rustix::process::geteuid().is_root(),
            "capacity_real_installer_required")?;
        Self::create_atomic(path,0,value)
    }
    pub fn create_atomic(path:&Path,uid:u32,value:Value)->Result<Self> {
        need(rustix::process::geteuid().as_raw()==uid,"capacity_original_owner")?;
        let parent=File::open(path.parent().ok_or("capacity_path")?).map_err(err)?;
        let file:File=rustix::fs::openat(&parent,".",rustix::fs::OFlags::TMPFILE
            |rustix::fs::OFlags::RDWR|rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(0o600)).map_err(err)?.into();
        allocate(&file,path,(2*SLOT) as u64)?;
        let mut writer=&file;
        writer.seek(SeekFrom::Start(SLOT as u64)).map_err(err)?;
        writer.write_all(&encoded_slot(1,&value)?).map_err(err)?;
        file.sync_all().map_err(err)?;
        #[cfg(test)] edge(path,"initial.anonymous_durable")?;
        // /proc/self/fd names only this held anonymous inode. SYMLINK_FOLLOW
        // permits an unprivileged qualified owner without CAP_DAC_READ_SEARCH;
        // linkat still refuses an existing destination, including a symlink.
        let descriptor=format!("/proc/self/fd/{}",file.as_raw_fd());
        rustix::fs::linkat(rustix::fs::CWD,&descriptor,&parent,path.file_name().ok_or("capacity_path")?,
            rustix::fs::AtFlags::SYMLINK_FOLLOW).map_err(err)?;
        #[cfg(test)] edge(path,"initial.named")?;
        file.sync_all().map_err(err)?;parent.sync_all().map_err(err)?;
        #[cfg(test)] edge(path,"initial.directory_durable")?;
        let out=Self{path:path.into(),identity:Identity::of(&file.metadata().map_err(err)?),
            file,sequence:1,value,poisoned:false};out.check()?;Ok(out)
    }
    pub fn sync_current(&self)->Result<()> {
        self.check()?;self.file.sync_all().map_err(err)?;sync_parent(&self.path)?;self.check()
    }
    #[cfg(test)]
    pub fn create(path:&Path,uid:u32,value:Value)->Result<Self> {
        let file=open(path,uid,true)?;allocate(&file,path,(2*SLOT) as u64)?;sync_parent(path)?;
        let identity=Identity::of(&file.metadata().map_err(err)?);
        let mut out=Self{path:path.into(),file,identity,sequence:0,value:Value::Null,poisoned:false};
        out.publish(value)?;Ok(out)
    }
    pub fn open(path:&Path,uid:u32)->Result<Self> {
        let mut file=open(path,uid,false)?;let m=file.metadata().map_err(err)?;
        need(m.len()==(2*SLOT) as u64 && allocated(&m)?>=m.len(),"capacity_ledger_allocation")?;
        let mut raw=vec![0;2*SLOT];file.read_exact(&mut raw).map_err(err)?;
        let left=slot(&raw[..SLOT]);let right=slot(&raw[SLOT..]);
        let (sequence,value)=match (left,right) {
            (Some(a),Some(b))=>{
                need(a.0.abs_diff(b.0)==1,"capacity_ledger_sequence")?;
                if a.0>b.0 {a} else {b}
            },
            (Some(a),None)|(None,Some(a))=>a,
            (None,None)=>return Err("capacity_ledger_reconciliation_required".into()),
        };
        let out=Self{path:path.into(),file,identity:Identity::of(&m),sequence,value,poisoned:false};out.check()?;Ok(out)
    }
    pub fn identity(&self)->Value {self.identity.value()}
    pub fn value(&self)->Result<&Value> {need(!self.poisoned,"capacity_ledger_reconciliation_required")?;Ok(&self.value)}
    pub fn check(&self)->Result<()> {
        let held=self.file.metadata().map_err(err)?;let named=fs::symlink_metadata(&self.path).map_err(err)?;
        custody(&held,self.identity.uid)?;custody(&named,self.identity.uid)?;
        need(Identity::of(&held)==self.identity && Identity::of(&named)==self.identity
            && held.len()==(2*SLOT) as u64 && allocated(&held)?>=held.len(),"capacity_ledger_changed")
    }
    pub fn publish(&mut self,value:Value)->Result<()> {
        need(!self.poisoned,"capacity_ledger_reconciliation_required")?;
        self.check()?;
        let sequence=self.sequence.checked_add(1).ok_or("capacity_ledger_sequence")?;
        let raw=encoded_slot(sequence,&value)?;
        self.poisoned=true;
        #[cfg(test)] edge(&self.path,"record.before_write")?;
        self.file.seek(SeekFrom::Start((sequence%2) * SLOT as u64)).map_err(err)?;
        self.file.write_all(&raw).map_err(err)?;
        #[cfg(test)] edge(&self.path,"record.written")?;
        self.file.sync_all().map_err(err)?;
        #[cfg(test)] edge(&self.path,"record.durable")?;
        self.check()?;self.sequence=sequence;self.value=value;self.poisoned=false;Ok(())
    }
}
fn encoded_slot(sequence:u64,value:&Value)->Result<Vec<u8>> {
    need(sequence>0,"capacity_ledger_sequence")?;
    let payload=canonical(value)?;need(payload.len()<=SLOT-HEADER,"capacity_ledger_bounds")?;
    let mut raw=vec![0u8;SLOT];raw[..8].copy_from_slice(MAGIC);
    raw[8..16].copy_from_slice(&sequence.to_be_bytes());
    raw[16..20].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    raw[HEADER..HEADER+payload.len()].copy_from_slice(&payload);
    let mut commitment=raw[..20].to_vec();commitment.extend_from_slice(&payload);
    raw[20..HEADER].copy_from_slice(raw_digest(&commitment).as_bytes());Ok(raw)
}
fn slot(raw:&[u8])->Option<(u64,Value)> {
    if raw.len()!=SLOT || &raw[..8]!=MAGIC {return None;}
    let sequence=u64::from_be_bytes(raw[8..16].try_into().ok()?);
    let length=u32::from_be_bytes(raw[16..20].try_into().ok()?) as usize;
    if sequence==0 || length>SLOT-HEADER || raw[HEADER+length..].iter().any(|b|*b!=0) {return None;}
    let payload=&raw[HEADER..HEADER+length];
    let mut commitment=raw[..20].to_vec();commitment.extend_from_slice(payload);
    if raw_digest(&commitment).as_bytes()!=&raw[20..HEADER] {return None;}
    let value=parse(payload).ok()?;
    if canonical(&value).ok()?.as_slice()!=payload {return None;}
    Some((sequence,value))
}

/// Real allocated slack on one exact filesystem inode. Completion accounting
/// persists the identity BEFORE allocation and `consuming` BEFORE shrinking.
pub(super) struct Extent {path:PathBuf,file:File,identity:Identity}
impl Extent {
    pub fn create_empty_as(path:&Path,uid:u32,gid:u32)->Result<Self> {
        let file=create_owned(path,uid,gid)?;let identity=Identity::of(&file.metadata().map_err(err)?);
        let out=Self{path:path.into(),file,identity};out.check()?;Ok(out)
    }
    pub fn create_empty(path:&Path,uid:u32)->Result<Self> {
        let file=open(path,uid,true)?;file.sync_all().map_err(err)?;sync_parent(path)?;
        let identity=Identity::of(&file.metadata().map_err(err)?);
        let out=Self{path:path.into(),file,identity};out.check()?;Ok(out)
    }
    pub fn open(path:&Path,uid:u32,expected:&Value)->Result<Self> {
        let file=open(path,uid,false)?;let identity=Identity::of(&file.metadata().map_err(err)?);
        need(identity.value()==*expected,"capacity_extent_changed")?;
        let out=Self{path:path.into(),file,identity};out.check()?;Ok(out)
    }
    pub fn identity(&self)->Value {self.identity.value()}
    pub fn check(&self)->Result<()> {
        let held=self.file.metadata().map_err(err)?;let named=fs::symlink_metadata(&self.path).map_err(err)?;
        custody(&held,self.identity.uid)?;custody(&named,self.identity.uid)?;
        need(Identity::of(&held)==self.identity && Identity::of(&named)==self.identity,"capacity_extent_changed")
    }
    pub fn bytes(&self)->Result<(u64,u64)> {
        self.check()?;let m=self.file.metadata().map_err(err)?;Ok((m.len(),allocated(&m)?))
    }
    pub fn reserve(&self,bytes:u64)->Result<()> {
        self.check()?;
        need(bytes>=self.file.metadata().map_err(err)?.len(),"capacity_extent_shrink_requires_transfer")?;
        if bytes==0 {return self.verify(0);}
        allocate(&self.file,&self.path,bytes)?;self.check()
    }
    /// Optional new funding after the mandatory net balance is durable.
    /// Only an allocation shortage can fall back to that balance. An I/O or
    /// custody error leaves the existing transfer pending for reconciliation.
    pub fn try_replenish(&self,net:u64,target:u64)->Result<bool> {
        self.verify(net)?;
        need(target>net && target<=i64::MAX as u64,"capacity_extent_bounds")?;
        match rustix::fs::fallocate(&self.file,rustix::fs::FallocateFlags::empty(),net,target-net) {
            Ok(())=>{},
            Err(rustix::io::Errno::NOSPC | rustix::io::Errno::DQUOT)=>{
                self.transfer(net)?;
                return Ok(false);
            },
            Err(e)=>return Err(err(e)),
        }
        self.file.sync_all().map_err(err)?;
        #[cfg(test)] edge(&self.path,"maintenance.bytes_durable")?;
        self.verify(target)?;
        Ok(true)
    }
    pub fn verify(&self,remaining:u64)->Result<()> {
        let (length,blocks)=self.bytes()?;
        need(length==remaining && blocks>=remaining,"capacity_extent_reconciliation_required")
    }
    /// Requires an already fsynced consuming/retired ledger transition and the
    /// common gate. This is never used on DB/WAL/output or historical evidence.
    pub fn transfer(&self,remaining:u64)->Result<()> {
        self.check()?;need(remaining<=self.file.metadata().map_err(err)?.len(),"capacity_extent_transfer")?;
        #[cfg(test)] edge(&self.path,"transfer.before_truncate")?;
        self.file.set_len(remaining).map_err(err)?;
        #[cfg(test)] edge(&self.path,"transfer.truncated")?;
        self.file.sync_all().map_err(err)?;
        #[cfg(test)] edge(&self.path,"transfer.durable")?;
        self.verify(remaining)
    }
}

/// An allocated inode for a finite future native file creation. Like extent
/// blocks, this only protects against cooperating writers under the common gate.
/// A durable consuming record must precede release. The exact inode is closed
/// before the native callback, so an open unlinked inode cannot be counted free.
pub(super) struct SpareInode {path:PathBuf,file:File,identity:Identity}
impl SpareInode {
    pub fn create_as(path:&Path,uid:u32,gid:u32)->Result<Self> {
        let file=create_owned(path,uid,gid)?;let identity=Identity::of(&file.metadata().map_err(err)?);
        let out=Self{path:path.into(),file,identity};out.check()?;Ok(out)
    }
    pub fn create(path:&Path,uid:u32)->Result<Self> {
        let file=open(path,uid,true)?;file.sync_all().map_err(err)?;sync_parent(path)?;
        let identity=Identity::of(&file.metadata().map_err(err)?);
        let out=Self{path:path.into(),file,identity};out.check()?;Ok(out)
    }
    pub fn open(path:&Path,uid:u32,expected:&Value)->Result<Self> {
        let file=open(path,uid,false)?;let identity=Identity::of(&file.metadata().map_err(err)?);
        need(identity.value()==*expected,"capacity_inode_changed")?;
        let out=Self{path:path.into(),file,identity};out.check()?;Ok(out)
    }
    pub fn identity(&self)->Value {self.identity.value()}
    fn check(&self)->Result<()> {
        let held=self.file.metadata().map_err(err)?;let named=fs::symlink_metadata(&self.path).map_err(err)?;
        custody(&held,self.identity.uid)?;custody(&named,self.identity.uid)?;
        need(held.len()==0 && named.len()==0 && Identity::of(&held)==self.identity
            && Identity::of(&named)==self.identity,"capacity_inode_changed")
    }
    pub fn consume(self)->Result<()> {
        self.check()?;
        #[cfg(test)] edge(&self.path,"inode.before_release")?;
        fs::remove_file(&self.path).map_err(err)?;
        #[cfg(test)] edge(&self.path,"inode.unlinked")?;
        drop(self.file);
        sync_parent(&self.path)?;
        #[cfg(test)] edge(&self.path,"inode.release_durable")?;
        Ok(())
    }
}

/// Deterministic child-only injections. This code is absent from installed
/// binaries and refuses paths outside its freshly created owned fixture tree.
#[cfg(test)]
pub(crate) fn edge(path:&Path,label:&str)->Result<()> {
    let Some(root)=std::env::var_os("CLIMAX_CAPACITY_FAULT_ROOT") else {return Ok(());};
    let root=PathBuf::from(root);
    need(root.file_name().is_some_and(|n|n.to_string_lossy().starts_with("completion-book-"))
        && path.starts_with(&root) && fs::canonicalize(&root).map_err(err)?==root,"capacity_fixture_path")?;
    let m=fs::symlink_metadata(&root).map_err(err)?;
    need(m.uid()==rustix::process::geteuid().as_raw() && m.mode()&0o7777==0o700,"capacity_fixture_custody")?;
    static STEP:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
    let index=STEP.fetch_add(1,std::sync::atomic::Ordering::Relaxed)+1;
    let raw=serde_json::to_vec(&serde_json::json!({"index":index,"label":label,"path":path.strip_prefix(&root).map_err(err)?})).map_err(err)?;
    let mut trace=OpenOptions::new().create(true).append(true).mode(0o600).open(root.join("edges.jsonl")).map_err(err)?;
    trace.write_all(&raw).map_err(err)?;trace.write_all(b"\n").map_err(err)?;trace.sync_all().map_err(err)?;
    let target=std::env::var("CLIMAX_CAPACITY_FAULT_INDEX").ok().and_then(|s|s.parse::<u64>().ok()).unwrap_or(0);
    if index!=target {return Ok(());}
    let mode=std::env::var("CLIMAX_CAPACITY_FAULT_MODE").map_err(err)?;
    if mode=="kill" {rustix::process::kill_process(rustix::process::getpid(),rustix::process::Signal::KILL).map_err(err)?;unreachable!();}
    let number=match mode.as_str() {"eio"=>libc::EIO,"enospc"=>libc::ENOSPC,"edquot"=>libc::EDQUOT,_=>return Err("capacity_fixture_mode".into())};
    Err(std::io::Error::from_raw_os_error(number).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;use serde_json::json;use std::os::unix::fs::DirBuilderExt;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new()->Self {
            static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
            let root=std::env::temp_dir().join(format!("completion-extents-{}-{}",std::process::id(),NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();Self(root)
        }
        fn uid(&self)->u32 {rustix::process::geteuid().as_raw()}
    }
    impl Drop for Fixture {fn drop(&mut self){fs::remove_dir_all(&self.0).unwrap();}}
    #[test]
    fn real_extent_allocation_transfer_restart_and_same_inode_retirement() {
        let f=Fixture::new();let path=f.0.join("owner.extent");let e=Extent::create_empty(&path,f.uid()).unwrap();
        let identity=e.identity();assert_eq!(e.bytes().unwrap(),(0,0));e.reserve(262144).unwrap();e.verify(262144).unwrap();
        assert!(e.reserve(131072).is_err());e.transfer(196608).unwrap();drop(e);
        let e=Extent::open(&path,f.uid(),&identity).unwrap();e.verify(196608).unwrap();e.reserve(262144).unwrap();
        e.transfer(0).unwrap();e.verify(0).unwrap();assert_eq!(e.identity(),identity);
        assert!(Extent::create_empty(&path,f.uid()).is_err());
    }
    #[test]
    fn sparse_or_substituted_extent_cannot_back_completion_credit() {
        let f=Fixture::new();let path=f.0.join("owner.extent");let e=Extent::create_empty(&path,f.uid()).unwrap();
        e.file.set_len(262144).unwrap();assert!(e.verify(262144).is_err());e.reserve(262144).unwrap();
        fs::rename(&path,f.0.join("retained.extent")).unwrap();
        let replacement=Extent::create_empty(&path,f.uid()).unwrap();replacement.reserve(262144).unwrap();
        assert_eq!(e.check().unwrap_err(),"capacity_extent_changed");
        assert!(Extent::open(&path,f.uid(),&e.identity()).is_err());
    }
    #[test]
    fn first_atomic_record_is_allocated_original_and_never_replaces_a_name() {
        let f=Fixture::new();let path=f.0.join("original.entry");
        let original=json!({"original":"retained-operation","state":"intent"});
        let journal=Journal::create_atomic(&path,f.uid(),original.clone()).unwrap();
        let identity=journal.identity();journal.sync_current().unwrap();drop(journal);
        let before=fs::read(&path).unwrap();
        assert!(Journal::create_atomic(&path,f.uid(),json!({"original":"different"})).is_err());
        let reopened=Journal::open(&path,f.uid()).unwrap();
        assert_eq!(reopened.identity(),identity);assert_eq!(reopened.value().unwrap(),&original);
        assert_eq!(fs::read(&path).unwrap(),before);
        assert_eq!(fs::read_dir(&f.0).unwrap().count(),1,"no named partial first record");
    }
    #[test]
    fn torn_successor_keeps_durable_consuming_record_and_never_resets_owner() {
        let f=Fixture::new();let path=f.0.join("original.entry");let binding=json!({"original":"same-operation","state":"intent"});
        let mut journal=Journal::create(&path,f.uid(),binding).unwrap();
        let identity=journal.identity();journal.publish(json!({"original":"same-operation","state":"consuming"})).unwrap();
        let consuming=journal.value().unwrap().clone();let sequence=journal.sequence;drop(journal);
        // A partially overwritten next slot simulates interrupted publication.
        let mut file=OpenOptions::new().write(true).open(&path).unwrap();
        file.seek(SeekFrom::Start(((sequence+1)%2)*SLOT as u64)).unwrap();file.write_all(b"partial").unwrap();file.sync_all().unwrap();drop(file);
        let mut opened=Journal::open(&path,f.uid()).unwrap();assert_eq!(opened.value().unwrap(),&consuming);assert_eq!(opened.identity(),identity);
        opened.publish(json!({"original":"same-operation","state":"recovery_held"})).unwrap();drop(opened);
        assert_eq!(Journal::open(&path,f.uid()).unwrap().value().unwrap()["state"],"recovery_held");
        assert!(Journal::create(&path,f.uid(),json!({})).is_err());
    }
    #[test]
    fn completely_unknown_or_sparse_ledger_stays_operator_recovery_required() {
        let f=Fixture::new();let path=f.0.join("unknown.entry");let file=open(&path,f.uid(),true).unwrap();
        file.set_len((2*SLOT) as u64).unwrap();assert!(Journal::open(&path,f.uid()).is_err());
        allocate(&file,&path,(2*SLOT) as u64).unwrap();
        assert!(matches!(Journal::open(&path,f.uid()),Err(e) if e=="capacity_ledger_reconciliation_required"));
        assert_eq!(file.metadata().unwrap().len(),(2*SLOT) as u64);
    }
}
