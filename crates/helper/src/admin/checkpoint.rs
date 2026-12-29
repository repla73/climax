//! External, root-custody spend-floor projection. The helper journal remains the
//! truth owner; this checkpoint is a monotonic restore/replay fence, never a grant.
use super::{Floor, Result, keys, need};
use climax_contracts::canonical::{canonical, committed};
use serde_json::json;
use std::{fs::{self,File,OpenOptions}, io::{Read,Write}, os::unix::fs::{MetadataExt,OpenOptionsExt}, path::{Path,PathBuf}};
const MAX:usize=4096;
fn protected(path:&Path,directory:bool)->Result<File>{
    need(path.is_absolute() && fs::canonicalize(path)?==path,"admin_checkpoint_custody")?;
    if !cfg!(test) {
        need(rustix::process::geteuid().is_root(),"admin_checkpoint_root_required")?;
        for ancestor in path.ancestors().skip(1) {
            let m=fs::symlink_metadata(ancestor)?;
            need(m.is_dir() && !m.file_type().is_symlink() && m.uid()==0 && m.mode()&0o022==0,"admin_checkpoint_custody")?;
        }
    }
    let file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|if directory {libc::O_DIRECTORY}else{libc::O_NONBLOCK}).open(path)?;
    let m=file.metadata()?;
    need(m.uid()==rustix::process::geteuid().as_raw()
        && if directory {m.is_dir() && m.mode()&0o077==0}else{m.is_file()&&m.nlink()==1&&m.mode()&0o7777==0o600&&m.len()<=MAX as u64},"admin_checkpoint_custody")?;
    Ok(file)
}
fn bytes(file:&mut File)->Result<Vec<u8>>{let mut b=Vec::new();file.take((MAX+1)as u64).read_to_end(&mut b)?;need(b.len()<=MAX,"admin_checkpoint_size")?;Ok(b)}
fn read(path:&Path)->Result<Floor>{Floor::decode(&committed(&bytes(&mut protected(path,false)?)?)?)}
pub(super) struct Checkpoint {path:PathBuf,pending:PathBuf,parent:File,identity:(u64,u64),current:Floor}
impl Checkpoint {
    pub fn open(path:&Path,state_root:&Path,contains:impl Fn(&Floor)->Result<bool>)->Result<Self>{
        need(!path.starts_with(state_root),"admin_checkpoint_must_be_external")?;
        let parent_path=path.parent().ok_or("admin_checkpoint_path")?;
        let parent=protected(parent_path,true)?;let m=parent.metadata()?;
        let current=read(path)?;need(contains(&current)?,"admin_checkpoint_rollback")?;
        let name=path.file_name().and_then(|n|n.to_str()).ok_or("admin_checkpoint_path")?;
        let pending=parent_path.join(format!(".{name}.pending"));
        let mut cp=Self{path:path.into(),pending,parent,identity:(m.dev(),m.ino()),current};
        match fs::symlink_metadata(&cp.pending) {
            Ok(_)=>{
                let value=committed(&bytes(&mut protected(&cp.pending,false)?)?)?;
                keys(&value,&["schema","previous","next"])?;
                need(value["schema"]=="climax.admin-checkpoint-update/1","admin_checkpoint_pending")?;
                let previous=Floor::decode(&value["previous"])?;let next=Floor::decode(&value["next"])?;
                need(next.sequence>previous.sequence && contains(&previous)? && contains(&next)?,"admin_checkpoint_pending")?;
                if cp.current == next {
                    // Rename committed before acknowledgement/intent cleanup.
                    // Exact retained current/new bytes prove this is the same update.
                    fs::remove_file(&cp.pending)?; cp.parent.sync_all()?;
                } else {
                    need(previous==cp.current,"admin_checkpoint_pending")?;
                    // A prepared floor is completed only when authenticated journal
                    // history proves that exact successor. No execution is repeated.
                    cp.publish_pending(&next)?;
                }
            }
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
        }
        Ok(cp)
    }
    fn verify_parent(&self)->Result<()> {
        let parent=protected(self.path.parent().ok_or("admin_checkpoint_path")?,true)?;let m=parent.metadata()?;
        need((m.dev(),m.ino())==self.identity && read(&self.path)?==self.current,"admin_checkpoint_changed")
    }
    fn floor_file(&self,path:&Path)->std::io::Result<File> {
        let file=OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
        let group=self.parent.metadata()?.gid();
        if file.metadata()?.gid()!=group {
            rustix::fs::fchown(&file,None,Some(rustix::process::Gid::from_raw(group)))?;
        }
        Ok(file)
    }
    fn publish_pending(&mut self,next:&Floor)->Result<()> {
        self.verify_parent()?;
        // The intent is retained separately; only a complete canonical floor is
        // published at the public checkpoint path. The exact replacement inode
        // is written and fsynced before rename and parent-directory fsync.
        let replacement=self.path.with_file_name(format!(".{}.replacement",self.path.file_name().and_then(|n|n.to_str()).ok_or("admin_checkpoint_path")?));
        let raw=canonical(&next.value())?;
        match self.floor_file(&replacement) {
            Ok(mut f)=>{f.write_all(&raw)?;f.sync_all()?;self.parent.sync_all()?;},
            Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{
                need(bytes(&mut protected(&replacement,false)?)?==raw,"admin_checkpoint_pending")?;
            }
            Err(e)=>return Err(e.into()),
        }
        self.verify_parent()?;
        fs::rename(&replacement,&self.path)?;self.parent.sync_all()?;
        need(read(&self.path)?==*next,"admin_checkpoint_changed")?;
        self.current=next.clone();
        fs::remove_file(&self.pending)?;self.parent.sync_all()?;
        Ok(())
    }
    pub fn advance(&mut self,next:&Floor)->Result<()> {
        if next==&self.current{return self.verify_parent();}
        need(next.sequence>self.current.sequence,"admin_checkpoint_rollback")?;self.verify_parent()?;
        let raw=canonical(&json!({"schema":"climax.admin-checkpoint-update/1","previous":self.current.value(),"next":next.value()}))?;
        let mut pending=self.floor_file(&self.pending)?;
        pending.write_all(&raw)?;pending.sync_all()?;self.parent.sync_all()?;
        self.publish_pending(next)
    }
}
