//! Separate UID-stable backend read transport. This never changes the existing
//! owner-private Endpoint/PID-pinned transport or grants host action authority.
use crate::{Inode, MAX_CONNECTIONS, Result, err, inode, need};
use std::{fs, os::unix::fs::{FileTypeExt,MetadataExt,PermissionsExt},path::{Path,PathBuf}};
use tokio::net::{UnixListener,UnixStream};

pub struct ReadEndpoint {
    pub listener: UnixListener,
    path: PathBuf,
    parent: Inode,
    socket: Inode,
    gid: u32,
    peer_uids: Vec<u32>,
}
fn parent_check(path: &Path,gid:u32)->Result<()> {
    need(!rustix::process::geteuid().is_root()&&rustix::process::getuid()==rustix::process::geteuid(),"nonprivileged_only")?;
    let m=fs::symlink_metadata(path).map_err(err)?;
    need(path.is_absolute()&&fs::canonicalize(path).map_err(err)?==path&&m.is_dir()&&!m.file_type().is_symlink()
        &&m.uid()==rustix::process::geteuid().as_raw()&&m.gid()==gid&&m.mode()&0o777==0o750,"unsafe_read_parent")?;
    for ancestor in path.ancestors().skip(1) {
        let a=fs::symlink_metadata(ancestor).map_err(err)?;
        need(a.is_dir()&&!a.file_type().is_symlink()&&a.mode()&0o022==0
            &&[0,rustix::process::geteuid().as_raw()].contains(&a.uid()),"unsafe_read_ancestor")?;
    }
    Ok(())
}
fn socket_check(path:&Path,gid:u32)->Result<Inode>{
    let m=fs::symlink_metadata(path).map_err(err)?;
    need(m.file_type().is_socket()&&!m.file_type().is_symlink()&&m.uid()==rustix::process::geteuid().as_raw()
        &&m.gid()==gid&&m.mode()&0o777==0o660,"unsafe_read_socket")?;Ok(inode(&m))
}
impl ReadEndpoint {
    pub fn bind(path:&Path,peer_uid:u32,gid:u32)->Result<Self>{
        Self::bind_many(path, &[peer_uid], gid)
    }
    /// Several explicitly configured application UIDs may share the native
    /// execution transport. Each request still needs signed native authority.
    pub fn bind_many(path:&Path,peer_uids:&[u32],gid:u32)->Result<Self>{
        need(!peer_uids.is_empty()&&peer_uids.len()<=16
            &&peer_uids.iter().all(|uid|*uid!=0&&*uid!=rustix::process::geteuid().as_raw())
            &&peer_uids.iter().enumerate().all(|(i,uid)|!peer_uids[..i].contains(uid))
            &&path.file_name().is_some()&&path.as_os_str().len()<108,"invalid_read_peer")?;
        let parent=path.parent().ok_or("unsafe_read_endpoint")?;parent_check(parent,gid)?;
        let p=inode(&fs::symlink_metadata(parent).map_err(err)?);
        if fs::symlink_metadata(path).is_ok(){
            let old=socket_check(path,gid)?;
            // A full live backlog must never block startup or be mistaken for
            // a stale socket. Only immediate ECONNREFUSED proves abandonment.
            let probe=rustix::net::socket_with(rustix::net::AddressFamily::UNIX,rustix::net::SocketType::STREAM,
                rustix::net::SocketFlags::NONBLOCK|rustix::net::SocketFlags::CLOEXEC,None).map_err(err)?;
            let address=rustix::net::SocketAddrUnix::new(path).map_err(err)?;
            match rustix::net::connect(&probe,&address) {
                Err(e) if e==rustix::io::Errno::CONNREFUSED=>{},
                _=>return Err("live_or_unproved_read_socket".into()),
            }
            parent_check(parent,gid)?;need(socket_check(path,gid)?==old,"endpoint_replaced")?;
            fs::remove_file(path).map_err(err)?;
        }
        let listener=UnixListener::bind(path).map_err(err)?;
        let created=inode(&fs::symlink_metadata(path).map_err(err)?);
        let finish=(||{
            rustix::net::listen(&listener,MAX_CONNECTIONS as i32).map_err(err)?;
            rustix::fs::chown(path,None,Some(rustix::process::Gid::from_raw(gid))).map_err(err)?;
            fs::set_permissions(path,fs::Permissions::from_mode(0o660)).map_err(err)?;
            let socket=socket_check(path,gid)?;need(inode(&fs::symlink_metadata(parent).map_err(err)?)==p,"endpoint_replaced")?;
            Ok(socket)
        })();
        let socket=match finish {Ok(socket)=>socket,Err(error)=>{
            if parent_check(parent,gid).is_ok()&&fs::symlink_metadata(parent).is_ok_and(|m|inode(&m)==p)
                &&fs::symlink_metadata(path).is_ok_and(|m|m.file_type().is_socket()&&m.uid()==rustix::process::geteuid().as_raw()&&inode(&m)==created){let _=fs::remove_file(path);}
            return Err(error);
        }};
        Ok(Self{listener,path:path.into(),parent:p,socket,gid,peer_uids:peer_uids.to_vec()})
    }
    pub fn check(&self)->Result<()>{
        let parent=self.path.parent().ok_or("unsafe_read_endpoint")?;parent_check(parent,self.gid)?;
        need(inode(&fs::symlink_metadata(parent).map_err(err)?)==self.parent&&socket_check(&self.path,self.gid)?==self.socket,"endpoint_replaced")
    }
    pub fn verify(&self,stream:&UnixStream)->Result<()>{
        self.check()?;need(self.peer_uids.contains(&stream.peer_cred().map_err(err)?.uid()),"read_peer_denied")
    }
}
impl Drop for ReadEndpoint {fn drop(&mut self){if self.check().is_ok(){let _=fs::remove_file(&self.path);}}}
