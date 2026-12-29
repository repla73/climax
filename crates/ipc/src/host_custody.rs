//! Exclusive host-controller custody, never native admission or outcome truth.
//!
//! The controller passes its existing flock description across fork/exec. Each
//! writer retains it before reading configuration, then validates it against the
//! exact installation lock before opening activation or a native domain. Direct
//! writers acquire that same lock themselves. Readers do neither. Drop is close
//! only: LOCK_UN would unlock every sibling sharing the inherited description.
use crate::{Result, err, need, private_root};
use std::{fs::{self, File, OpenOptions}, os::{fd::FromRawFd,
    unix::fs::{MetadataExt, OpenOptionsExt}}, path::{Path, PathBuf}};

pub const CONTRACT: &str = "climax.host-custody/1";
pub const DESCRIPTOR_ENV: &str = "CLIMAX_HOST_CUSTODY_FD";

/// fcntl validates a raw number in the kernel and returns a new, owned FD. No
/// BorrowedFd or File is constructed from the untrusted input number. The only
/// from_raw_fd receives the successful F_DUPFD_CLOEXEC result exactly once.
#[allow(unsafe_code)] // Only this function accepts the documented exec FD.
pub fn duplicate_fd(raw: i32) -> Result<File> {
    need(raw >= 3, "host_custody_descriptor")?;
    let copy = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) };
    need(copy >= 0, "host_custody_descriptor")?;
    let file = unsafe { File::from_raw_fd(copy) };
    // The inherited original is also CLOEXEC. Workload exec must not prolong
    // owner custody; workload descendants have separate cgroup/journal proof.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    need(flags >= 0 && unsafe { libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) } >= 0,
        "host_custody_descriptor")?;
    Ok(file)
}

/// Call only for an effect-capable entrypoint, before any config wait. Its
/// returned File intentionally lives through entrypoint completion. Metadata
/// and native read-only snapshot paths never call this function.
pub fn inherited_descriptor() -> Result<Option<File>> {
    match std::env::var(DESCRIPTOR_ENV) {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err("host_custody_descriptor".into()),
        Ok(raw) => {
            need(!raw.is_empty() && raw.bytes().all(|b|b.is_ascii_digit()), "host_custody_descriptor")?;
            duplicate_fd(raw.parse().map_err(|_| "host_custody_descriptor")?).map(Some)
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Identity(u64, u64, u32, u32, u32, u64);
fn identity(m: &fs::Metadata) -> Identity { Identity(m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink()) }
// Directory link counts change when child directories are created or removed.
// Custody binds their inode, owner and permissions independently of children.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DirectoryIdentity(u64, u64, u32, u32, u32);
fn directory_identity(m: &fs::Metadata) -> DirectoryIdentity { DirectoryIdentity(m.dev(),m.ino(),m.uid(),m.gid(),m.mode()) }

#[derive(Debug)]
pub struct HostCustody {
    root: PathBuf,
    parents: [DirectoryIdentity; 2],
    lock: Identity,
    // Last: close-only lease outlives the checked metadata and no Drop unlocks.
    file: File,
}
impl HostCustody {
    pub fn open(root: &Path) -> Result<Self> {
        let inherited=inherited_descriptor()?;
        Self::open_with(root,inherited)
    }
    fn open_with(root: &Path, inherited: Option<File>) -> Result<Self> {
        private_root(root)?;private_root(&root.join("run"))?;
        let parents=[directory_identity(&fs::symlink_metadata(root).map_err(err)?),
            directory_identity(&fs::symlink_metadata(root.join("run")).map_err(err)?)];
        let path=root.join("run/launcher.lock");
        let file=match inherited {
            Some(file)=>file,
            None=>OpenOptions::new().read(true).write(true).create(true).mode(0o600)
                .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK).open(&path).map_err(err)?,
        };
        let held=file.metadata().map_err(err)?;
        need(held.is_file() && held.nlink()==1 && held.uid()==rustix::process::geteuid().as_raw()
            && held.mode()&0o7777==0o600 && held.len()==0,"host_custody_lock")?;
        need(identity(&fs::symlink_metadata(&path).map_err(err)?)==identity(&held),"host_custody_changed")?;
        // Idempotent for an inherited description; exclusive/busy for a direct
        // writer. No adoption of a lock held only by a different description.
        file.try_lock().map_err(|_|"host_custody_busy")?;
        let out=Self {root:root.into(),parents,lock:identity(&held),file};out.check()?;Ok(out)
    }
    pub fn watch_paths(&self) -> Vec<PathBuf> {
        // Do not subscribe to every child event in root/run (readiness changes
        // there routinely). Parent identities are checked on every hot edge
        // and bounded background check; watcher events only accelerate checks.
        vec![self.root.join("run/launcher.lock")]
    }
    pub fn check(&self) -> Result<()> {
        for (path,original) in [(&self.root,&self.parents[0]),(&self.root.join("run"),&self.parents[1])] {
            private_root(path)?;
            need(directory_identity(&fs::symlink_metadata(path).map_err(err)?)==*original,"host_custody_changed")?;
        }
        let held=self.file.metadata().map_err(err)?;
        need(held.len()==0 && identity(&held)==self.lock
            && identity(&fs::symlink_metadata(self.root.join("run/launcher.lock")).map_err(err)?)==self.lock,
            "host_custody_changed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{fd::AsRawFd, unix::fs::DirBuilderExt};
    struct Fixture(PathBuf);
    impl Fixture {
        fn new()->Self {
            static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
            let root=std::env::temp_dir().join(format!("custody-{}-{}",std::process::id(),NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            fs::DirBuilder::new().mode(0o700).create(root.join("run")).unwrap();Self(root)
        }
    }
    impl Drop for Fixture { fn drop(&mut self){fs::remove_dir_all(&self.0).unwrap();} }
    #[test]
    fn direct_writer_is_excluded_until_last_inherited_owner_closes() {
        let f=Fixture::new();let parent=HostCustody::open_with(&f.0,None).unwrap();
        assert_eq!(HostCustody::open_with(&f.0,None).unwrap_err(),"host_custody_busy");
        let sibling=HostCustody::open_with(&f.0,Some(duplicate_fd(parent.file.as_raw_fd()).unwrap())).unwrap();
        drop(parent);sibling.check().unwrap();
        assert_eq!(HostCustody::open_with(&f.0,None).unwrap_err(),"host_custody_busy");
        drop(sibling);HostCustody::open_with(&f.0,None).unwrap();
    }
    #[test]
    fn replaced_lock_or_wrong_inherited_description_is_rejected() {
        let f=Fixture::new();let owner=HostCustody::open_with(&f.0,None).unwrap();
        let other=Fixture::new();let wrong=HostCustody::open_with(&other.0,None).unwrap();
        assert_eq!(HostCustody::open_with(&f.0,Some(duplicate_fd(wrong.file.as_raw_fd()).unwrap())).unwrap_err(),"host_custody_changed");
        fs::remove_file(f.0.join("run/launcher.lock")).unwrap();
        let replacement=HostCustody::open_with(&f.0,None).unwrap();
        assert_eq!(owner.check(),Err("host_custody_changed".into()));drop(replacement);
        assert!(duplicate_fd(-1).is_err());assert!(duplicate_fd(2).is_err());
    }
    #[test]
    fn child_creation_rename_and_removal_preserve_root_and_run_custody() {
        let f=Fixture::new();let owner=HostCustody::open_with(&f.0,None).unwrap();
        for parent in [&f.0,&f.0.join("run")] {
            let child=parent.join("child");let renamed=parent.join("renamed");
            fs::DirBuilder::new().mode(0o700).create(&child).unwrap();owner.check().unwrap();
            fs::rename(&child,&renamed).unwrap();owner.check().unwrap();
            fs::remove_dir(&renamed).unwrap();owner.check().unwrap();
            fs::write(&child,b"child").unwrap();owner.check().unwrap();
            fs::rename(&child,&renamed).unwrap();owner.check().unwrap();
            fs::remove_file(&renamed).unwrap();owner.check().unwrap();
        }
    }
    #[test]
    fn replacing_either_root_or_run_rejects_custody() {
        for replace_root in [true,false] {
            let f=Fixture::new();let owner=HostCustody::open_with(&f.0,None).unwrap();
            let parent=if replace_root {f.0.clone()} else {f.0.join("run")};
            let moved=parent.with_extension("retained");
            fs::rename(&parent,&moved).unwrap();
            fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
            assert_eq!(owner.check(),Err("host_custody_changed".into()));
            fs::remove_dir(&parent).unwrap();fs::rename(&moved,&parent).unwrap();
            owner.check().unwrap();
        }
    }
    #[test]
    fn adding_a_lock_hardlink_rejects_held_and_new_custody() {
        let f=Fixture::new();let owner=HostCustody::open_with(&f.0,None).unwrap();
        let alias=f.0.join("run/launcher.lock.alias");
        fs::hard_link(f.0.join("run/launcher.lock"),&alias).unwrap();
        assert_eq!(owner.check(),Err("host_custody_changed".into()));
        assert_eq!(HostCustody::open_with(&f.0,None).unwrap_err(),"host_custody_lock");
        fs::remove_file(alias).unwrap();owner.check().unwrap();
    }

}
