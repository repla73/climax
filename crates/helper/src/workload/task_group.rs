//! One root-owned kernel task budget per authenticated workload. The monitor
//! stays in the service cgroup; only its child joins before dropping identity.
use super::*;
use std::{io::{Read, Write}, time::{Duration, Instant}};
use rustix::process::{Pid, PidfdFlags, Signal};

const SERVICE: &str = "/system.slice/climax-host.service";
const CGROUP2: i64 = 0x63677270;

pub(super) struct TaskGroup {
    parent: File,
    directory: File,
    path: std::path::PathBuf,
}

fn directory(path: &Path) -> Result<File> {
    let fd = rustix::fs::openat2(rustix::fs::CWD, path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(), rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS)?;
    let file=File::from(fd);
    let m=file.metadata()?;
    need(m.uid()==0 && m.mode() & 0o022==0
        && rustix::fs::fstatfs(&file)?.f_type as i64==CGROUP2,"workload_cgroup_custody")?;
    Ok(file)
}

fn control(dir: &File, name: &str, write: bool) -> Result<File> {
    let flags=if write {rustix::fs::OFlags::WRONLY} else {rustix::fs::OFlags::RDONLY};
    let file=File::from(rustix::fs::openat(dir,name,
        flags | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC, rustix::fs::Mode::empty())?);
    let m=file.metadata()?;
    need(m.is_file() && m.uid()==0 && m.mode() & 0o022==0,"workload_cgroup_control")?;
    Ok(file)
}

fn read(dir: &File, name: &str) -> Result<String> {
    let mut text=String::new();control(dir,name,false)?.take(65537).read_to_string(&mut text)?;
    need(text.len()<=65536,"workload_cgroup_bounds")?;Ok(text)
}

impl TaskGroup {
    pub(super) fn create(limit: u64) -> Result<Self> {
        // Caller paths, arbitrary delegated cgroups and other units are never
        // accepted by this setuid boundary. Inheritance binds the pinned peer.
        need(fs::read_to_string("/proc/self/cgroup")?==format!("0::{SERVICE}/manager\n"),"workload_cgroup_service")?;
        Self::create_at(Path::new("/sys/fs/cgroup/system.slice/climax-host.service"),limit)
    }

    pub(super) fn create_at(path: &Path, limit: u64) -> Result<Self> {
        need((1..=4096).contains(&limit),"workload_cgroup_limit")?;
        let parent=directory(path)?;
        need(read(&parent,"cgroup.controllers")?.split_whitespace().any(|s|s=="pids"),"workload_cgroup_pids_required")?;
        // Only a root-owned, explicitly delegated service may own this subtree.
        let mut marker=[0u8;8];
        need(rustix::fs::fgetxattr(&parent,"user.delegate",&mut marker[..])?==1
            && marker[0]==b'1' && read(&parent,"cgroup.type")?.trim()=="domain"
            && read(&parent,"cgroup.procs")?.trim().is_empty(),"workload_cgroup_delegation")?;
        control(&parent,"cgroup.subtree_control",true)?.write_all(b"+pids")?;
        let name=format!("climax-workload-{}",std::process::id());
        // Exclusive creation: never adopt a stale or independently owned group.
        // Arm ownership immediately after mkdir, before any fallible open or
        // chmod. The kernel only permits rmdir of an empty, unnested cgroup.
        struct Pending<'a>(&'a File, &'a str);
        impl Drop for Pending<'_> {
            fn drop(&mut self) { let _=rustix::fs::unlinkat(self.0,self.1,rustix::fs::AtFlags::REMOVEDIR); }
        }
        rustix::fs::mkdirat(&parent,name.as_str(),rustix::fs::Mode::from_raw_mode(0o700))?;
        let pending=Pending(&parent,&name);
        creation_cut("mkdir")?;
        let path=path.join(&name);
        let directory=directory(&path)?;
        creation_cut("open")?;
        rustix::fs::fchmod(&directory,rustix::fs::Mode::from_raw_mode(0o700))?;
        creation_cut("chmod")?;
        // Ordinary domain leaves need no multi-syscall type conversion.
        need(read(&directory,"cgroup.type")?.trim()=="domain","workload_cgroup_type")?;
        creation_cut("type")?;
        let group=Self{parent:parent.try_clone()?,directory,path};
        control(&group.directory,"pids.max",true)?.write_all(limit.to_string().as_bytes())?;
        creation_cut("limit")?;
        need(read(&group.directory,"pids.max")?.trim()==limit.to_string()
            && read(&group.directory,"pids.current")?.trim()=="0","workload_cgroup_limit")?;
        std::mem::forget(pending);
        Ok(group)
    }

    pub(super) fn join_file(&self) -> Result<File> { control(&self.directory,"cgroup.procs",true) }

    fn members(&self) -> Result<Vec<u32>> {
        // This is a verified domain leaf. cgroup.procs already lists leaders,
        // while pids.current continues to account for individual tasks.
        let mut leaders = BTreeSet::new();
        for value in read(&self.directory, "cgroup.procs")?.split_whitespace() {
            let pid = value.parse::<u32>()?;
            need(pid > 1, "workload_cgroup_pid")?;
            leaders.insert(pid);
        }
        Ok(leaders.into_iter().collect())
    }

    pub(super) fn empty(&self) -> Result<bool> {
        Ok(read(&self.directory,"pids.current")?.trim()=="0"
            && read(&self.directory,"cgroup.threads")?.trim().is_empty())
    }

    pub(super) fn signal(&self, signal: Signal) -> Result<()> {
        for raw in self.members()? {
            let pid=Pid::from_raw(i32::try_from(raw)?).ok_or("workload_cgroup_pid")?;
            match rustix::process::pidfd_open(pid,PidfdFlags::empty()) {
                Ok(fd)=>{
                    // Recheck membership after opening the lifetime handle, so
                    // PID reuse cannot redirect a signal to an unrelated task.
                    if current_member(raw, &self.path)? {
                        let held = self.directory.metadata()?;
                        let named = directory(&self.path)?.metadata()?;
                        need((held.dev(), held.ino()) == (named.dev(), named.ino()), "workload_cgroup_custody")?;
                        match rustix::process::pidfd_send_signal(&fd,signal) {
                            Ok(())|Err(rustix::io::Errno::SRCH)=>{},Err(e)=>return Err(e.into())
                        }
                    }
                }
                Err(rustix::io::Errno::SRCH)=>{},Err(e)=>return Err(e.into())
            }
        }
        Ok(())
    }
}

// The pidfd held by the caller binds the signal to one process lifetime.
fn current_member(pid: u32, path: &Path) -> Result<bool> {
    let relative = path.strip_prefix("/sys/fs/cgroup")?.to_str().ok_or("workload_cgroup_path")?;
    let membership = match fs::read_to_string(format!("/proc/{pid}/cgroup")) {
        Ok(value) => value,
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    Ok(membership == format!("0::/{relative}\n"))
}

#[cfg(test)]
mod membership_tests {
    use super::*;

    #[test]
    fn membership_recheck_accepts_only_the_exact_unified_group() {
        let membership = fs::read_to_string("/proc/self/cgroup").unwrap();
        let relative = membership.strip_prefix("0::/").unwrap().strip_suffix('\n').unwrap();
        let path = Path::new("/sys/fs/cgroup").join(relative);
        let pid = std::process::id();
        assert!(current_member(pid, &path).unwrap());
        assert!(!current_member(pid, &path.join("unrelated")).unwrap());
        assert!(!current_member(u32::MAX, &path).unwrap());
        assert!(current_member(pid, Path::new("/tmp")).is_err());
    }
}

impl Drop for TaskGroup {
    fn drop(&mut self) {
        // This guard outlives Tree. Failure never turns into proven cleanup;
        // the enclosing service cgroup remains the maintenance safety boundary.
        let until=Instant::now()+Duration::from_secs(3);
        while self.empty().ok()==Some(false) && Instant::now()<until {
            let _=self.signal(Signal::KILL);
            std::thread::sleep(Duration::from_millis(2));
        }
        if self.empty().ok()==Some(true) {
            if let Some(name)=self.path.file_name() {
                let same=directory(&self.path).and_then(|named|{
                    let a=self.directory.metadata()?;let b=named.metadata()?;
                    Ok((a.dev(),a.ino())==(b.dev(),b.ino()))
                });
                if same.ok()==Some(true) {
                    let _=rustix::fs::unlinkat(&self.parent,name,rustix::fs::AtFlags::REMOVEDIR);
                }
            }
        }
    }
}

#[cfg(not(test))]
fn creation_cut(_: &str) -> Result<()> { Ok(()) }
#[cfg(test)]
fn creation_cut(stage: &str) -> Result<()> {
    if std::env::var("CLIMAX_CGROUP_CUT").ok().as_deref()==Some(stage) {
        if std::env::var("CLIMAX_CGROUP_KILL").ok().as_deref()==Some("1") {
            rustix::process::kill_process(rustix::process::getpid(),Signal::KILL)?;
        }
        return Err("workload_cgroup_fixture_cut".into());
    }
    Ok(())
}
