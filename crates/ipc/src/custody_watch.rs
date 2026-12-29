//! Best-effort wakeups for protected paths; never an authorization cache.
//! Every notification requires exact revalidation. Missing watches, overflow,
//! and reader failure fall back to the owner's bounded authoritative sweep.
use crate::{Result, err};
use rustix::fs::inotify;
use std::{collections::{BTreeMap, BTreeSet}, ffi::OsString, mem::MaybeUninit,
    os::{fd::OwnedFd, unix::ffi::OsStrExt}, path::PathBuf};
use tokio::io::unix::AsyncFd;

pub struct CustodyWatch {
    fd: AsyncFd<OwnedFd>,
    children: BTreeMap<i32, BTreeSet<OsString>>,
}
impl CustodyWatch {
    pub fn open(paths: impl IntoIterator<Item = PathBuf>) -> Result<Self> {
        let mut directories: BTreeMap<PathBuf, BTreeSet<OsString>> = BTreeMap::new();
        for path in paths {
            // Watch every ancestor edge, including replacement of a whole
            // package directory. Ignore unrelated names in shared ancestors.
            for child in path.ancestors() {
                if let (Some(parent), Some(name)) = (child.parent(), child.file_name()) {
                    directories.entry(parent.into()).or_default().insert(name.into());
                }
            }
        }
        let fd = inotify::init(inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK).map_err(err)?;
        let mut children: BTreeMap<i32, BTreeSet<OsString>> = BTreeMap::new();
        let flags = inotify::WatchFlags::MODIFY | inotify::WatchFlags::ATTRIB
            | inotify::WatchFlags::CREATE | inotify::WatchFlags::DELETE
            | inotify::WatchFlags::MOVED_FROM | inotify::WatchFlags::MOVED_TO
            | inotify::WatchFlags::DELETE_SELF | inotify::WatchFlags::MOVE_SELF
            | inotify::WatchFlags::ONLYDIR | inotify::WatchFlags::DONT_FOLLOW;
        for (path, names) in directories {
            let wd = inotify::add_watch(&fd, path, flags).map_err(err)?;
            children.entry(wd).or_default().extend(names);
        }
        Ok(Self { fd: AsyncFd::new(fd).map_err(err)?, children })
    }
    /// false: revalidate protected paths. true: revalidate and retire this
    /// monitor, retaining the authoritative fallback and full admission checks.
    pub async fn changed(&self) -> Result<bool> {
        loop {
            let mut ready = self.fd.readable().await.map_err(err)?;
            let mut bytes = [MaybeUninit::uninit(); 16 * 1024];
            let mut reader = inotify::Reader::new(self.fd.get_ref(), &mut bytes);
            let mut relevant = false;
            let mut events = 0;
            loop {
                match reader.next() {
                    Ok(event) => {
                        events += 1;
                        // A shared-ancestor event flood must not occupy the
                        // serialized owner indefinitely. Revalidate now and
                        // fall back rather than silently discard notifications.
                        if events > 1024 { return Ok(true); }
                        if event.events().intersects(inotify::ReadFlags::QUEUE_OVERFLOW
                            | inotify::ReadFlags::IGNORED | inotify::ReadFlags::UNMOUNT) {
                            return Ok(true);
                        }
                        relevant |= match event.file_name() {
                            None => true,
                            Some(name) => self.children.get(&event.wd()).is_some_and(|names|
                                names.contains(std::ffi::OsStr::from_bytes(name.to_bytes()))),
                        };
                    }
                    Err(error) if error == rustix::io::Errno::AGAIN => break,
                    Err(error) if error == rustix::io::Errno::INTR => continue,
                    Err(error) => return Err(err(error)),
                }
            }
            ready.clear_ready();
            if relevant { return Ok(false); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, time::Duration};
    #[test]
    fn protected_changes_wake_but_unrelated_siblings_do_not() {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let root = std::env::temp_dir().join(format!("custody-watch-{}", std::process::id()));
            fs::create_dir(&root).unwrap();
            let protected = root.join("protected"); fs::write(&protected, b"before").unwrap();
            let watch = CustodyWatch::open([protected.clone()]).unwrap();
            fs::write(root.join("unrelated"), b"ordinary activity").unwrap();
            assert!(tokio::time::timeout(Duration::from_millis(30), watch.changed()).await.is_err());
            fs::write(&protected, b"after").unwrap();
            assert!(!tokio::time::timeout(Duration::from_secs(1), watch.changed()).await.unwrap().unwrap());
            let renamed = root.with_extension("moved"); fs::rename(&root, &renamed).unwrap();
            assert!(!tokio::time::timeout(Duration::from_secs(1), watch.changed()).await.unwrap().unwrap());
            fs::remove_dir_all(renamed).unwrap();
        });
    }
}
