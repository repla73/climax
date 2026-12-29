//! Bounded ownership for native Unix listeners, not a peer identity or grant.
//!
//! A protected parent excludes other UIDs; processes with the same filesystem
//! authority remain trusted. A short parent-directory flock serializes our own
//! start/stop transactions. It is never held while serving or between endpoints.
//! An immutable 0600 receipt names one exact inode. A refused socket without that
//! receipt is foreign. Publication is NOREPLACE, after the receipt is durable.
//!
//! Crashes before receipt publication can leave at most one randomly named,
//! unexposed socket and one receipt temporary per interrupted bind. We never
//! scan or unlink these unproved names. They cannot block a fresh bind; an administrator can
//! inspect them during stopped maintenance. Resource exhaustion fails closed.
//! Crashes after receipt publication reconcile at most that one receipted inode.
use crate::{Inode, MAX_CONNECTIONS, Result, err, inode, need};
use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::UnixListener,
        },
    },
    path::{Path, PathBuf},
};

const SCHEMA: &str = "climax.owned-socket/1";
const RECORD_LIMIT: u64 = 4096;

struct Parent {
    path: PathBuf,
    file: File,
    id: Inode,
    mode: u32,
}
struct Lease<'a>(&'a File);
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
fn parent_metadata(path: &Path, mode: u32) -> Result<fs::Metadata> {
    let uid = rustix::process::geteuid();
    need(
        !uid.is_root() && uid == rustix::process::getuid(),
        "nonprivileged_only",
    )?;
    let m = fs::symlink_metadata(path).map_err(err)?;
    need(
        path.is_absolute()
            && fs::canonicalize(path).map_err(err)?.as_os_str() == path.as_os_str()
            && m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == uid.as_raw()
            && if mode == 0o600 {
                m.mode() & 0o077 == 0
            } else {
                m.mode() & 0o027 == 0
            },
        "unsafe_socket_parent",
    )?;
    for ancestor in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(ancestor).map_err(err)?;
        need(
            m.is_dir()
                && !m.file_type().is_symlink()
                && m.mode() & 0o022 == 0
                && [0, uid.as_raw()].contains(&m.uid()),
            "unsafe_socket_ancestor",
        )?;
    }
    Ok(m)
}
impl Parent {
    fn open(path: &Path, mode: u32) -> Result<Self> {
        let id = inode(&parent_metadata(path, mode)?);
        let file = File::from(
            rustix::fs::open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(err)?,
        );
        need(
            inode(&file.metadata().map_err(err)?) == id,
            "socket_parent_replaced",
        )?;
        Ok(Self {
            path: path.into(),
            file,
            id,
            mode,
        })
    }
    fn check(&self) -> Result<()> {
        need(
            inode(&parent_metadata(&self.path, self.mode)?) == self.id
                && inode(&self.file.metadata().map_err(err)?) == self.id,
            "socket_parent_replaced",
        )
    }
    fn lease(&self) -> Result<Lease<'_>> {
        self.file.try_lock().map_err(|_| "socket_lifecycle_busy")?;
        let lease = Lease(&self.file);
        self.check()?;
        Ok(lease)
    }
    fn at(&self, name: &str) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd())).join(name)
    }
    fn sync(&self) -> Result<()> {
        self.file.sync_all().map_err(err)
    }
    fn remove(&self, name: &str) -> Result<()> {
        self.check()?;
        rustix::fs::unlinkat(&self.file, name, AtFlags::empty()).map_err(err)?;
        self.sync()
    }
    fn publish(&self, from: &str, to: &str) -> Result<()> {
        self.check()?;
        rustix::fs::renameat_with(&self.file, from, &self.file, to, RenameFlags::NOREPLACE)
            .map_err(err)
    }
}

/// O_PATH pins prevent inode reuse while a custody check/cleanup is in flight.
struct Pin {
    file: File,
    metadata: fs::Metadata,
}
impl Pin {
    fn open(parent: &Parent, name: &str) -> Result<Option<Self>> {
        let fd = match rustix::fs::openat(
            &parent.file,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(e) if e == rustix::io::Errno::NOENT => return Ok(None),
            Err(e) => return Err(err(e)),
        };
        let file = File::from(fd);
        let metadata = file.metadata().map_err(err)?;
        Ok(Some(Self { file, metadata }))
    }
    fn check(&self, parent: &Parent, name: &str) -> Result<()> {
        parent.check()?;
        let m = fs::symlink_metadata(parent.at(name)).map_err(err)?;
        let held = self.file.metadata().map_err(err)?;
        need(
            same_file(&self.metadata, &m) && same_file(&self.metadata, &held),
            "socket_object_replaced",
        )
    }
    fn read(&self) -> Result<Vec<u8>> {
        let mut raw = Vec::new();
        File::open(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
            .map_err(err)?
            .take(RECORD_LIMIT + 1)
            .read_to_end(&mut raw)
            .map_err(err)?;
        need(raw.len() as u64 <= RECORD_LIMIT, "unsafe_socket_receipt")?;
        Ok(raw)
    }
}
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    inode(a) == inode(b)
        && a.uid() == b.uid()
        && a.gid() == b.gid()
        && a.mode() == b.mode()
        && a.nlink() == b.nlink()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}
fn socket_metadata(m: &fs::Metadata, gid: u32, mode: u32) -> Result<()> {
    need(
        m.file_type().is_socket()
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.gid() == gid
            && m.mode() & 0o7777 == mode
            && m.nlink() == 1,
        "unsafe_socket",
    )
}
fn receipt_metadata(m: &fs::Metadata, gid: u32) -> Result<()> {
    need(
        m.is_file()
            && !m.file_type().is_symlink()
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.gid() == gid
            && m.mode() & 0o7777 == 0o600
            && m.nlink() == 1
            && m.len() > 0
            && m.len() <= RECORD_LIMIT,
        "unsafe_socket_receipt",
    )
}
fn socket_id(m: &fs::Metadata) -> Value {
    // rename changes ctime, but does not change the socket's creation mtime.
    json!({"dev":m.dev().to_string(),"ino":m.ino().to_string(),"mtime":m.mtime(),"mtime_nsec":m.mtime_nsec()})
}
fn validate_receipt(
    v: &Value,
    path: &Path,
    parent: &Parent,
    gid: u32,
    mode: u32,
) -> Result<String> {
    crate::keys(
        v,
        &[
            "schema", "endpoint", "parent", "uid", "gid", "mode", "socket", "staged",
        ],
    )?;
    crate::keys(&v["socket"], &["dev", "ino", "mtime", "mtime_nsec"])?;
    let staged = crate::text(&v["staged"])?;
    need(
        v["schema"] == SCHEMA
            && v["endpoint"] == path.to_str().ok_or("invalid_socket")?
            && v["parent"] == json!([parent.id.0.to_string(), parent.id.1.to_string()])
            && v["uid"] == rustix::process::geteuid().as_raw()
            && v["gid"] == gid
            && v["mode"] == mode
            && staged.len() == 47
            && staged.starts_with(".climax-socket-")
            && staged[15..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "unsafe_socket_receipt",
    )?;
    for key in ["dev", "ino"] {
        let text = crate::text(&v["socket"][key])?;
        need(
            text.parse::<u64>().is_ok_and(|n| n.to_string() == text),
            "unsafe_socket_receipt",
        )?;
    }
    for key in ["mtime", "mtime_nsec"] {
        need(v["socket"][key].as_i64().is_some(), "unsafe_socket_receipt")?;
    }
    Ok(staged.into())
}
fn temporary(prefix: &str) -> Result<String> {
    let mut nonce = [0; 16];
    File::open("/dev/urandom")
        .map_err(err)?
        .read_exact(&mut nonce)
        .map_err(err)?;
    Ok(format!(
        "{prefix}{}",
        climax_contracts::canonical::hex(&nonce)
    ))
}
fn refused(parent: &Parent, name: &str) -> Result<()> {
    let probe = rustix::net::socket_with(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::STREAM,
        rustix::net::SocketFlags::NONBLOCK | rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .map_err(err)?;
    let address = rustix::net::SocketAddrUnix::new(parent.at(name)).map_err(err)?;
    match rustix::net::connect(&probe, &address) {
        Err(e) if e == rustix::io::Errno::CONNREFUSED => Ok(()),
        _ => Err("live_or_unproved_socket".into()),
    }
}
fn reconcile(
    parent: &Parent,
    path: &Path,
    name: &str,
    receipt_name: &str,
    gid: u32,
    mode: u32,
) -> Result<()> {
    let public = Pin::open(parent, name)?;
    let Some(receipt) = Pin::open(parent, receipt_name)? else {
        return need(public.is_none(), "unowned_socket");
    };
    receipt_metadata(&receipt.metadata, gid)?;
    let value = crate::decode(&receipt.read()?)?;
    receipt.check(parent, receipt_name)?;
    let staged_name = validate_receipt(&value, path, parent, gid, mode)?;
    let staged = Pin::open(parent, &staged_name)?;
    need(
        public.is_none() || staged.is_none(),
        "socket_custody_conflict",
    )?;
    let candidate = public
        .map(|pin| (pin, name))
        .or_else(|| staged.map(|pin| (pin, staged_name.as_str())));
    if let Some((pin, candidate_name)) = candidate {
        socket_metadata(&pin.metadata, gid, mode)?;
        need(
            socket_id(&pin.metadata) == value["socket"],
            "unowned_socket",
        )?;
        refused(parent, candidate_name)?;
        pin.check(parent, candidate_name)?;
        receipt.check(parent, receipt_name)?;
        parent.remove(candidate_name)?;
    }
    receipt.check(parent, receipt_name)?;
    parent.remove(receipt_name)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Boundary {
    Bound,
    ReceiptWritten,
    ReceiptPublished,
    ReceiptDurable,
    Published,
    SocketDurable,
    Listening,
}

pub struct OwnedSocket {
    pub listener: UnixListener,
    parent: Parent,
    name: String,
    receipt_name: String,
    socket: Pin,
    receipt: Pin,
    gid: u32,
    mode: u32,
}
impl OwnedSocket {
    /// Parent is provisioned in advance. 0600 endpoints require a private
    /// parent; 0660 endpoints allow a traversable non-writable API group.
    pub fn bind(path: &Path, mode: u32) -> Result<Self> {
        Self::bind_with(path, mode, |_| Ok(()))
    }
    fn bind_with(
        path: &Path,
        mode: u32,
        mut boundary: impl FnMut(Boundary) -> Result<()>,
    ) -> Result<Self> {
        need(
            [0o600, 0o660].contains(&mode)
                && path.is_absolute()
                && path.as_os_str().len() < 108
                && path.to_str().is_some(),
            "invalid_socket",
        )?;
        let name = path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or("invalid_socket")?
            .to_string();
        let parent = Parent::open(path.parent().ok_or("unsafe_socket_parent")?, mode)?;
        // parent()/file_name() and Path equality normalize lexical aliases.
        // Bind and receipt identity must retain the exact canonical spelling.
        need(
            parent.path.join(&name).as_os_str() == path.as_os_str(),
            "invalid_socket",
        )?;
        let lease = parent.lease()?;
        let metadata = parent.file.metadata().map_err(err)?;
        let gid = if metadata.mode() & 0o2000 != 0 {
            metadata.gid()
        } else {
            rustix::process::getegid().as_raw()
        };
        let receipt_name = format!(".{name}.climax-owned");
        reconcile(&parent, path, &name, &receipt_name, gid, mode)?;
        let staged = temporary(".climax-socket-")?;
        let receipt_temp = temporary(".climax-receipt-")?;
        let fd = rustix::net::socket_with(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            rustix::net::SocketFlags::NONBLOCK | rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .map_err(err)?;
        rustix::net::bind(
            &fd,
            &rustix::net::SocketAddrUnix::new(parent.at(&staged)).map_err(err)?,
        )
        .map_err(err)?;
        let listener = UnixListener::from(fd);
        let created = Pin::open(&parent, &staged)?.ok_or("socket_missing")?;
        // chmod through the held inode, never an unpinned possibly replaced path.
        fs::set_permissions(
            format!("/proc/self/fd/{}", created.file.as_raw_fd()),
            fs::Permissions::from_mode(mode),
        )
        .map_err(err)?;
        let mut socket = Pin::open(&parent, &staged)?.ok_or("socket_missing")?;
        need(
            inode(&created.metadata) == inode(&socket.metadata),
            "socket_object_replaced",
        )?;
        socket_metadata(&socket.metadata, gid, mode)?;
        let mut published = false;
        let mut receipt_pin = None;
        let result = (|| {
            parent.sync()?;
            boundary(Boundary::Bound)?;
            let value = json!({"schema":SCHEMA,"endpoint":path.to_str().unwrap(),
                "parent":[parent.id.0.to_string(),parent.id.1.to_string()],"uid":rustix::process::geteuid().as_raw(),
                "gid":gid,"mode":mode,"socket":socket_id(&socket.metadata),"staged":staged});
            let raw = climax_contracts::canonical::canonical(&value)?;
            let mut receipt_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(parent.at(&receipt_temp))
                .map_err(err)?;
            receipt_file.write_all(&raw).map_err(err)?;
            receipt_file.sync_all().map_err(err)?;
            boundary(Boundary::ReceiptWritten)?;
            parent.publish(&receipt_temp, &receipt_name)?;
            receipt_pin = Some(Pin::open(&parent, &receipt_name)?.ok_or("socket_receipt_missing")?);
            receipt_metadata(&receipt_pin.as_ref().unwrap().metadata, gid)?;
            boundary(Boundary::ReceiptPublished)?;
            parent.sync()?;
            boundary(Boundary::ReceiptDurable)?;
            socket.check(&parent, &staged)?;
            parent.publish(&staged, &name)?;
            published = true;
            socket = Pin::open(&parent, &name)?.ok_or("socket_missing")?;
            need(
                socket_id(&socket.metadata) == value["socket"],
                "socket_object_replaced",
            )?;
            boundary(Boundary::Published)?;
            parent.sync()?;
            boundary(Boundary::SocketDurable)?;
            rustix::net::listen(&listener, MAX_CONNECTIONS as i32).map_err(err)?;
            boundary(Boundary::Listening)?;
            parent.check()?;
            socket.check(&parent, &name)?;
            receipt_pin
                .as_ref()
                .unwrap()
                .check(&parent, &receipt_name)?;
            Ok(())
        })();
        if let Err(error) = result {
            let location = if published { &name } else { &staged };
            let removed =
                socket.check(&parent, location).is_ok() && parent.remove(location).is_ok();
            if removed {
                if let Some(receipt) = &receipt_pin {
                    if receipt.check(&parent, &receipt_name).is_ok() {
                        let _ = parent.remove(&receipt_name);
                    }
                }
            }
            // An unpublished receipt temporary is intentionally never swept.
            return Err(error);
        }
        drop(lease);
        Ok(Self {
            listener,
            parent,
            name,
            receipt_name,
            socket,
            receipt: receipt_pin.unwrap(),
            gid,
            mode,
        })
    }
    /// Notification inputs only. A watcher never replaces check() or admits a peer.
    pub fn custody_paths(&self) -> [PathBuf; 2] {
        [self.parent.path.join(&self.name), self.parent.path.join(&self.receipt_name)]
    }
    /// Invoke around every authenticated frame; this does not authenticate a peer.
    pub fn check(&self) -> Result<()> {
        socket_metadata(
            &self.socket.file.metadata().map_err(err)?,
            self.gid,
            self.mode,
        )?;
        self.socket.check(&self.parent, &self.name)?;
        self.receipt.check(&self.parent, &self.receipt_name)
    }
}
impl Drop for OwnedSocket {
    fn drop(&mut self) {
        if let Ok(_lease) = self.parent.lease() {
            if self.check().is_ok()
                && self.parent.remove(&self.name).is_ok()
                && self.receipt.check(&self.parent, &self.receipt_name).is_ok()
            {
                let _ = self.parent.remove(&self.receipt_name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::{Command, Stdio},
        sync::atomic::{AtomicU64, Ordering},
    };
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let base = std::env::var_os("CLIMAX_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| std::env::current_dir().unwrap());
            let root = base.join(format!(
                "owned-socket-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            Self(root)
        }
        fn path(&self) -> PathBuf {
            self.0.join("native.sock")
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn dead(path: &Path, mode: u32) {
        let socket = UnixListener::bind(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        drop(socket);
    }
    #[test]
    fn foreign_regular_symlink_and_receipt_are_preserved_without_socket_calls() {
        let root = Scratch::new();
        let path = root.path();
        fs::write(&path, b"foreign").unwrap();
        assert!(OwnedSocket::bind(&path, 0o600).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"foreign");
        fs::remove_file(&path).unwrap();
        let target = root.0.join("foreign");
        fs::write(&target, b"retain").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(OwnedSocket::bind(&path, 0o600).is_err());
        assert!(
            fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&target).unwrap(), b"retain");
        fs::remove_file(&path).unwrap();
        let receipt = root.0.join(".native.sock.climax-owned");
        fs::write(&receipt, b"foreign").unwrap();
        assert!(OwnedSocket::bind(&path, 0o600).is_err());
        assert_eq!(fs::read(&receipt).unwrap(), b"foreign");
    }
    #[test]
    fn unsafe_parent_and_noncanonical_paths_fail_before_bind() {
        let root = Scratch::new();
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(OwnedSocket::bind(&root.path(), 0o600).is_err());
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(OwnedSocket::bind(&root.0.join(".").join("native.sock"), 0o600).is_err());
        assert!(OwnedSocket::bind(&root.path(), 0o666).is_err());
        assert!(!root.path().exists());
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(OwnedSocket::bind(&root.path(), 0o600).is_err());
    }
    #[test]
    fn lexical_endpoint_aliases_fail_before_reconciliation_or_socket_calls() {
        let root = Scratch::new();
        let path = root.path();
        let aliases = [
            root.0.join(".").join("native.sock"),
            root.0.join(".").join(".").join("native.sock"),
            PathBuf::from(format!("{}//native.sock", root.0.display())),
            PathBuf::from(format!("{}/native.sock/", root.0.display())),
            path.join("."),
            path.join(".").join(""),
        ];
        for alias in &aliases {
            // Path equality would accept these spellings; OsStr must not.
            assert_eq!(alias, &path);
            assert_ne!(alias.as_os_str(), path.as_os_str());
            assert_eq!(
                OwnedSocket::bind(alias, 0o600).err().as_deref(),
                Some("invalid_socket"),
                "{alias:?}"
            );
            assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
        }
        let receipt = root.0.join(".native.sock.climax-owned");
        fs::write(&receipt, b"unowned receipt").unwrap();
        let original = fs::symlink_metadata(&receipt).unwrap();
        for alias in &aliases {
            assert_eq!(
                OwnedSocket::bind(alias, 0o600).err().as_deref(),
                Some("invalid_socket"),
                "{alias:?}"
            );
            assert!(same_file(&original, &fs::symlink_metadata(&receipt).unwrap()));
            assert_eq!(fs::read(&receipt).unwrap(), b"unowned receipt");
            assert!(!path.exists());
            assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
        }
    }
    #[test]
    fn parent_replacement_and_lifecycle_contention_fail_before_socket_calls() {
        let root = Scratch::new();
        let parent = Parent::open(&root.0, 0o600).unwrap();
        let lease = parent.lease().unwrap();
        assert!(OwnedSocket::bind(&root.path(), 0o600).is_err());
        drop(lease);
        let moved = root.0.with_extension("moved");
        fs::rename(&root.0, &moved).unwrap();
        fs::create_dir(&root.0).unwrap();
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(parent.check().is_err());
        fs::remove_dir(&root.0).unwrap();
        fs::rename(moved, &root.0).unwrap();
    }
    #[test]
    fn receipt_validation_binds_endpoint_parent_mode_and_bounded_staged_name() {
        let root = Scratch::new();
        let parent = Parent::open(&root.0, 0o600).unwrap();
        let gid = rustix::process::getegid().as_raw();
        let staged = format!(".climax-socket-{}", "a".repeat(32));
        let value = json!({"schema":SCHEMA,"endpoint":root.path().to_str().unwrap(),
            "parent":[parent.id.0.to_string(),parent.id.1.to_string()],"uid":rustix::process::geteuid().as_raw(),"gid":gid,"mode":0o600,
            "socket":{"dev":"1","ino":"2","mtime":0,"mtime_nsec":0},"staged":staged});
        assert_eq!(
            validate_receipt(&value, &root.path(), &parent, gid, 0o600).unwrap(),
            staged
        );
        for (field, wrong) in [
            ("schema", json!("foreign")),
            ("endpoint", json!("/other/native.sock")),
            ("parent", json!([0, 0])),
            ("uid", json!(0)),
            ("gid", json!(u32::MAX)),
            ("mode", json!(0o660)),
            ("staged", json!("../foreign")),
            ("staged", json!(".climax-socket-ABC")),
        ] {
            let mut bad = value.clone();
            bad[field] = wrong;
            assert!(
                validate_receipt(&bad, &root.path(), &parent, gid, 0o600).is_err(),
                "{field}"
            );
        }
        let mut wide = value.clone();
        wide["socket"]["ino"] = json!(u64::MAX.to_string());
        assert!(climax_contracts::canonical::canonical(&wide).is_ok());
        assert!(validate_receipt(&wide, &root.path(), &parent, gid, 0o600).is_ok());
        let mut bad = value.clone();
        bad["socket"]["extra"] = json!(true);
        assert!(validate_receipt(&bad, &root.path(), &parent, gid, 0o600).is_err());
        let mut bad = value;
        bad["other"] = json!("never ignored");
        assert!(validate_receipt(&bad, &root.path(), &parent, gid, 0o600).is_err());
    }
    #[test]
    fn cleanup_crash_receipt_reconciles_without_scanning_unproved_temporary_names() {
        let root = Scratch::new();
        let parent = Parent::open(&root.0, 0o600).unwrap();
        let _lease = parent.lease().unwrap();
        let gid = rustix::process::getegid().as_raw();
        let receipt_name = ".native.sock.climax-owned";
        let orphan = root.0.join(format!(".climax-socket-{}", "b".repeat(32)));
        fs::write(&orphan, b"unproved").unwrap();
        let value = json!({"schema":SCHEMA,"endpoint":root.path().to_str().unwrap(),
            "parent":[parent.id.0.to_string(),parent.id.1.to_string()],"uid":rustix::process::geteuid().as_raw(),"gid":gid,"mode":0o600,
            "socket":{"dev":"1","ino":"2","mtime":0,"mtime_nsec":0},"staged":format!(".climax-socket-{}", "a".repeat(32))});
        let raw = climax_contracts::canonical::canonical(&value).unwrap();
        let receipt = root.0.join(receipt_name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&receipt)
            .unwrap();
        file.write_all(&raw).unwrap();
        reconcile(
            &parent,
            &root.path(),
            "native.sock",
            receipt_name,
            gid,
            0o600,
        )
        .unwrap();
        assert!(!receipt.exists());
        assert_eq!(fs::read(&orphan).unwrap(), b"unproved");
        reconcile(
            &parent,
            &root.path(),
            "native.sock",
            receipt_name,
            gid,
            0o600,
        )
        .unwrap();
        assert_eq!(fs::read(&orphan).unwrap(), b"unproved");
    }
    #[test]
    fn held_receipt_inode_replacement_and_in_place_mutation_are_rejected() {
        let root = Scratch::new();
        let parent = Parent::open(&root.0, 0o600).unwrap();
        let file = root.0.join("receipt");
        fs::write(&file, b"original").unwrap();
        let pin = Pin::open(&parent, "receipt").unwrap().unwrap();
        fs::remove_file(&file).unwrap();
        fs::write(&file, b"original").unwrap();
        assert!(pin.check(&parent, "receipt").is_err());
        let pin = Pin::open(&parent, "receipt").unwrap().unwrap();
        fs::write(&file, b"replaced bytes").unwrap();
        assert!(pin.check(&parent, "receipt").is_err());
    }
    #[test]
    #[ignore = "requires socket-capable protected disposable Linux filesystem"]
    fn clean_start_stop_restart_and_multiple_endpoints_release_parent_lock() {
        let root = Scratch::new();
        let path = root.path();
        for mode in [0o600, 0o660] {
            let socket = OwnedSocket::bind(&path, mode).unwrap();
            socket.check().unwrap();
            let second = OwnedSocket::bind(&root.0.join("second.sock"), mode).unwrap();
            second.check().unwrap();
            assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o777, mode);
            drop(second);
            drop(socket);
            assert!(!path.exists());
            assert!(!root.0.join(".native.sock.climax-owned").exists());
            drop(OwnedSocket::bind(&path, mode).unwrap());
        }
    }
    #[test]
    #[ignore = "requires socket-capable protected disposable Linux filesystem"]
    fn foreign_same_uid_stale_and_wrong_mode_socket_have_no_ownership_proof() {
        let root = Scratch::new();
        let path = root.path();
        for mode in [0o600, 0o660] {
            dead(&path, mode);
            let original = inode(&fs::symlink_metadata(&path).unwrap());
            assert!(OwnedSocket::bind(&path, 0o600).is_err());
            assert!(original == inode(&fs::symlink_metadata(&path).unwrap()));
            fs::remove_file(&path).unwrap();
        }
    }
    #[test]
    #[ignore = "requires socket-capable protected disposable Linux filesystem"]
    fn live_and_full_backlog_are_refused_without_blocking_or_unlinking() {
        let root = Scratch::new();
        let path = root.path();
        let socket = OwnedSocket::bind(&path, 0o600).unwrap();
        let original = inode(&fs::symlink_metadata(&path).unwrap());
        let started = std::time::Instant::now();
        assert!(OwnedSocket::bind(&path, 0o600).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        rustix::net::listen(&socket.listener, 1).unwrap();
        let mut clients = Vec::new();
        let mut full = false;
        for _ in 0..32 {
            let fd = rustix::net::socket_with(
                rustix::net::AddressFamily::UNIX,
                rustix::net::SocketType::STREAM,
                rustix::net::SocketFlags::NONBLOCK | rustix::net::SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            if let Err(e) =
                rustix::net::connect(&fd, &rustix::net::SocketAddrUnix::new(&path).unwrap())
            {
                assert!(e == rustix::io::Errno::AGAIN || e == rustix::io::Errno::INPROGRESS);
                full = true;
                break;
            }
            clients.push(fd);
        }
        assert!(full);
        let started = std::time::Instant::now();
        assert!(OwnedSocket::bind(&path, 0o600).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(original == inode(&fs::symlink_metadata(&path).unwrap()));
        socket.check().unwrap();
    }
    #[test]
    #[ignore = "requires socket-capable protected disposable Linux filesystem"]
    fn replaced_socket_receipt_and_changed_parent_are_never_removed() {
        let root = Scratch::new();
        let path = root.path();
        let socket = OwnedSocket::bind(&path, 0o600).unwrap();
        fs::remove_file(&path).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(socket.check().is_err());
        drop(socket);
        assert!(path.exists());
        drop(replacement);
        fs::remove_file(&path).unwrap();
        fs::remove_file(root.0.join(".native.sock.climax-owned")).unwrap();
        let socket = OwnedSocket::bind(&path, 0o600).unwrap();
        let receipt = root.0.join(".native.sock.climax-owned");
        fs::remove_file(&receipt).unwrap();
        fs::write(&receipt, b"foreign receipt").unwrap();
        drop(socket);
        assert!(path.exists());
        assert_eq!(fs::read(&receipt).unwrap(), b"foreign receipt");
        fs::remove_file(&path).unwrap();
        fs::remove_file(&receipt).unwrap();
        let socket = OwnedSocket::bind(&path, 0o600).unwrap();
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(socket.check().is_err());
        drop(socket);
        assert!(path.exists());
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[test]
    #[ignore = "requires socket-capable protected disposable Linux filesystem"]
    fn publication_race_never_replaces_foreign_destination() {
        let root = Scratch::new();
        let path = root.path();
        assert!(
            OwnedSocket::bind_with(&path, 0o600, |at| {
                if at == Boundary::ReceiptDurable {
                    fs::write(&path, b"racing foreign object").unwrap();
                }
                Ok(())
            })
            .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), b"racing foreign object");
    }
    #[test]
    fn crash_boundary_child() {
        let Some(path) = std::env::var_os("CLIMAX_OWNED_SOCKET_CRASH_PATH") else {
            return;
        };
        let at = std::env::var("CLIMAX_OWNED_SOCKET_CRASH_BOUNDARY").unwrap();
        let _socket = OwnedSocket::bind_with(Path::new(&path), 0o600, |boundary| {
            if format!("{boundary:?}") == at {
                std::process::exit(23);
            }
            Ok(())
        })
        .unwrap();
        panic!("missing crash boundary");
    }
    #[test]
    #[ignore = "requires socket-capable protected disposable Linux filesystem"]
    fn every_bind_crash_boundary_restarts_without_adopting_unproved_orphans() {
        for boundary in [
            Boundary::Bound,
            Boundary::ReceiptWritten,
            Boundary::ReceiptPublished,
            Boundary::ReceiptDurable,
            Boundary::Published,
            Boundary::SocketDurable,
            Boundary::Listening,
        ] {
            let root = Scratch::new();
            let path = root.path();
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "owned_socket::tests::crash_boundary_child",
                    "--nocapture",
                ])
                .env("CLIMAX_OWNED_SOCKET_CRASH_PATH", &path)
                .env(
                    "CLIMAX_OWNED_SOCKET_CRASH_BOUNDARY",
                    format!("{boundary:?}"),
                )
                .stdin(Stdio::null())
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(23));
            let leftovers: Vec<_> = fs::read_dir(&root.0)
                .unwrap()
                .map(|v| v.unwrap().path())
                .collect();
            let socket = OwnedSocket::bind(&path, 0o600).unwrap();
            socket.check().unwrap();
            drop(socket);
            assert!(!path.exists());
            if [Boundary::Bound, Boundary::ReceiptWritten].contains(&boundary) {
                assert_eq!(
                    leftovers.len(),
                    if boundary == Boundary::Bound { 1 } else { 2 }
                );
                assert!(
                    leftovers.iter().all(|path| path.exists()),
                    "unreceipted orphans must remain untouched"
                );
            } else {
                assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
            }
        }
    }
}
