//! Bounded Linux local transport. Kernel peer identity is necessary, never authority.
pub mod custody_watch;
pub mod host_custody;
pub mod owned_socket;
pub mod read_endpoint;
pub mod safe_update;
#[cfg(not(target_os = "linux"))]
compile_error!("M06 local IPC is qualified only on Linux; no fallback");
use climax_contracts::canonical::{canonical, parse};
use rustix::{
    fd::{AsFd, OwnedFd},
    fs::OFlags,
};
use serde_json::Value;
use std::{
    fs,
    io::{IoSliceMut, Read},
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::unix::AsyncFd,
    net::{UnixListener, UnixStream},
};
pub type Result<T> = std::result::Result<T, String>;
pub const MAX_FRAME: usize = 1_048_576;
pub const IO_TIMEOUT: Duration = Duration::from_millis(500);
pub const CALL_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_CONNECTIONS: usize = 4;
pub const QUEUE: usize = 8;
pub fn need(ok: bool, e: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(e.into()) }
}
pub fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
pub fn keys(v: &Value, fields: &[&str]) -> Result<()> {
    let m = v.as_object().ok_or("schema_invalid")?;
    need(
        m.len() == fields.len() && fields.iter().all(|k| m.contains_key(*k)),
        "schema_invalid",
    )
}
/// Match a retained supervisor fence to a repeated request. Only a pre-T1
/// cancellation can observe an earlier preparation failure for that exact attempt.
pub fn matches_original_fence(original: &Value, requested: &Value) -> bool {
    let mut original = original.clone();
    if original.get("reason_digest").is_none() || requested.get("reason_digest").is_none() {
        return false;
    }
    original["reason_digest"] = requested["reason_digest"].clone();
    if original["kind"] == "prestart" && original.get("permit_hex") == Some(&Value::Null)
        && original["disposition"] == "preparation_failed" && requested["disposition"] == "cancelled_before_start" {
        original["disposition"] = requested["disposition"].clone();
    }
    original == *requested
}
pub fn text(v: &Value) -> Result<&str> {
    v.as_str().ok_or("schema_invalid".into())
}
pub fn uint(v: &Value) -> Result<u64> {
    v.as_u64().ok_or("schema_invalid".into())
}
pub fn decode(raw: &[u8]) -> Result<Value> {
    let v = parse(raw)?;
    need(canonical(&v)? == raw, "canonical_mismatch")?;
    Ok(v)
}
pub fn now_ms() -> Result<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(err)?
        .as_millis()
        .try_into()
        .map_err(err)
}
/// Pin before connecting/accepting, retain the pidfd throughout the adapter lifetime.
/// start_ticks is supplied by the trusted local launcher, never by the wire peer.
pub struct Peer {
    pid: u32,
    uid: u32,
    gid: u32,
    fd: OwnedFd,
}
impl Peer {
    /// Read-only readiness handle for the already-pinned process lifetime.
    pub fn death_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.fd)
    }
    pub fn pin(v: &Value) -> Result<Self> {
        need(!rustix::process::geteuid().is_root(), "nonprivileged_only")?;
        Self::pin_process(v)
    }
    /// Narrow setuid-helper entrance: pin only the nonroot real caller's live
    /// direct parent and verify the supplied inherited socket's kernel peer.
    /// This supplies identity, never authority. The root owner must independently
    /// authenticate its fixed installation policy and both executable images.
    /// Ordinary transports keep `pin` and its unchanged nonprivileged boundary.
    pub fn pin_root_owner_parent(v: &Value, stream: &std::os::unix::net::UnixStream) -> Result<Self> {
        let parent = rustix::process::getppid().ok_or("invalid_peer")?.as_raw_nonzero().get() as u32;
        root_owner_parent(v, rustix::process::getuid().as_raw(),
            rustix::process::geteuid().as_raw(), rustix::process::getgid().as_raw(), parent)?;
        let peer = Self::pin_process(v)?;
        peer.verify_std(stream)?;
        need(rustix::process::getppid().is_some_and(|p| p.as_raw_nonzero().get() as u32 == parent),
            "stale_peer")?;
        Ok(peer)
    }
    fn pin_process(v: &Value) -> Result<Self> {
        keys(v, &["pid", "uid", "gid", "start_ticks"])?;
        let pid = u32::try_from(uint(&v["pid"])?).map_err(err)?;
        need(pid > 0 && pid <= i32::MAX as u32, "invalid_peer")?;
        let uid = u32::try_from(uint(&v["uid"])?).map_err(err)?;
        let gid = u32::try_from(uint(&v["gid"])?).map_err(err)?;
        need(
            uid != 0,
            "nonprivileged_only",
        )?;
        let fd = rustix::process::pidfd_open(
            rustix::process::Pid::from_raw(pid as i32).ok_or("invalid_peer")?,
            rustix::process::PidfdFlags::empty(),
        )
        .map_err(err)?;
        let raw = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(err)?;
        let tail = raw.rsplit_once(')').ok_or("invalid_peer")?.1;
        let ticks = tail
            .split_whitespace()
            .nth(19)
            .ok_or("invalid_peer")?
            .parse::<u64>()
            .map_err(err)?;
        need(ticks == uint(&v["start_ticks"])?, "stale_peer")?;
        let peer = Self { pid, uid, gid, fd };
        peer.alive()?;
        Ok(peer)
    }
    pub fn alive(&self) -> Result<()> {
        let mut fds = [rustix::event::PollFd::new(
            &self.fd,
            rustix::event::PollFlags::IN,
        )];
        need(
            rustix::event::poll(&mut fds, Some(&rustix::event::Timespec::default()))
                .map_err(err)?
                == 0,
            "peer_exited",
        )
    }
    /// Same pinned process lifetime for synchronous protected policy/handle IPC.
    pub fn verify_std(&self, stream: &std::os::unix::net::UnixStream) -> Result<()> {
        self.alive()?;
        let c = rustix::net::sockopt::socket_peercred(stream).map_err(err)?;
        need(
            c.pid.as_raw_nonzero().get() == self.pid as i32
                && c.uid.as_raw() == self.uid
                && c.gid.as_raw() == self.gid,
            "peer_denied",
        )
    }
    pub fn verify(&self, stream: &UnixStream) -> Result<()> {
        self.alive()?;
        let c = stream.peer_cred().map_err(err)?;
        need(
            c.pid() == Some(self.pid as i32) && c.uid() == self.uid && c.gid() == self.gid,
            "peer_denied",
        )
    }
}
fn root_owner_parent(v: &Value, real_uid: u32, effective_uid: u32, real_gid: u32, parent: u32) -> Result<()> {
    keys(v, &["pid", "uid", "gid", "start_ticks"])?;
    need(effective_uid == 0 && real_uid != 0 && real_gid != 0
        && uint(&v["uid"])? == u64::from(real_uid)
        && uint(&v["gid"])? == u64::from(real_gid)
        && parent > 0 && uint(&v["pid"])? == u64::from(parent), "root_owner_peer_denied")
}
#[cfg(test)]
mod root_owner_peer_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn only_exact_nonroot_real_parent_is_eligible() {
        let v = json!({"pid":42,"uid":1001,"gid":1002,"start_ticks":123});
        assert!(root_owner_parent(&v,1001,0,1002,42).is_ok());
        for ids in [[1001,1001,1002,42], [0,0,1002,42], [1001,0,0,42],
                    [1003,0,1002,42], [1001,0,1003,42], [1001,0,1002,43]] {
            assert!(root_owner_parent(&v,ids[0],ids[1],ids[2],ids[3]).is_err());
        }
        let root = json!({"pid":42,"uid":0,"gid":0,"start_ticks":123});
        assert!(root_owner_parent(&root,0,0,0,42).is_err());
        let extra = json!({"pid":42,"uid":1001,"gid":1002,"start_ticks":123,"authority":true});
        assert!(root_owner_parent(&extra,1001,0,1002,42).is_err());
    }
    #[test]
    fn ordinary_pin_still_rejects_root_peer() {
        let v = json!({"pid":1,"uid":0,"gid":0,"start_ticks":1});
        assert!(matches!(Peer::pin(&v), Err(e) if e == "nonprivileged_only"));
    }
}
#[derive(Clone, PartialEq, Eq)]
struct Inode(u64, u64);
fn inode(m: &fs::Metadata) -> Inode {
    Inode(m.dev(), m.ino())
}
pub fn private_root(path: &Path) -> Result<()> {
    need(
        !rustix::process::geteuid().is_root()
            && rustix::process::getuid() == rustix::process::geteuid(),
        "nonprivileged_only",
    )?;
    let m = fs::symlink_metadata(path).map_err(err)?;
    need(
        path.is_absolute()
            && fs::canonicalize(path).map_err(err)? == path
            && m.is_dir()
            && !m.file_type().is_symlink()
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o077 == 0,
        "unsafe_root",
    )
}
/// Never opens a FIFO/device for I/O before pinning and validating its inode.
pub fn read_regular(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let pin = rustix::fs::open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(err)?;
    let s = rustix::fs::fstat(&pin).map_err(err)?;
    need(
        s.st_mode & libc::S_IFMT == libc::S_IFREG && s.st_size >= 0 && s.st_size as usize <= limit,
        "unsafe_file",
    )?;
    use std::os::fd::AsRawFd;
    let fd = rustix::fs::open(
        format!("/proc/self/fd/{}", pin.as_raw_fd()),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(err)?;
    let t = rustix::fs::fstat(&fd).map_err(err)?;
    need(s.st_dev == t.st_dev && s.st_ino == t.st_ino, "unsafe_file")?;
    let mut raw = Vec::new();
    fs::File::from(fd)
        .take(limit as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(err)?;
    need(raw.len() <= limit, "bounds_exceeded")?;
    Ok(raw)
}
/// Existing paths (including stale sockets) are never unlinked by bind/retry.
pub struct Endpoint {
    pub listener: UnixListener,
    path: PathBuf,
    parent: Inode,
    socket: Inode,
    // Present only for opted-in production listeners. This guard, rather than
    // the legacy Drop path below, owns both the inode and its durable receipt.
    custody: Option<owned_socket::OwnedSocket>,
}
impl Endpoint {
    pub fn bind(path: &Path) -> Result<Self> {
        let parent = path.parent().ok_or("unsafe_endpoint")?;
        private_root(parent)?;
        need(
            path.file_name().is_some() && path.as_os_str().len() < 108,
            "unsafe_endpoint",
        )?;
        let p = inode(&fs::symlink_metadata(parent).map_err(err)?);
        let listener = UnixListener::bind(path).map_err(err)?;
        rustix::net::listen(&listener, MAX_CONNECTIONS as i32).map_err(err)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(err)?;
        let s = socket_inode(path)?;
        need(
            inode(&fs::symlink_metadata(parent).map_err(err)?) == p,
            "endpoint_replaced",
        )?;
        Ok(Self {
            listener,
            path: path.into(),
            parent: p,
            socket: s,
            custody: None,
        })
    }
    /// Crash-recoverable ownership is opt-in. It changes endpoint custody, not
    /// peer authentication, request authority, or legacy Endpoint semantics.
    pub fn bind_owned(path: &Path) -> Result<Self> {
        let parent = path.parent().ok_or("unsafe_endpoint")?;
        private_root(parent)?;
        let custody = owned_socket::OwnedSocket::bind(path, 0o600)?;
        let listener = UnixListener::from_std(custody.listener.try_clone().map_err(err)?)
            .map_err(err)?;
        let endpoint = Self {
            listener,
            path: path.into(),
            parent: inode(&fs::symlink_metadata(parent).map_err(err)?),
            socket: socket_inode(path)?,
            custody: Some(custody),
        };
        endpoint.check()?;
        Ok(endpoint)
    }
    pub fn check(&self) -> Result<()> {
        if let Some(custody) = &self.custody {
            custody.check()?;
        }
        private_root(self.path.parent().ok_or("unsafe_endpoint")?)?;
        need(
            inode(&fs::symlink_metadata(self.path.parent().unwrap()).map_err(err)?) == self.parent
                && socket_inode(&self.path)? == self.socket,
            "endpoint_replaced",
        )
    }
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        // A corrupt/replaced receipt must never fall through to the less
        // specific legacy cleanup, even when the public socket still matches.
        if self.custody.is_some() {
            return;
        }
        if self.check().is_ok() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod owned_endpoint_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let base = std::env::var_os("CLIMAX_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| std::env::current_dir().unwrap());
            let root = base.join(format!(
                "owned-endpoint-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            Self(root)
        }
        fn path(&self) -> PathBuf { self.0.join("native.sock") }
        fn receipt(&self) -> PathBuf { self.0.join(".native.sock.climax-owned") }
    }
    impl Drop for Scratch {
        fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); }
    }

    #[tokio::test]
    #[ignore = "requires socket-capable protected disposable Linux filesystem"]
    async fn owned_endpoint_serves_and_releases_socket_and_receipt() {
        let root = Scratch::new();
        let endpoint = Endpoint::bind_owned(&root.path()).unwrap();
        assert!(root.receipt().is_file());
        let client = UnixStream::connect(root.path()).await.unwrap();
        let (server, _) = endpoint.listener.accept().await.unwrap();
        endpoint.check().unwrap();
        write_frame(&client, b"owned-endpoint").await.unwrap();
        assert_eq!(read_frame(&server).await.unwrap(), b"owned-endpoint");
        drop(server);
        drop(client);
        drop(endpoint);
        assert!(!root.path().exists());
        assert!(!root.receipt().exists());
    }

    #[tokio::test]
    #[ignore = "requires socket-capable protected disposable Linux filesystem"]
    async fn changed_receipt_cannot_trigger_legacy_endpoint_unlink() {
        let root = Scratch::new();
        let endpoint = Endpoint::bind_owned(&root.path()).unwrap();
        let before = inode(&fs::symlink_metadata(root.path()).unwrap());
        fs::write(root.receipt(), b"foreign receipt").unwrap();
        assert!(endpoint.check().is_err());
        drop(endpoint);
        assert!(before == inode(&fs::symlink_metadata(root.path()).unwrap()));
        assert_eq!(fs::read(root.receipt()).unwrap(), b"foreign receipt");
    }

    #[tokio::test]
    #[ignore = "requires socket-capable protected disposable Linux filesystem"]
    async fn changed_socket_is_not_removed_and_legacy_bind_stays_receiptless() {
        let root = Scratch::new();
        let endpoint = Endpoint::bind_owned(&root.path()).unwrap();
        fs::remove_file(root.path()).unwrap();
        let replacement = std::os::unix::net::UnixListener::bind(root.path()).unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o600)).unwrap();
        let before = inode(&fs::symlink_metadata(root.path()).unwrap());
        drop(endpoint);
        assert!(before == inode(&fs::symlink_metadata(root.path()).unwrap()));
        assert!(root.receipt().exists());
        drop(replacement);
        fs::remove_file(root.path()).unwrap();
        fs::remove_file(root.receipt()).unwrap();
        let legacy = Endpoint::bind(&root.path()).unwrap();
        assert!(!root.receipt().exists());
        drop(legacy);
        assert!(!root.path().exists());
    }

    /// Explicit subprocess fixture for Python/Rust ownership-protocol parity.
    /// The ordinary test invocation has no effects. No production verb calls it.
    #[tokio::test]
    async fn owned_endpoint_protocol_fixture() {
        let Some(path) = std::env::var_os("CLIMAX_OWNED_ENDPOINT_FIXTURE_PATH") else {
            return;
        };
        let action = std::env::var("CLIMAX_OWNED_ENDPOINT_FIXTURE_ACTION").unwrap();
        assert!(["exit-after-bind", "bind-drop"].contains(&action.as_str()));
        let endpoint = Endpoint::bind_owned(Path::new(&path)).unwrap();
        endpoint.check().unwrap();
        if action == "exit-after-bind" { std::process::exit(23); }
        drop(endpoint);
    }
}

fn socket_inode(path: &Path) -> Result<Inode> {
    let m = fs::symlink_metadata(path).map_err(err)?;
    need(
        m.file_type().is_socket()
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o077 == 0,
        "unsafe_endpoint",
    )?;
    Ok(inode(&m))
}
pub async fn connect(path: &Path, peer: &Peer) -> Result<UnixStream> {
    let parent = path.parent().ok_or("unsafe_endpoint")?;
    private_root(parent)?;
    peer.alive()?;
    let p = inode(&fs::symlink_metadata(parent).map_err(err)?);
    let s = socket_inode(path)?;
    let stream = tokio::time::timeout(IO_TIMEOUT, UnixStream::connect(path))
        .await
        .map_err(|_| "ipc_timeout")?
        .map_err(err)?;
    peer.verify(&stream)?;
    need(
        inode(&fs::symlink_metadata(parent).map_err(err)?) == p && socket_inode(path)? == s,
        "endpoint_replaced",
    )?;
    Ok(stream)
}
async fn recv_exact(stream: &UnixStream, mut rest: &mut [u8]) -> Result<()> {
    while !rest.is_empty() {
        stream.readable().await.map_err(err)?;
        let result = stream.try_io(tokio::io::Interest::READABLE, || {
            // No descriptors/ancillary roles exist in M06. CTRUNC rejects any rights;
            // the kernel closes rights that do not fit the zero-length control buffer.
            let mut control = rustix::net::RecvAncillaryBuffer::new(&mut []);
            let msg = rustix::net::recvmsg(
                stream,
                &mut [IoSliceMut::new(rest)],
                &mut control,
                rustix::net::RecvFlags::CMSG_CLOEXEC,
            )
            .map_err(std::io::Error::from)?;
            if msg
                .flags
                .intersects(rustix::net::ReturnFlags::CTRUNC | rustix::net::ReturnFlags::TRUNC)
            {
                return Err(std::io::Error::other("ancillary_forbidden"));
            }
            Ok(msg.bytes)
        });
        match result {
            Ok(0) => return Err("ipc_eof".into()),
            Ok(n) => rest = &mut rest[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(err(e)),
        }
    }
    Ok(())
}
pub async fn read_frame(stream: &UnixStream) -> Result<Vec<u8>> {
    tokio::time::timeout(IO_TIMEOUT, async {
        let mut prefix = [0; 4];
        recv_exact(stream, &mut prefix).await?;
        let n = u32::from_be_bytes(prefix) as usize;
        need(n > 0 && n <= MAX_FRAME, "frame_bounds")?;
        let mut raw = vec![0; n];
        recv_exact(stream, &mut raw).await?;
        Ok(raw)
    })
    .await
    .map_err(|_| "ipc_timeout")?
}
// Upper bound on the online broker's permit window. The signed authority
// and command deadlines can only shorten the actual permit.
pub const MAX_ONLINE_PERMIT_MS: i64 = 20_000;

/// Only a credential-checked broker can reach this reader. It must hold
/// the same socket across its durable permit commit. Reserve at most one
/// extended first-byte wait per listener for that serialized writer.
/// Neither a partial frame nor the subsequent RPC gets any extra time.
pub async fn read_broker_frame(stream: &UnixStream, writer: &tokio::sync::Semaphore) -> Result<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(MAX_ONLINE_PERMIT_MS as u64);
    match tokio::time::timeout(CALL_TIMEOUT, stream.readable()).await {
        Ok(ready) => ready.map_err(err)?,
        Err(_) => {
            let _permit = writer.try_acquire().map_err(|_| "ipc_timeout")?;
            tokio::time::timeout_at(deadline, stream.readable())
                .await.map_err(|_| "ipc_timeout")?.map_err(err)?;
        }
    }
    read_frame(stream).await
}

pub async fn read_request_frame(stream: &UnixStream) -> Result<Vec<u8>> {
    // The authenticated broker commits T1 on this same socket before sending.
    // Bound that idle interval separately; partial frames retain IO_TIMEOUT.
    tokio::time::timeout(CALL_TIMEOUT, stream.readable())
        .await.map_err(|_| "ipc_timeout")?.map_err(err)?;
    read_frame(stream).await
}

#[cfg(test)]
mod request_tests {
    use super::*;

    #[tokio::test]
    async fn authenticated_socket_survives_permit_commit_before_first_frame() {
        let (client, server) = UnixStream::pair().unwrap();
        let read = tokio::spawn(async move { read_request_frame(&server).await });
        tokio::time::sleep(IO_TIMEOUT + Duration::from_millis(150)).await;
        let write = write_frame(&client, b"reserved-permit").await;
        assert_eq!(read.await.unwrap().unwrap(), b"reserved-permit");
        write.unwrap();
    }

    #[tokio::test]
    async fn only_one_authenticated_commit_can_outlast_the_rpc_budget() {
        let writer = tokio::sync::Semaphore::new(1);
        let (client, server) = UnixStream::pair().unwrap();
        let (_other, idle) = UnixStream::pair().unwrap();
        let send = async {
            tokio::time::sleep(CALL_TIMEOUT + IO_TIMEOUT).await;
            write_frame(&client, b"issued").await.unwrap();
        };
        let excess = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            read_broker_frame(&idle, &writer).await
        };
        let (received, refused, ()) = tokio::join!(read_broker_frame(&server, &writer), excess, send);
        assert_eq!(received.unwrap(), b"issued");
        assert_eq!(refused.unwrap_err(), "ipc_timeout");
        assert_eq!(writer.available_permits(), 1);
        client.try_write(&[0]).unwrap();
        assert_eq!(tokio::time::timeout(IO_TIMEOUT * 2, read_broker_frame(&server, &writer))
            .await.unwrap().unwrap_err(), "ipc_timeout");
    }

    #[tokio::test]
    async fn partial_request_still_has_the_frame_deadline() {
        let (client, server) = UnixStream::pair().unwrap();
        client.writable().await.unwrap();
        client.try_write(&[0]).unwrap();
        let result = tokio::time::timeout(IO_TIMEOUT * 2, read_request_frame(&server)).await;
        assert_eq!(result.unwrap().unwrap_err(), "ipc_timeout");
    }

    #[tokio::test]
    async fn silent_request_has_a_bounded_call_deadline() {
        let (_client, server) = UnixStream::pair().unwrap();
        assert_eq!(tokio::time::timeout(CALL_TIMEOUT + IO_TIMEOUT, read_request_frame(&server))
            .await.unwrap().unwrap_err(), "ipc_timeout");
    }
}
pub async fn write_frame(stream: &UnixStream, raw: &[u8]) -> Result<()> {
    need(!raw.is_empty() && raw.len() <= MAX_FRAME, "frame_bounds")?;
    tokio::time::timeout(IO_TIMEOUT, async {
        let prefix = (raw.len() as u32).to_be_bytes();
        for mut rest in [&prefix[..], raw] {
            while !rest.is_empty() {
                stream.writable().await.map_err(err)?;
                match stream.try_write(rest) {
                    Ok(0) => return Err("ipc_eof".into()),
                    Ok(n) => rest = &rest[n..],
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(err(e)),
                }
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| "ipc_timeout")?
}
/// Synthetic driver pipes are inherited, checked FIFOs; no default file endpoints.
pub struct Pipe(AsyncFd<OwnedFd>);
impl Pipe {
    pub fn new(fd: impl AsFd) -> Result<Self> {
        need(
            rustix::fs::fstat(&fd).map_err(err)?.st_mode & libc::S_IFMT == libc::S_IFIFO,
            "synthetic_pipe_required",
        )?;
        let fd = rustix::io::dup(fd).map_err(err)?;
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC).map_err(err)?;
        let flags = rustix::fs::fcntl_getfl(&fd).map_err(err)?;
        rustix::fs::fcntl_setfl(&fd, flags | OFlags::NONBLOCK).map_err(err)?;
        Ok(Self(AsyncFd::new(fd).map_err(err)?))
    }
    pub async fn read(&self) -> Result<Vec<u8>> {
        // A length prefix prevents read-ahead across cancellation boundaries.
        let mut prefix = [0; 4];
        self.exact(&mut prefix).await?;
        let n = u32::from_be_bytes(prefix) as usize;
        need(n > 0 && n <= MAX_FRAME, "frame_bounds")?;
        let mut bytes = vec![0; n];
        self.exact(&mut bytes).await?;
        Ok(bytes)
    }
    async fn exact(&self, mut bytes: &mut [u8]) -> Result<()> {
        while !bytes.is_empty() {
            let mut r = self.0.readable().await.map_err(err)?;
            match r.try_io(|fd| {
                rustix::io::read(fd.get_ref(), &mut *bytes).map_err(std::io::Error::from)
            }) {
                Ok(Ok(0)) => return Err("ipc_eof".into()),
                Ok(Ok(n)) => bytes = &mut bytes[n..],
                Ok(Err(e)) => return Err(err(e)),
                Err(_) => {}
            }
        }
        Ok(())
    }
    pub async fn write(&self, v: &Value) -> Result<()> {
        let bytes = canonical(v)?;
        need(
            !bytes.is_empty() && bytes.len() <= MAX_FRAME,
            "frame_bounds",
        )?;
        let prefix = (bytes.len() as u32).to_be_bytes();
        tokio::time::timeout(CALL_TIMEOUT, async {
            for mut rest in [&prefix[..], &bytes[..]] {
                while !rest.is_empty() {
                    let mut r = self.0.writable().await.map_err(err)?;
                    match r.try_io(|fd| {
                        rustix::io::write(fd.get_ref(), rest).map_err(std::io::Error::from)
                    }) {
                        Ok(Ok(0)) => return Err("ipc_eof".into()),
                        Ok(Ok(n)) => rest = &rest[n..],
                        Ok(Err(e)) => return Err(err(e)),
                        Err(_) => {}
                    }
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| "ipc_timeout")?
    }
}

/// The only qualified synthetic absence query: a positively registered preparation,
/// no consumption/native launch, and a durable original-store attempt fence.
pub fn absence_query() -> String {
    climax_contracts::canonical::raw_digest(
        b"Climax M06 original prepared attempt + durable fence query v1",
    )
}
pub fn absence_predicate() -> String {
    climax_contracts::canonical::raw_digest(
        b"Climax M06 unconsumed original attempt permanently fenced v1",
    )
}

/// Private production bootstrap and checkpoint I/O; no operation authority.
pub mod production;

pub mod online;

pub mod platform;

pub mod runtime_host;

/// Existing installer custody for broker-format conversion; no execution authority.
pub mod migration;

mod capacity_extent;
pub mod completion_capacity;
