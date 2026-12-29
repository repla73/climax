//! Privileged, per-command monitor. The only entrypoint reads a fixed root policy
//! and authenticates its inherited control socket against its direct parent.
use super::*;
use rustix::{
    fd::{AsFd, OwnedFd},
    process::{Pid, PidfdFlags, Signal, WaitId, WaitIdOptions},
};
use std::{
    ffi::CString,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const FS_IOC_GETFSUUID: libc::c_ulong = 0x80111500;
const EXT4_IOC_GETFSUUID: libc::c_ulong = 0x8008662c;
const MATERIAL_IDENTITY_MARKER: &str = ".climax-filesystem-identity";
const MATERIAL_IDENTITY_PREFIX: &[u8] = b"climax.material-filesystem/1\n";
const MATERIAL_IDENTITY_SIZE: usize = MATERIAL_IDENTITY_PREFIX.len() + 32 + 1;

fn unsupported_uuid_ioctl(error: &std::io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENOTTY) | Some(libc::EOPNOTSUPP))
}

/// Both requests address the same held descriptor. Only a missing capability
/// permits another evidence source; malformed successful output is fatal.
fn ioctl_filesystem_uuid(
    fd: RawFd,
    mut ioctl: impl FnMut(RawFd, libc::c_ulong, &mut [u8]) -> std::io::Result<()>,
) -> Result<Option<String>> {
    let mut generic = [0u8; 17];
    match ioctl(fd, FS_IOC_GETFSUUID, &mut generic) {
        Ok(()) => {
            need(generic[0] == 16, "workload_filesystem_uuid_length")?;
            return Ok(Some(climax_contracts::canonical::hex(&generic[1..])));
        }
        Err(error) if unsupported_uuid_ioctl(&error) => {}
        Err(error) => return Err(error.into()),
    }
    // EXT4_IOC_GETFSUUID encodes the eight-byte header, but the allocation must
    // also hold its sixteen-byte flexible UUID array. Fields use native endian.
    let mut ext4 = [0u8; 24];
    ext4[..4].copy_from_slice(&16u32.to_ne_bytes());
    match ioctl(fd, EXT4_IOC_GETFSUUID, &mut ext4) {
        Ok(()) => {
            need(
                ext4[..4] == 16u32.to_ne_bytes() && ext4[4..8] == [0; 4],
                "workload_filesystem_uuid_header",
            )?;
            Ok(Some(climax_contracts::canonical::hex(&ext4[8..])))
        }
        Err(error) if unsupported_uuid_ioctl(&error) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn parse_material_identity_marker(raw: &[u8]) -> Result<String> {
    need(
        raw.len() == MATERIAL_IDENTITY_SIZE
            && raw.starts_with(MATERIAL_IDENTITY_PREFIX)
            && raw.last() == Some(&b'\n'),
        "workload_material_marker_format",
    )?;
    let uuid = &raw[MATERIAL_IDENTITY_PREFIX.len()..raw.len() - 1];
    need(
        uuid.iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)),
        "workload_material_marker_uuid",
    )?;
    Ok(String::from_utf8(uuid.to_vec())?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MarkerIdentity {
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl MarkerIdentity {
    fn read(file: &File) -> Result<Self> {
        let m = file.metadata()?;
        Ok(Self {
            device: m.dev(), inode: m.ino(), uid: m.uid(), gid: m.gid(),
            mode: m.mode(), links: m.nlink(), size: m.len(),
            mtime: m.mtime(), mtime_nsec: m.mtime_nsec(),
            ctime: m.ctime(), ctime_nsec: m.ctime_nsec(),
        })
    }

    fn validate(&self, device: u64) -> Result<()> {
        need(
            self.device == device && self.inode > 0 && self.uid == 0 && self.gid == 0
                && self.mode == (libc::S_IFREG | 0o444) && self.links == 1
                && self.size == MATERIAL_IDENTITY_SIZE as u64,
            "workload_material_marker_custody",
        )
    }
}

fn require_marker_mount(file: &File, mount: &Value) -> Result<()> {
    need(current_material_mount(file)? == *mount, "workload_material_marker_mount")
}

fn material_identity_root() -> Result<File> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let mut parent = File::from(rustix::fs::openat2(
        rustix::fs::CWD, "/", flags, Mode::empty(), resolve,
    )?);
    // Verify each protected ancestor through its held descriptor, within the
    // existing deployment and configured-owner admission boundary.
    for name in ["var", "lib", "climax"] {
        let m = parent.metadata()?;
        need(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "workload_material_marker_parent")?;
        parent = File::from(rustix::fs::openat2(
            &parent, name, flags, Mode::empty(), resolve | ResolveFlags::BENEATH,
        )?);
    }
    let m = parent.metadata()?;
    need(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
        "workload_material_marker_parent")?;
    let root = File::from(rustix::fs::openat2(
        &parent, "materials", flags, Mode::empty(), resolve | ResolveFlags::BENEATH,
    )?);
    let m = root.metadata()?;
    need(m.is_dir() && m.ino() == 2 && m.uid() != 0 && m.gid() != 0
        && m.mode() & 0o7777 == 0o700, "workload_material_marker_root")?;
    Ok(root)
}

/// This fixed installed-volume record is an attestation by the existing root
/// custody owner, not an ioctl result or caller-supplied UUID. That owner checks
/// it against the exact held backing superblock and loop/mount on every observe.
/// Arbitrary qualification stores deliberately have no marker fallback.
fn material_identity_marker(file: &File) -> Result<String> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    use std::os::unix::fs::OpenOptionsExt;
    let mount = current_material_mount(file)?;
    let root = material_identity_root()?;
    require_marker_mount(&root, &mount)?;
    let device = root.metadata()?.dev();
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV;
    let pin = File::from(rustix::fs::openat2(
        &root, MATERIAL_IDENTITY_MARKER, flags, Mode::empty(), resolve,
    )?);
    let before = MarkerIdentity::read(&pin)?;
    before.validate(device)?;
    require_marker_mount(&pin, &mount)?;
    // No device or FIFO is opened for I/O: validate the O_PATH pin first, then
    // reopen only that still-held inode. No marker-selected pathname is used.
    let reader = fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?;
    need(MarkerIdentity::read(&reader)? == before, "workload_material_marker_changed")?;
    require_marker_mount(&reader, &mount)?;
    let raw = read_file(&reader, MATERIAL_IDENTITY_SIZE)?;
    let named = File::from(rustix::fs::openat2(
        &root, MATERIAL_IDENTITY_MARKER, flags, Mode::empty(), resolve,
    )?);
    for held in [&pin, &reader, &named] {
        need(MarkerIdentity::read(held)? == before, "workload_material_marker_changed")?;
        require_marker_mount(held, &mount)?;
    }
    require_marker_mount(&root, &mount)?;
    require_marker_mount(file, &mount)?;
    parse_material_identity_marker(&raw)
}

/// Full UUID of this held ext4 descriptor. Capability detection, never uname,
/// selects the generic getter, ext4 getter, or fixed root-custody attestation.
#[allow(unsafe_code)]
pub fn material_filesystem_uuid(file: &File) -> Result<String> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: live borrowed FD and correctly sized fixed Linux output objects.
    unsafe {
        if libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        need(stat.assume_init().f_type == 0xef53, "workload_filesystem")?;
    }
    let uuid = ioctl_filesystem_uuid(file.as_raw_fd(), |fd, request, output| {
        // SAFETY: only the two fixed requests above and their exact allocations
        // reach this closure; neither ioctl mutates filesystem state.
        if unsafe { libc::ioctl(fd, request, output.as_mut_ptr()) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    })?;
    match uuid {
        Some(uuid) => Ok(uuid),
        None => material_identity_marker(file),
    }
}

fn millis() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}
/// Final parent-side gate after all policy/image work. This is the plan's process
/// lifetime, not a new credential lifetime. The check and fork/exec are not atomic.
fn spawn_current(
    command: &mut Command,
    control: &UnixStream,
    absolute_ms: u64,
    absolute_at: Instant,
    wall_ms: u64,
    before_spawn: impl FnOnce(),
) -> Result<(std::process::Child, Instant)> {
    let mut probe = [0u8; 1];
    match rustix::net::recv(
        control, &mut probe,
        rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::DONTWAIT,
    ) {
        Err(rustix::io::Errno::AGAIN) => {},
        Ok(_) => return Err("workload_owner_abandoned_before_start".into()),
        Err(error) => return Err(error.into()),
    }
    let before = Instant::now();
    let remaining = absolute_ms.checked_sub(millis()?).filter(|n| *n > 0).ok_or("workload_expired")?;
    let deadline = absolute_at
        .min(before.checked_add(Duration::from_millis(remaining)).ok_or("workload_expired")?)
        .min(before.checked_add(Duration::from_millis(wall_ms)).ok_or("workload_expired")?);
    need(Instant::now() < deadline, "workload_expired")?;
    before_spawn();
    Ok((command.spawn()?, deadline))
}
fn frame(s: &mut UnixStream, value: &Value) -> Result<()> {
    let raw = canonical(value)?;
    need(raw.len() <= MAX, "workload_frame")?;
    s.write_all(&(raw.len() as u32).to_be_bytes())?;
    s.write_all(&raw)?;
    Ok(())
}

#[cfg(test)]
mod launch_deadline_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new() -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let root = std::env::temp_dir().join(format!("climax-helper-deadline-{}-{}",
                std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            Self(root)
        }
        fn command(&self, name: &str) -> Command {
            // Private final-gate fixture, not a root-policy or real credential
            // acceptance test. No privileged entrypoint or host state is used.
            let mut command = Command::new("/bin/sh");
            command.arg("-c").arg("printf born > \"$1\"").arg("deadline-fixture").arg(self.0.join(name));
            command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            command
        }
    }
    impl Drop for Scratch { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    #[test]
    fn final_gate_has_real_birth_control_then_rejects_expired_plan_without_birth() {
        let root = Scratch::new();let (control, _owner) = UnixStream::pair().unwrap();
        let (mut child, _) = spawn_current(&mut root.command("positive"), &control,
            millis().unwrap() + 30_000, Instant::now() + Duration::from_secs(30), 10_000, || {}).unwrap();
        assert!(child.wait().unwrap().success());assert_eq!(fs::read(root.0.join("positive")).unwrap(), b"born");
        let error = spawn_current(&mut root.command("expired"), &control, 0,
            Instant::now() + Duration::from_secs(30), 10_000, || panic!("unexpected spawn")).unwrap_err();
        assert_eq!(error.to_string(), "workload_expired");assert!(!root.0.join("expired").exists());
    }
    #[test]
    fn elapsed_monotonic_anchor_rejects_final_gate_even_if_wall_time_is_still_valid() {
        let root = Scratch::new();let (control, _owner) = UnixStream::pair().unwrap();
        let error = spawn_current(&mut root.command("delayed-checks"), &control,
            millis().unwrap() + 30_000, Instant::now(), 10_000, || panic!("unexpected spawn")).unwrap_err();
        assert_eq!(error.to_string(), "workload_expired");assert!(!root.0.join("delayed-checks").exists());
    }
    #[test]
    fn abandoned_owner_is_rejected_at_the_actual_gate_without_birth() {
        let root = Scratch::new();let (control, owner) = UnixStream::pair().unwrap();drop(owner);
        let error = spawn_current(&mut root.command("abandoned"), &control,
            millis().unwrap() + 30_000, Instant::now() + Duration::from_secs(30), 10_000, || panic!("unexpected spawn")).unwrap_err();
        assert_eq!(error.to_string(), "workload_owner_abandoned_before_start");
        assert!(!root.0.join("abandoned").exists());
    }
    #[test]
    fn spawn_failure_preserves_the_io_error_instead_of_reporting_a_child() {
        let root = Scratch::new();let (control, _owner) = UnixStream::pair().unwrap();
        let mut missing = Command::new(root.0.join("missing-image"));
        let error = spawn_current(&mut missing, &control, millis().unwrap() + 30_000,
            Instant::now() + Duration::from_secs(30), 10_000, || {}).unwrap_err();
        assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().kind(), std::io::ErrorKind::NotFound);
        let refusal = launch_refusal("launcher_spawn", error.as_ref());
        assert_eq!(decode_launch_refusal(&refusal, canonical(&refusal).unwrap().len()),
            Some(("launcher_spawn", "os_error", Some(libc::ENOENT))));
    }
}
fn process(pid: u32) -> Result<(u32, u64)> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let fields: Vec<_> = raw
        .rsplit_once(')')
        .ok_or("workload_process")?
        .1
        .split_whitespace()
        .collect();
    need(fields.len() > 19, "workload_process")?;
    Ok((fields[1].parse()?, fields[19].parse()?))
}
fn children() -> Result<Vec<u32>> {
    fs::read_to_string(format!("/proc/self/task/{}/children", std::process::id()))?
        .split_whitespace()
        .map(|s| s.parse().map_err(Into::into))
        .collect()
}
fn signal(fd: &OwnedFd, group: Pid, sig: Signal) -> Result<bool> {
    let leader = rustix::process::pidfd_send_signal(fd, sig);
    let delivered = leader.is_ok();
    for r in [leader, rustix::process::kill_process_group(group, sig)] {
        match r {
            Ok(()) | Err(rustix::io::Errno::SRCH) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(delivered)
}
fn adopted(leader: Pid, sig: Signal) -> Result<bool> {
    let mut clean = true;
    for raw in children()? {
        if raw == leader.as_raw_nonzero().get() as u32 {
            continue;
        }
        let pid = Pid::from_raw(i32::try_from(raw)?).ok_or("workload_process")?;
        let fd = match rustix::process::pidfd_open(pid, PidfdFlags::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::SRCH) => continue,
            Err(e) => return Err(e.into()),
        };
        let Ok((parent, _)) = process(raw) else {
            clean = false;
            continue;
        };
        need(parent == std::process::id(), "workload_parent")?;
        match rustix::process::waitid(
            WaitId::PidFd(fd.as_fd()),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
        )? {
            Some(_) => {}
            None => {
                clean = false;
                match rustix::process::pidfd_send_signal(&fd, sig) {
                    Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    Ok(clean
        && children()?
            .iter()
            .all(|raw| *raw == leader.as_raw_nonzero().get() as u32))
}
// Own the direct child until complete cleanup. Any error after spawn uses this
// guard, including pidfd setup, evidence write and malformed-control failures.
struct Tree {
    child: std::process::Child,
    pid: Pid,
    reaped: bool,
}
impl Drop for Tree {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until {
            let _ = rustix::process::kill_process_group(self.pid, Signal::KILL);
            let _ = self.child.kill();
            let clean = adopted(self.pid, Signal::KILL).unwrap_or(false);
            let exited = rustix::process::waitid(
                WaitId::Pid(self.pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
            )
            .is_ok_and(|s| s.is_some());
            if clean && exited {
                let _ = self.child.wait();
                self.reaped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
/// Exact kernel evidence rechecked independently by the privileged boundary.
#[allow(unsafe_code)]
fn measured(file: &File, observation: &Value) -> Result<()> {
    let b = &observation["binding"];
    let stable = observation["schema"] == "climax.execution-observation/2";
    if stable {
        validate_stable_material_observation(observation)?;
        need(current_material_mount(file)? == observation["mount"], "workload_material_mount_changed")?;
    }
    let m = file.metadata()?;
    need(
        m.is_file()
            && m.nlink() == 1
            && m.len() == b["source_size"].as_u64().ok_or("workload_material")?
            && json!({"device":m.dev(),"inode":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode() & 0o7777})
                == if stable { &observation["object"] } else { &b["physical_object"] }.clone(),
        "workload_image_identity",
    )?;
    need(
        raw_digest(&read_file(file, 67_108_864)?) == b["source_sha256"],
        "workload_image_digest",
    )?;
    let mut flags = 0u64;
    let mut digest = [0u8; 68];
    digest[2..4].copy_from_slice(&64u16.to_ne_bytes());
    let uuid = material_filesystem_uuid(file)?;
    // SAFETY: fixed Linux UAPI requests with correctly sized output buffers.
    unsafe {
        need(
            libc::ioctl(file.as_raw_fd(), 0x80086601 as libc::c_ulong, &mut flags) == 0
                && flags & 0x100000 != 0,
            "workload_not_verity",
        )?;
        need(
            libc::ioctl(
                file.as_raw_fd(),
                0xc0046686 as libc::c_ulong,
                digest.as_mut_ptr(),
            ) == 0,
            "workload_verity_measure",
        )?;
    }
    need(
        digest[..4] == [1, 0, 32, 0]
            && climax_contracts::canonical::hex(&digest[4..36]) == b["verity_digest"]
            && uuid == b["filesystem_uuid"],
        "workload_measurement_binding",
    )?;
    need(
        rustix::fs::fstatvfs(file)?
            .f_flag
            .contains(rustix::fs::StatVfsMountFlags::RDONLY),
        "workload_readonly_required",
    )?;
    Ok(())
}
#[allow(unsafe_code)]
fn descriptors() -> Result<(UnixStream, File, File)> {
    // Fixed arity and FD roles. There is intentionally no policy/config path flag.
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    need(args.len() == 3, "workload_arguments")?;
    let fds = args
        .iter()
        .map(|s| s.parse::<RawFd>())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    need(
        fds.iter().all(|n| *n >= 3) && fds.iter().copied().collect::<BTreeSet<_>>().len() == 3,
        "workload_fd_alias",
    )?;
    for n in &fds {
        need(
            rustix::fs::fcntl_getfl(unsafe { rustix::fd::BorrowedFd::borrow_raw(*n) }).is_ok(),
            "workload_fd_missing",
        )?;
    }
    // SAFETY: command arguments identify three verified live distinct inherited
    // descriptors, transferred to this entrypoint exactly once.
    let (socket, request, image) = unsafe {
        (
            UnixStream::from_raw_fd(fds[0]),
            File::from_raw_fd(fds[1]),
            File::from_raw_fd(fds[2]),
        )
    };
    need(
        socket.local_addr()?.is_unnamed() && socket.peer_addr()?.is_unnamed(),
        "workload_private_socket",
    )?;
    Ok((socket, request, image))
}
#[allow(unsafe_code)]
fn protect_monitor() -> Result<()> {
    // No ambient descriptors survive the workload exec, and the monitor is not
    // ptrace/dump accessible to the caller or to any separated workload UID.
    unsafe {
        need(
            libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as i32) == 0
                && libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0,
            "workload_monitor_protection",
        )?;
    }
    rustix::process::set_child_subreaper(Pid::from_raw(1))?;
    rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    Ok(())
}
struct Launch {
    argv: Vec<CString>,
    environment: Vec<CString>,
    denied: Vec<CString>,
    script: Option<File>,
    cwd: File,
    uid: u32,
    gid: u32,
    limits: Value,
}
impl Launch {
    fn new(v: &Verified, policy: &Value, control_uid: u32) -> Result<Self> {
        let t = &v.context["target"];
        let uid = uint(&t["uid"])?;
        let gid = uint(&t["gid"])?;
        let cwd = protected_path(absolute(&t["workspace"]["path"])?, uid, true, true)?;
        let m = cwd.metadata()?;
        need(
            m.gid() == gid
                && m.dev() == t["workspace"]["device"].as_u64().unwrap()
                && m.ino() == t["workspace"]["inode"].as_u64().unwrap(),
            "workload_workspace_changed",
        )?;
        let mut denied = BTreeSet::new();
        for target in policy["targets"].as_array().unwrap() {
            let other_uid = uint(&target["uid"])?;
            // Verify every declared control tree, not just the active principal.
            for root in target["control_roots"].as_array().unwrap() {
                protected_path(absolute(root)?, control_uid, true, true)?;
                denied.insert(root.as_str().unwrap().to_string());
            }
            if other_uid != uid {
                protected_path(
                    absolute(&target["workspace"]["path"])?,
                    other_uid,
                    true,
                    true,
                )?;
                denied.insert(target["workspace"]["path"].as_str().unwrap().to_string());
            }
        }
        let c = &v.plan["invocation"]["commands"][v.index];
        let mut script = None;
        let strings: Vec<String> = if c["kind"] == "exec" {
            c["argv"]
                .as_array()
                .ok_or("workload_argv")?
                .iter()
                .map(|v| v.as_str().map(str::to_string).ok_or("workload_argv"))
                .collect::<std::result::Result<_, _>>()?
        } else {
            let inserted = if c["kind"] == "shell" {
                c["command"].as_str().ok_or("workload_shell")?.to_string()
            } else {
                need(c["kind"] == "script", "workload_command")?;
                let bytes = unhex(c["content_hex"].as_str().ok_or("workload_script")?)?;
                need(
                    raw_digest(&bytes) == c["content_digest"],
                    "workload_script_binding",
                )?;
                let f = crate::protected::sealed(&bytes)?;
                let name = format!("/proc/self/fd/{}", f.as_raw_fd());
                script = Some(f);
                name
            };
            c["argv_prefix"]
                .as_array()
                .ok_or("workload_argv")?
                .iter()
                .map(|s| s.as_str().unwrap().to_string())
                .chain(std::iter::once(inserted))
                .chain(
                    c["argv_suffix"]
                        .as_array()
                        .ok_or("workload_argv")?
                        .iter()
                        .map(|s| s.as_str().unwrap().to_string()),
                )
                .collect()
        };
        need(!strings.is_empty() && strings.len() <= 256, "workload_argv")?;
        let argv = strings
            .into_iter()
            .map(|s| CString::new(s).map_err(Into::into))
            .collect::<Result<_>>()?;
        let rows = v.plan["invocation"]["environment"]
            .as_array()
            .ok_or("workload_environment")?;
        need(rows.len() <= 128, "workload_environment")?;
        let environment = rows
            .iter()
            .map(|e| -> Result<CString> {
                need(e["kind"] == "literal", "workload_environment")?;
                Ok(CString::new(format!(
                    "{}={}",
                    e["name"].as_str().ok_or("workload_environment")?,
                    e["value"].as_str().ok_or("workload_environment")?
                ))?)
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            argv,
            environment,
            denied: denied
                .into_iter()
                .map(|s| CString::new(s).map_err(Into::into))
                .collect::<Result<_>>()?,
            script,
            cwd,
            uid,
            gid,
            limits: v.plan["bounds"]["limits"].clone(),
        })
    }
}
#[cfg(test)]
fn configure(command: &mut Command, launch: Launch, image: RawFd, tasks: File) -> Result<()> {
    configure_window(command, launch, image, tasks, 0, u64::MAX, u64::MAX)
}
#[allow(unsafe_code)]
fn configure_window(command: &mut Command, launch: Launch, image: RawFd, tasks: File,
    not_before_ms: u64, expires_ms: u64, monotonic_end_ms: u64) -> Result<()> {
    let parent = std::process::id() as i32;
    // SAFETY: all allocations happen before fork. The child executes only fixed
    // syscalls, checks the permanent identity, probes denied paths, then execveat.
    unsafe {
        command.pre_exec(move || {
            let check = |success: bool| {
                if success {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            };
            check(libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as i32) == 0)?;
            // Join the root-owned task budget before dropping credentials or
            // executing any workload. No command can run outside this limit.
            check(libc::write(tasks.as_raw_fd(), b"0".as_ptr().cast(), 1) == 1)?;
            check(libc::fchdir(launch.cwd.as_raw_fd()) == 0)?;
            for (resource, amount) in [
                (
                    libc::RLIMIT_CPU,
                    launch.limits["cpu_ms"].as_u64().unwrap().div_ceil(1000),
                ),
                (
                    libc::RLIMIT_AS,
                    launch.limits["memory_bytes"].as_u64().unwrap(),
                ),
                (
                    libc::RLIMIT_NOFILE,
                    launch.limits["open_files"].as_u64().unwrap(),
                ),
                // pids is enforced per workload by cgroup v2. RLIMIT_NPROC is
                // UID-wide and would charge unrelated containers to this plan.
                // Preserve any inherited host limit rather than increasing it.
                (
                    libc::RLIMIT_FSIZE,
                    launch.limits["disk_bytes"].as_u64().unwrap(),
                ),
                (libc::RLIMIT_CORE, 0),
            ] {
                let limit = libc::rlimit {
                    rlim_cur: amount,
                    rlim_max: amount,
                };
                check(libc::setrlimit(resource, &limit) == 0)?;
            }
            check(
                libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_CLEAR_ALL,
                    0,
                    0,
                    0,
                ) == 0,
            )?;
            // Drop bounding capabilities before dropping root. EINVAL means this
            // capability number does not exist on this kernel, never an EPERM bypass.
            for capability in 0..64 {
                if libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) != 0
                    && *libc::__errno_location() != libc::EINVAL
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            check(libc::setgroups(0, std::ptr::null()) == 0)?;
            check(
                libc::setresgid(launch.gid, launch.gid, launch.gid) == 0
                    && libc::setresuid(launch.uid, launch.uid, launch.uid) == 0,
            )?;
            let (mut r, mut e, mut s) = (0, 0, 0);
            check(libc::getresuid(&mut r, &mut e, &mut s) == 0)?;
            if [r, e, s] != [launch.uid; 3] {
                return Err(std::io::Error::from_raw_os_error(libc::EPERM));
            }
            check(libc::getresgid(&mut r, &mut e, &mut s) == 0)?;
            if [r, e, s] != [launch.gid; 3] || libc::getgroups(0, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::from_raw_os_error(libc::EPERM));
            }
            check(
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                    && libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) == 0,
            )?;
            if libc::getppid() != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
            }
            for path in &launch.denied {
                let fd = libc::open(
                    path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                );
                if fd >= 0 {
                    libc::close(fd);
                    return Err(std::io::Error::from_raw_os_error(libc::EACCES));
                }
                let error = *libc::__errno_location();
                if error != libc::EACCES && error != libc::EPERM {
                    return Err(std::io::Error::from_raw_os_error(error));
                }
            }
            if let Some(script) = &launch.script {
                check(libc::fcntl(script.as_raw_fd(), libc::F_SETFD, 0) == 0)?;
            }
            let mut argv = [std::ptr::null(); 257];
            let mut env = [std::ptr::null(); 129];
            for (i, s) in launch.argv.iter().enumerate() {
                argv[i] = s.as_ptr();
            }
            for (i, s) in launch.environment.iter().enumerate() {
                env[i] = s.as_ptr();
            }
            let now = clock_ms(rustix::time::ClockId::Realtime)?;
            if now < not_before_ms || now >= expires_ms || monotonic_ms()? >= monotonic_end_ms {
                return Err(std::io::Error::from_raw_os_error(libc::ETIMEDOUT));
            }
            libc::execveat(
                image,
                c"".as_ptr(),
                argv.as_ptr().cast(),
                env.as_ptr().cast(),
                libc::AT_EMPTY_PATH,
            );
            Err(std::io::Error::last_os_error())
        });
    }
    Ok(())
}

#[cfg(test)]
mod task_budget_tests {
    use super::*;
    use std::io::{BufRead, BufReader};

    fn fixture_parent() -> std::path::PathBuf {
        assert_eq!(rustix::process::getuid().as_raw(),0);
        let relative="/system.slice/kernel-launch-rust-kernel.service";
        let suffix=if std::env::var("CLIMAX_CGROUP_UNDELEGATED").ok().as_deref()==Some("1") {""} else {"/manager"};
        assert_eq!(fs::read_to_string("/proc/self/cgroup").unwrap(),format!("0::{relative}{suffix}\n"));
        Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/'))
    }
    #[test]
    #[ignore = "explicit root-owned isolated failure-cut fixture only"]
    fn creation_failure_fixture() {
        let parent=fixture_parent();
        assert!(super::super::task_group::TaskGroup::create_at(&parent,4).is_err());
        assert!(!parent.join(format!("climax-workload-{}",std::process::id())).exists());
    }
    #[test]
    #[ignore = "synchronized isolated native task-budget lifetime fixture"]
    fn sustained_task_budget_fixture() {
        let parent=fixture_parent();
        let fixture=std::env::var("CLIMAX_WORKLOAD_KERNEL_FIXTURE").unwrap();
        let mut peer=Command::new(&fixture).arg("peer").stdout(Stdio::piped()).spawn().unwrap();
        let mut line=String::new();BufReader::new(peer.stdout.take().unwrap()).read_line(&mut line).unwrap();assert_eq!(line,"ready\n");
        let group=super::super::task_group::TaskGroup::create_at(&parent,4).unwrap();
        let image=File::open(&fixture).unwrap();
        let launch=Launch{argv:vec![CString::new("probe").unwrap(),CString::new("hold").unwrap()],
            environment:vec![],denied:vec![],script:None,cwd:File::open("/").unwrap(),uid:62457,gid:62457,
            limits:json!({"cpu_ms":2000,"memory_bytes":268435456,"open_files":64,"pids":4,"disk_bytes":1048576})};
        let mut command=Command::new(&fixture);
        configure(&mut command,launch,image.as_raw_fd(),group.join_file().unwrap()).unwrap();
        let mut child=command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let mut payload=BufReader::new(child.stdout.take().unwrap());line.clear();payload.read_line(&mut line).unwrap();
        assert_eq!(line,"payload uid=62457 child_count=3 fork_errno=11\n");
        println!("barrier {}",std::process::id());
        std::io::stdout().flush().unwrap();
        line.clear();std::io::stdin().read_line(&mut line).unwrap();assert_eq!(line,"release\n");
        child.stdin.take().unwrap().write_all(b"release\n").unwrap();
        line.clear();payload.read_line(&mut line).unwrap();assert_eq!(line,"after child_count=3 fork_errno=11\n");
        assert!(child.wait().unwrap().success());assert!(group.empty().unwrap());
        peer.kill().unwrap();peer.wait().unwrap();
    }

    #[test]
    #[ignore = "bounded maintenance kill fixture; observed by the external kernel driver"]
    fn maintenance_subtree_fixture() {
        assert_eq!(rustix::process::getuid().as_raw(),0);
        let relative="/system.slice/kernel-launch-rust-kernel.service";
        assert_eq!(fs::read_to_string("/proc/self/cgroup").unwrap(),format!("0::{relative}/manager\n"));
        let fixture=std::env::var("CLIMAX_WORKLOAD_KERNEL_FIXTURE").unwrap();
        let parent=Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/'));
        let group=super::super::task_group::TaskGroup::create_at(&parent,4).unwrap();
        let image=File::open(&fixture).unwrap();
        let launch=Launch{argv:vec![CString::new("probe").unwrap(),CString::new("orphan").unwrap()],
            environment:vec![],denied:vec![],script:None,cwd:File::open("/").unwrap(),uid:62457,gid:62457,
            limits:json!({"cpu_ms":2000,"memory_bytes":268435456,"open_files":64,"pids":4,"disk_bytes":1048576})};
        let mut command=Command::new(&fixture);
        configure(&mut command,launch,image.as_raw_fd(),group.join_file().unwrap()).unwrap();
        command.stdout(Stdio::null()).stderr(Stdio::null());
        assert!(command.spawn().unwrap().wait().unwrap().success());
        assert!(!group.empty().unwrap());
        fs::write(std::env::var("CLIMAX_WORKLOAD_KERNEL_READY").unwrap(),b"ready").unwrap();
        std::thread::sleep(Duration::from_secs(20));
        panic!("external maintenance did not terminate this isolated fixture");
    }

    #[test]
    #[ignore = "explicit root-owned isolated kernel fixture only"]
    fn same_uid_pressure_keeps_exact_per_workload_task_limit_and_identity() {
        assert_eq!(rustix::process::getuid().as_raw(),0);
        protect_monitor().unwrap();
        let relative="/system.slice/kernel-launch-rust-kernel.service";
        assert_eq!(fs::read_to_string("/proc/self/cgroup").unwrap(),format!("0::{relative}/manager\n"));
        let fixture=std::env::var("CLIMAX_WORKLOAD_KERNEL_FIXTURE").unwrap();
        let mut peer=Command::new(&fixture).arg("peer").stdout(Stdio::piped()).spawn().unwrap();
        struct Peer(std::process::Child);
        impl Drop for Peer { fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();} }
        let output=peer.stdout.take().unwrap();let _peer=Peer(peer);
        let mut line=String::new();BufReader::new(output).read_line(&mut line).unwrap();assert_eq!(line,"ready\n");
        let parent=Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/'));
        let group=super::super::task_group::TaskGroup::create_at(&parent,4).unwrap();
        // Existing ambient NPROC is neither raised nor replaced. Forty peer
        // threads share this real UID while only four tasks may join this work.
        let ambient=rustix::process::getrlimit(rustix::process::Resource::Nproc);
        let image=File::open(&fixture).unwrap();
        let launch=Launch{argv:vec![CString::new("probe").unwrap(),CString::new("payload").unwrap()],
            environment:vec![],denied:vec![],script:None,cwd:File::open("/").unwrap(),uid:62457,gid:62457,
            limits:json!({"cpu_ms":2000,"memory_bytes":268435456,"open_files":64,"pids":4,"disk_bytes":1048576})};
        let mut command=Command::new(&fixture);
        configure(&mut command,launch,image.as_raw_fd(),group.join_file().unwrap()).unwrap();
        let result=command.output().unwrap();assert!(result.status.success(),"{result:?}");
        assert_eq!(String::from_utf8(result.stdout).unwrap(),"payload uid=62457 child_count=3 fork_errno=11\n");
        assert_eq!(rustix::process::getrlimit(rustix::process::Resource::Nproc),ambient);
        assert!(group.empty().unwrap());
        let make_launch=|args:Vec<CString>|Launch{argv:args,environment:vec![],denied:vec![],script:None,
            cwd:File::open("/").unwrap(),uid:62457,gid:62457,
            limits:json!({"cpu_ms":2000,"memory_bytes":268435456,"open_files":64,"pids":4,"disk_bytes":1048576})};
        let mut escape=Command::new(&fixture);
        configure(&mut escape,make_launch(vec![CString::new("probe").unwrap(),CString::new("escape").unwrap(),
            CString::new(parent.join("cgroup.procs").to_str().unwrap()).unwrap()]),
            image.as_raw_fd(),group.join_file().unwrap()).unwrap();
        let result=escape.output().unwrap();assert!(result.status.success());
        assert_eq!(result.stdout,b"escape_write_errno=13\n");
        let mut orphan=Command::new(&fixture);
        configure(&mut orphan,make_launch(vec![CString::new("probe").unwrap(),CString::new("orphan").unwrap()]),
            image.as_raw_fd(),group.join_file().unwrap()).unwrap();
        // Do not capture stdout: an orphan inheriting the pipe intentionally
        // keeps it open. The cgroup must find it even after setsid/leader exit.
        orphan.stdout(Stdio::null()).stderr(Stdio::null());
        assert!(orphan.spawn().unwrap().wait().unwrap().success());
        assert!(!group.empty().unwrap());
        group.signal(Signal::KILL).unwrap();
        let until=Instant::now()+Duration::from_secs(2);
        while !group.empty().unwrap() && Instant::now()<until {
            // Reap this isolated monitor's adopted orphan. Production uses
            // the existing adopted path before claiming completion.
            while matches!(rustix::process::waitid(WaitId::All,WaitIdOptions::EXITED|WaitIdOptions::NOHANG),Ok(Some(_))) {}
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(group.empty().unwrap());
        assert!(super::super::task_group::TaskGroup::create_at(&parent,0).is_err());
        assert!(super::super::task_group::TaskGroup::create_at(Path::new("/tmp"),4).is_err());
        assert!(super::super::task_group::TaskGroup::create(4).is_err());
        drop(group);
        assert!(!parent.join(format!("climax-workload-{}",std::process::id())).exists());
    }
}
pub fn entry() -> Result<()> {
    if std::env::args().nth(1).as_deref()==Some("--completion-installer") {
        // This entrance is inaccessible to the setuid runtime principal. The
        // existing root installer passes one sealed request and its held gate.
        need(std::env::args().count()==2 && rustix::process::getuid().is_root()
            && rustix::process::geteuid().is_root(),"capacity_real_installer_required")?;
        let mut raw=Vec::new();
        std::io::Read::take(std::io::stdin(),1_048_577).read_to_end(&mut raw)?;
        need(raw.len()<=1_048_576,"capacity_installer_bounds")?;
        let request=climax_ipc::decode(&raw)?;
        let value=climax_ipc::completion_capacity::installer_action(&request,|tx,provision,check|
            crate::admin::prepare_successor_store(tx,provision,&||check().map_err(Into::into))
                .map_err(|error|error.to_string()))?;
        std::io::Write::write_all(&mut std::io::stdout(),&canonical(&value)?)?;
        return Ok(());
    }
    if std::env::args().nth(1).as_deref()==Some("--migration-capacity") {
        return crate::capacity::migration_entry();
    }
    if std::env::args().nth(1).as_deref()==Some("--completion-capacity") {
        return crate::capacity::entry();
    }
    need(
        climax_ipc::platform::current().is_ok(),
        "workload_platform_not_qualified",
    )?;
    need(
        rustix::process::geteuid().is_root() && !rustix::process::getuid().is_root(),
        "workload_setuid_installation_required",
    )?;
    let (mut control, request, image) = descriptors()?;
    protect_monitor()?;
    let peer = rustix::net::sockopt::socket_peercred(&control)?;
    let parent = rustix::process::getppid().ok_or("workload_parent")?;
    need(
        peer.pid == parent
            && peer.uid == rustix::process::getuid()
            && peer.gid == rustix::process::getgid(),
        "workload_peer_denied",
    )?;
    // Only the authenticated inherited channel may receive a refusal. No raw
    // error or workload stderr is sent; after any start-frame attempt this
    // channel retains its original completion protocol.
    let mut diagnostic_stage = "launcher_pre_spawn";
    let mut start_reply_attempted = false;
    // Clear before entering spawn, including any failure in fork/pre_exec.
    // A stage name or a displayed error alone never proves exclusion.
    let mut unstarted_request = None;
    let result = (|| -> Result<()> {
    let parent_pid = parent.as_raw_nonzero().get() as u32;
    let (_, parent_ticks) = process(parent_pid)?;
    let _parent_fd = rustix::process::pidfd_open(parent, PidfdFlags::empty())?;
    let supervisor_digest = raw_digest(&read_file(
        &File::open(format!("/proc/{parent_pid}/exe"))?,
        134_217_728,
    )?);
    let policy_file = protected_path(Path::new(POLICY), 0, false, false)?;
    let policy_metadata = policy_file.metadata()?;
    need(
        policy_metadata.gid() == peer.gid.as_raw() && policy_metadata.mode() & 0o7777 == 0o640,
        "workload_policy_custody",
    )?;
    let policy_raw = read_file(&policy_file, MAX)?;
    let policy = climax_contracts::canonical::parse(&policy_raw)?;
    need(
        canonical(&policy)? == policy_raw,
        "workload_policy_canonical",
    )?;
    let request_raw = crate::protected::read_sealed(&request)?;
    unstarted_request = Some(raw_digest(&request_raw));
    // Anchor before sampling wall time. Later image checks, startup and a wall
    // clock step backwards cannot restart the plan's remaining lifetime.
    let observed_at = Instant::now();
    let observed_ms = millis()?;
    let verified = verify_request(
        &policy,
        &request_raw,
        peer.uid.as_raw(),
        peer.gid.as_raw(),
        &supervisor_digest,
        observed_ms,
    )?;
    let absolute_ms = verified.plan["bounds"]["lifetime"]["deadline_ms"].as_u64().ok_or("workload_expired")?;
    let mut absolute_at = observed_at.checked_add(Duration::from_millis(
        absolute_ms.checked_sub(observed_ms).filter(|n| *n > 0).ok_or("workload_expired")?))
        .ok_or("workload_expired")?;
    if let Some(end) = verified.monotonic_end_ms {
        let before = Instant::now();
        let remaining = end.checked_sub(monotonic_ms()?).filter(|ms| *ms > 0).ok_or("workload_expired")?;
        absolute_at = absolute_at.min(before.checked_add(Duration::from_millis(remaining)).ok_or("workload_expired")?);
    }
    need(
        fs::read_link("/proc/self/exe")? == Path::new(LAUNCHER),
        "workload_launcher_path",
    )?;
    let binary = protected_path(Path::new(LAUNCHER), 0, false, false)?;
    let own_image = File::open("/proc/self/exe")?;
    need(
        own_image.metadata()?.dev() == binary.metadata()?.dev()
            && own_image.metadata()?.ino() == binary.metadata()?.ino()
            && raw_digest(&read_file(&own_image, 134_217_728)?) == policy["launcher_sha256"],
        "workload_launcher_image",
    )?;
    need(
        binary.metadata()?.mode() & 0o7777 == 0o4755
            && raw_digest(&read_file(&binary, 134_217_728)?) == policy["launcher_sha256"],
        "workload_launcher_image",
    )?;
    crate::workload::committed_runtime_files(&policy["host_runtime"])?;
    let runtime=climax_ipc::runtime_host::NativeLibraries::running()?;
    measured(&image, &verified.observation)?;
    let launch = Launch::new(&verified, &policy, peer.uid.as_raw())?;
    let denied = launch
        .denied
        .iter()
        .map(|p| p.to_str().map(str::to_string))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    need(
        process(parent_pid)?.1 == parent_ticks && rustix::process::getppid() == Some(parent),
        "workload_parent_changed",
    )?;
    // The supported updater cannot publish while the native owner holds its
    // shared activation lease. Independently reject replacement of fixed policy
    // or helper paths even if a privileged out-of-protocol writer changes them.
    let current_policy = protected_path(Path::new(POLICY), 0, false, false)?;
    let current_helper = protected_path(Path::new(LAUNCHER), 0, false, false)?;
    need(
        current_policy.metadata()?.dev() == policy_file.metadata()?.dev()
            && current_policy.metadata()?.ino() == policy_file.metadata()?.ino()
            && current_policy.metadata()?.mode() & 0o7777 == 0o640
            && current_policy.metadata()?.gid() == peer.gid.as_raw()
            && read_file(&current_policy, MAX)? == policy_raw
            && current_helper.metadata()?.dev() == own_image.metadata()?.dev()
            && current_helper.metadata()?.ino() == own_image.metadata()?.ino()
            && current_helper.metadata()?.mode() & 0o7777 == 0o4755,
        "workload_deployment_changed",
    )?;
    need(
        raw_digest(&read_file(
            &File::open(format!("/proc/{parent_pid}/exe"))?,
            134_217_728,
        )?) == supervisor_digest,
        "workload_peer_denied",
    )?;
    let mut command = Command::new(format!("/proc/self/fd/{}", image.as_raw_fd()));
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .process_group(0);
    diagnostic_stage = "launcher_task_budget";
    let tasks=super::task_group::TaskGroup::create(launch.limits["pids"].as_u64().ok_or("workload_limits")?)?;
    configure_window(&mut command, launch, image.as_raw_fd(), tasks.join_file()?,
        verified.permit["not_before_ms"].as_u64().ok_or("workload_expired")?,
        absolute_ms.min(verified.permit["expires_ms"].as_u64().ok_or("workload_expired")?),
        verified.monotonic_end_ms.unwrap_or(u64::MAX))?;
    // Last fresh-launch boundary. No such OS pathname check belongs in the
    // running monitor: supported root package updates are not cancellation.
    crate::workload::committed_runtime_files(&policy["host_runtime"])?;
    runtime.check_held()?;
    // Preserve the existing permit/admission checks, but perform their final
    // fresh validation AFTER the last potentially expensive runtime-image pass.
    verify_request(&policy, &request_raw, peer.uid.as_raw(), peer.gid.as_raw(),
        &supervisor_digest, millis()?)?;
    diagnostic_stage = "launcher_spawn";
    let (child, deadline) = spawn_current(&mut command, &control, absolute_ms, absolute_at,
        verified.plan["bounds"]["limits"]["wall_ms"].as_u64().ok_or("workload_limits")?,
        || unstarted_request = None)?;
    diagnostic_stage = "launcher_post_spawn";
    let pid = Pid::from_raw(i32::try_from(child.id())?).ok_or("workload_child")?;
    let mut tree = Tree {
        child,
        pid,
        reaped: false,
    };
    let fd = rustix::process::pidfd_open(pid, PidfdFlags::empty())?;
    let (ppid, ticks) = process(tree.child.id())?;
    need(ppid == std::process::id(), "workload_child_parent")?;
    let start = json!({"schema":"climax.workload-start/2","request_sha256":verified.request_sha256,"deployment":verified.deployment,"profile_sha256":verified.context["profile_sha256"],"plan_digest":digest("plan",&verified.plan)?,"permit_digest":digest("permit",&verified.permit)?,"consumption_digest":digest("consumption",&verified.consumption)?,"command_index":verified.index,"target":verified.context["target"],"pid":tree.child.id(),"start_ticks":ticks,"denied_roots":denied});
    control.set_write_timeout(Some(Duration::from_secs(1)))?;
    start_reply_attempted = true;
    let mut connected = frame(&mut control, &start).is_ok();
    control.set_nonblocking(true)?;
    // The start reply may block; retain the pre-spawn deadline through it.
    let mut stopping = None;
    let mut requested = false;
    let mut killed = false;
    let mut reason = "exit";
    let mut delivered = [false; 2];
    let mut sequence = 0u64;
    loop {
        let mut notice = false;
        let mut bytes = [0u8; 32];
        match control.read(&mut bytes) {
            Ok(0) => {
                connected = false;
                reason = "owner_lost";
                stopping.get_or_insert(Instant::now());
            }
            Ok(n) => {
                need(
                    bytes[..n].iter().all(|c| *c == b'T' || *c == b'K'),
                    "workload_control_message",
                )?;
                notice = true;
                stopping.get_or_insert(Instant::now());
                killed |= bytes[..n].contains(&b'K');
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => {
                connected = false;
                reason = "owner_lost";
                stopping.get_or_insert(Instant::now());
            }
        }
        // Observe the actual child after receiving any control. A late
        // notice may expedite residue cleanup, never change a prior exit.
        let status = rustix::process::waitid(
            WaitId::PidFd(fd.as_fd()),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        )?;
        if status.is_some() {
            stopping.get_or_insert(Instant::now());
        } else if notice {
            requested = true;
            reason = "cancel";
        }
        if status.is_none() && Instant::now() >= deadline {
            reason = "deadline";
            stopping.get_or_insert(Instant::now());
        }
        if let Some(since) = stopping {
            let sig = if killed || since.elapsed() >= Duration::from_millis(100) {
                Signal::KILL
            } else {
                Signal::TERM
            };
            if signal(&fd, pid, sig)? && status.is_none() {
                delivered[usize::from(sig == Signal::KILL)] = true;
            }
            tasks.signal(sig)?;
            sequence += 1;
            let clean = adopted(pid, sig)?;
            if let Some(status) = status
                && clean
            {
                let exit = if status.exited() {
                    if status.exit_status() == Some(0) {
                        "zero"
                    } else {
                        "nonzero"
                    }
                } else {
                    "signal"
                };
                let cause = status.terminating_signal();
                if !(delivered[0] && cause == Some(Signal::TERM.as_raw())
                    || delivered[1] && cause == Some(Signal::KILL.as_raw())) {
                    reason = "exit";
                }
                let complete = json!({"schema":"climax.workload-completion/1","request_sha256":verified.request_sha256,"pid":tree.child.id(),"start_ticks":ticks,"exit":exit,"exit_code":status.exit_status(),"cleanup":"proven","residue":"none","stop_requested":requested,"signal_rounds":sequence,"reason":reason});
                tree.child.wait()?;
                tree.reaped = true;
                // pids.current includes the leader until it is reaped. Never
                // turn a zombie's budget charge into a false cleanup failure.
                need(tasks.empty()?,"workload_cleanup_unknown")?;
                if connected {
                    control.set_nonblocking(false)?;
                    let _ = frame(&mut control, &complete);
                }
                return Ok(());
            }
            if since.elapsed() >= Duration::from_secs(3) {
                if connected {
                    control.set_nonblocking(false)?;
                    let _ = frame(
                        &mut control,
                        &json!({"schema":"climax.workload-unknown/1","request_sha256":verified.request_sha256,"cleanup":"unknown","residue":"unknown"}),
                    );
                }
                // No terminal/proven evidence on owner loss or a surviving tree.
                let _ = signal(&fd, pid, Signal::KILL);
                let _ = adopted(pid, Signal::KILL);
                return Err("workload_cleanup_unknown".into());
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    })();
    // The existing Tree guard has already run on post-spawn failure. The
    // refusal does not prove absence, cleanup, or a safe retry. Best effort:
    // channel loss must never replace the original error or delay cleanup.
    if let Err(error) = &result
        && !start_reply_attempted
        && control.set_write_timeout(Some(Duration::from_secs(1))).is_ok()
    {
        let refusal = launch_refusal(diagnostic_stage, error.as_ref());
        let reply = match unstarted_request {
            Some(hash) => json!({"schema":NO_BIRTH_SCHEMA,"request_sha256":hash,"refusal":refusal}),
            None => refusal,
        };
        let _ = frame(&mut control, &reply);
    }
    result
}

#[cfg(test)]
mod material_uuid_tests {
    use super::*;

    fn absent(code: i32) -> std::io::Error {
        std::io::Error::from_raw_os_error(code)
    }

    fn marker(uuid: &str) -> Vec<u8> {
        let mut raw = MATERIAL_IDENTITY_PREFIX.to_vec();
        raw.extend_from_slice(uuid.as_bytes());
        raw.push(b'\n');
        raw
    }

    #[test]
    fn generic_uuid_uses_the_held_fd_and_full_uuid_without_fallback() {
        let expected = [0x5a; 16];
        let mut calls = 0;
        let value = ioctl_filesystem_uuid(71, |fd, request, output| {
            calls += 1;
            assert_eq!(fd, 71);
            assert_eq!(request, FS_IOC_GETFSUUID);
            assert_eq!(output, &[0; 17]);
            output[0] = 16;
            output[1..].copy_from_slice(&expected);
            Ok(())
        }).unwrap();
        assert_eq!(value, Some(climax_contracts::canonical::hex(&expected)));
        assert_eq!(calls, 1);
    }

    #[test]
    fn ext4_uuid_preserves_fd_and_uses_native_eight_plus_sixteen_byte_abi() {
        for missing in [libc::ENOTTY, libc::EOPNOTSUPP] {
            let expected = [0xe3; 16];
            let mut calls = 0;
            let value = ioctl_filesystem_uuid(83, |fd, request, output| {
                assert_eq!(fd, 83);
                calls += 1;
                if calls == 1 {
                    assert_eq!(request, FS_IOC_GETFSUUID);
                    assert_eq!(output.len(), 17);
                    return Err(absent(missing));
                }
                assert_eq!(request, EXT4_IOC_GETFSUUID);
                assert_eq!(output.len(), 24);
                assert_eq!(&output[..4], &16u32.to_ne_bytes());
                assert_eq!(&output[4..], &[0; 20]);
                output[8..].copy_from_slice(&expected);
                Ok(())
            }).unwrap();
            assert_eq!(value, Some(climax_contracts::canonical::hex(&expected)));
            assert_eq!(calls, 2);
        }
    }

    #[test]
    fn marker_is_eligible_only_after_two_explicitly_unsupported_getters() {
        for first in [libc::ENOTTY, libc::EOPNOTSUPP] {
            for second in [libc::ENOTTY, libc::EOPNOTSUPP] {
                let mut calls = 0;
                let value = ioctl_filesystem_uuid(94, |fd, _, _| {
                    assert_eq!(fd, 94);
                    calls += 1;
                    Err(absent(if calls == 1 { first } else { second }))
                }).unwrap();
                assert_eq!(value, None);
                assert_eq!(calls, 2);
            }
        }
    }

    #[test]
    fn permission_io_and_invalid_request_errors_never_select_another_source() {
        for code in [libc::EPERM, libc::EACCES, libc::EIO, libc::EINVAL,
                     libc::EBADF, libc::EFAULT, libc::ENOSYS] {
            for fail_at in [1, 2] {
                let mut calls = 0;
                let result = ioctl_filesystem_uuid(105, |_, _, _| {
                    calls += 1;
                    Err(absent(if calls == fail_at { code } else { libc::ENOTTY }))
                });
                let error = result.unwrap_err();
                assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().raw_os_error(), Some(code));
                assert_eq!(calls, fail_at);
            }
        }
    }

    #[test]
    fn malformed_successful_uuid_headers_are_fatal() {
        for length in [0, 1, 15, 17, 255] {
            let mut calls = 0;
            assert!(ioctl_filesystem_uuid(116, |_, _, output| {
                calls += 1;
                output[0] = length;
                Ok(())
            }).is_err());
            assert_eq!(calls, 1);
        }
        for (length, flags) in [(0u32, 0u32), (15, 0), (17, 0), (16, 1), (16, u32::MAX)] {
            let mut calls = 0;
            assert!(ioctl_filesystem_uuid(127, |_, _, output| {
                calls += 1;
                if calls == 1 { return Err(absent(libc::ENOTTY)); }
                output[..4].copy_from_slice(&length.to_ne_bytes());
                output[4..8].copy_from_slice(&flags.to_ne_bytes());
                Ok(())
            }).is_err());
            assert_eq!(calls, 2);
        }
    }

    #[test]
    fn marker_bytes_are_exact_versioned_full_uuid_with_no_parser_aliases() {
        let uuid = "0123456789abcdef0123456789abcdef";
        let raw = marker(uuid);
        assert_eq!(raw.len(), MATERIAL_IDENTITY_SIZE);
        assert_eq!(parse_material_identity_marker(&raw).unwrap(), uuid);
        let mut bad = vec![marker(&uuid.to_ascii_uppercase()), marker(&uuid[..31]),
                           marker(&format!("{uuid}0")), marker("gggggggggggggggggggggggggggggggg")];
        let mut no_newline = raw.clone(); no_newline.pop(); bad.push(no_newline);
        let mut extra = raw.clone(); extra.push(b'\n'); bad.push(extra);
        let mut version = raw.clone(); version[MATERIAL_IDENTITY_PREFIX.len() - 2] = b'2'; bad.push(version);
        let mut nul = raw.clone(); nul[MATERIAL_IDENTITY_PREFIX.len()] = 0; bad.push(nul);
        let mut non_ascii = raw.clone(); non_ascii[MATERIAL_IDENTITY_PREFIX.len()] = 255; bad.push(non_ascii);
        for value in bad {
            assert!(parse_material_identity_marker(&value).is_err(), "{value:?}");
        }
    }

    #[test]
    fn marker_custody_requires_exact_root_owned_single_link_regular_inode() {
        let valid = MarkerIdentity { device: 1792, inode: 12, uid: 0, gid: 0,
            mode: libc::S_IFREG | 0o444, links: 1, size: MATERIAL_IDENTITY_SIZE as u64,
            mtime: 0, mtime_nsec: 0, ctime: 0, ctime_nsec: 0 };
        valid.validate(1792).unwrap();
        let mut bad = Vec::new();
        let mut entry = valid.clone(); entry.device += 1; bad.push(entry);
        let mut entry = valid.clone(); entry.inode = 0; bad.push(entry);
        let mut entry = valid.clone(); entry.uid = 1000; bad.push(entry);
        let mut entry = valid.clone(); entry.gid = 1000; bad.push(entry);
        for mode in [libc::S_IFREG | 0o644, libc::S_IFREG | 0o400, libc::S_IFREG | 0o4444,
                     libc::S_IFLNK | 0o444, libc::S_IFDIR | 0o444, libc::S_IFIFO | 0o444] {
            let mut entry = valid.clone(); entry.mode = mode; bad.push(entry);
        }
        for links in [0, 2] {
            let mut entry = valid.clone(); entry.links = links; bad.push(entry);
        }
        for size in [0, MATERIAL_IDENTITY_SIZE as u64 - 1, MATERIAL_IDENTITY_SIZE as u64 + 1] {
            let mut entry = valid.clone(); entry.size = size; bad.push(entry);
        }
        for entry in bad {
            assert!(entry.validate(1792).is_err(), "{entry:?}");
        }
        let mut substituted = valid.clone(); substituted.inode += 1;
        substituted.validate(1792).unwrap();
        assert_ne!(valid, substituted);
        let mut changed = valid.clone(); changed.mtime += 1; assert_ne!(valid, changed);
        let mut changed = valid.clone(); changed.mtime_nsec += 1; assert_ne!(valid, changed);
        let mut changed = valid.clone(); changed.ctime += 1; assert_ne!(valid, changed);
        let mut changed = valid.clone(); changed.ctime_nsec += 1; assert_ne!(valid, changed);
    }

    #[test]
    fn marker_mount_requires_the_same_current_held_fd_device_mount_and_boot() {
        let file = File::open(std::env::temp_dir()).unwrap();
        let mount = current_material_mount(&file).unwrap();
        require_marker_mount(&file, &mount).unwrap();
        require_marker_mount(&file.try_clone().unwrap(), &mount).unwrap();
        for (key, value) in [("device", json!(u64::MAX)), ("mount_id", json!("0")),
                             ("boot_id", json!("not-this-boot"))] {
            let mut wrong = mount.clone(); wrong[key] = value;
            assert!(require_marker_mount(&file, &wrong).is_err(), "{key}");
        }
    }
}
