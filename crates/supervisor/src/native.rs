//! Linux native mechanism. Trusted-host execution stays unprivileged. The new
//! separated profile delegates identity switching to the fixed one-shot helper.
use crate::{Result, err, model::SyntheticContext, need, number, text};
use crate::launch_failure::{LaunchFailure, LaunchResult};
use climax_contracts::{
    canonical::{raw_digest, unhex},
    schema::Record,
};
use rustix::{
    fd::{AsFd, AsRawFd, OwnedFd},
    fs::{MemfdFlags, SealFlags},
    process::{Pid, PidfdFlags, Resource, Rlimit, Signal, WaitId, WaitIdOptions},
};
use serde_json::{Value, json};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::{Child, Command},
    sync::mpsc,
    task::JoinHandle,
};
pub const CHANNEL_CAPACITY: usize = 8;
pub const CHUNK: usize = 4096;
pub fn now_ms() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(err)?
        .as_millis()
        .try_into()
        .map_err(err)
}
pub fn root_identity(path: &Path) -> Result<String> {
    let m = fs::metadata(path).map_err(err)?;
    Ok(raw_digest(format!("{}:{}", m.dev(), m.ino()).as_bytes()))
}
pub fn initialize() -> Result<()> {
    need(
        !rustix::process::getuid().is_root()
            && rustix::process::getuid() == rustix::process::geteuid(),
        "nonprivileged_only",
    )?;
    rustix::process::setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(err)?;
    rustix::process::set_child_subreaper(Pid::from_raw(1)).map_err(err)?;
    let _ =
        rustix::process::pidfd_open(rustix::process::getpid(), PidfdFlags::empty()).map_err(err)?;
    Ok(())
}
/// O_PATH acquires an inode without opening a FIFO/device for I/O. The read
/// open follows only our still-owned descriptor, never the replaceable pathname.
fn pin_regular(path: &Path) -> Result<File> {
    let pin = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(err)?;
    need(pin.metadata().map_err(err)?.is_file(), "unready")?;
    Ok(pin)
}
pub(crate) fn read_pinned_regular(pin: &File) -> Result<File> {
    let expected = pin.metadata().map_err(err)?;
    need(expected.is_file(), "unready")?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", pin.as_raw_fd()))
        .map_err(err)?;
    let actual = file.metadata().map_err(err)?;
    need(
        actual.is_file() && actual.dev() == expected.dev() && actual.ino() == expected.ino(),
        "binding_mismatch",
    )?;
    Ok(file)
}
pub(crate) fn open_regular(path: &Path) -> Result<File> {
    read_pinned_regular(&pin_regular(path)?)
}
fn sealed(bytes: &[u8]) -> Result<File> {
    let fd = rustix::fs::memfd_create(
        "climax-m05-sealed",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )
    .map_err(err)?;
    let mut file = File::from(fd);
    file.write_all(bytes).map_err(err)?;
    file.seek(SeekFrom::Start(0)).map_err(err)?;
    rustix::fs::fcntl_add_seals(
        &file,
        SealFlags::SEAL | SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE,
    )
    .map_err(err)?;
    Ok(file)
}
struct NativeCommand {
    executable: crate::execution_store::Pinned,
    argv: Vec<String>,
    script: Option<File>,
}
pub struct Prepared {
    commands: Vec<NativeCommand>,
    cwd: Option<File>,
    workload: Option<Value>,
    deployment: Option<std::sync::Arc<crate::workload_client::DeploymentBinding>>,
    plan: Record,
    authorization: Option<(String, String)>,
    environment: Vec<(String, String)>,
    stdin: Option<File>,
    limits: Value,
    deadline: crate::launch_deadline::LaunchDeadline,
    kernel_cutoff_ms: Option<u64>,
}
impl Prepared {
    pub fn new_bound(plan: &Record, ctx: &SyntheticContext, stdin: &[u8],
        deployment: Option<std::sync::Arc<crate::workload_client::DeploymentBinding>>) -> Result<Self> {
        let p = plan.value();
        // Keep the plan's absolute bound through preflight, material hashing
        // and the later durable consumption; the wall limit has not begun.
        let deadline = crate::launch_deadline::LaunchDeadline::new(
            number(&p["bounds"]["lifetime"]["deadline_ms"]), number(&p["bounds"]["limits"]["wall_ms"]))?;
        if let Some(i) = &ctx.linux {
            i.bind(plan).map_err(err)?;
            i.preflight().map_err(err)?;
        }
        if let Some(i) = &ctx.macos {
            i.bind(plan).map_err(err)?;
            i.preflight().map_err(err)?;
        }
        let inv = &p["invocation"];
        let workload = ctx.value().get("workload").cloned();
        if let Some(context) = &workload {
            let binding = deployment.as_ref().ok_or("workload_deployment_required")?;
            need(binding.context() == context, "workload_context_binding")?;
            binding.require_admission()?;
            need(inv["commands"].as_array().is_some_and(|commands| commands.len() <= 16), "workload_command_bounds")?;
        } else { need(deployment.is_none(), "unexpected_workload_binding")?; }
        need(
            workload.is_some() || ctx.value()["run_as"] == format!("uid-{}", rustix::process::geteuid().as_raw()),
            "nonprivileged_only",
        )?;
        need(
            inv["environment"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| v["kind"] == "literal"),
            "unready",
        )?;
        crate::storage::check_root(Path::new(ctx.root()))?;
        let cwd = if let Some(w) = &workload {
            need(inv["cwd"]["path"] == w["target"]["workspace"]["path"]
                && inv["cwd"]["root_identity"] == raw_digest(format!("{}:{}", w["target"]["workspace"]["device"], w["target"]["workspace"]["inode"]).as_bytes())
                && p["identity"]["principal"] == w["target"]["principal"], "workload_cwd")?;
            let roots = w["target"]["control_roots"].as_array().ok_or("workload_roots")?;
            let authority = &ctx.value()["execution_store"];
            need(roots.contains(&json!(ctx.root())) && roots.contains(&json!(Path::new(ctx.root()).parent().ok_or("workload_control_root")?)) && roots.contains(&authority["root"]) && roots.contains(&authority["control"])
                && (["climax.execution-store/2", "climax.execution-store/3"].contains(&authority["policy"]["schema"].as_str().unwrap_or(""))), "workload_protected_roots")?;
            None
        } else {
        need(
            inv["cwd"]["path"] == ctx.root()
                && inv["cwd"]["root_identity"] == root_identity(Path::new(ctx.root()))?,
            "binding_mismatch",
        )?;
        let cwd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(ctx.root())
            .map_err(err)?;
        let cm = cwd.metadata().map_err(err)?;
        need(
            inv["cwd"]["root_identity"]
                == raw_digest(format!("{}:{}", cm.dev(), cm.ino()).as_bytes()),
            "binding_mismatch",
        )?;
            Some(cwd)
        };
        let mut commands = Vec::new();
        let mut executable_bytes = 0u64;
        let mut roles = std::collections::BTreeSet::new();
        for (index, c) in inv["commands"].as_array().unwrap().iter().enumerate() {
            let material_path;
            let path = if workload.is_some() {
                let authority = &ctx.value()["execution_store"];
                let b = crate::execution_store::binding(authority,c,&p["material_inputs"][index],index).map_err(err)?;
                material_path = Path::new(text(&authority["root"])).join("generations").join(text(&b["generation_id"])).join(text(&b["object_id"]));
                need(c["executable"] == material_path.to_str().ok_or("workload_material_path")?, "workload_material_path")?;
                material_path.as_path()
            } else { Path::new(text(&c["executable"])) };
            need(
                path.is_absolute()
                    && (workload.is_some() || path.starts_with(ctx.root()))
                    && fs::canonicalize(path).map_err(err)? == path,
                "unready",
            )?;
            let mut file = open_regular(path)?;
            let m = file.metadata().map_err(err)?;
            need(
                m.is_file()
                    && m.nlink() == 1
                    && m.uid() == rustix::process::geteuid().as_raw()
                    && m.mode() & 0o6000 == 0
                    && m.mode() & 0o111 != 0
                    && m.len() <= 67108864,
                "unready",
            )?;
            executable_bytes = executable_bytes
                .checked_add(m.len())
                .ok_or("bounds_exceeded")?;
            need(executable_bytes <= 67108864, "bounds_exceeded")?;
            let mut bytes = Vec::new();
            std::io::Read::by_ref(&mut file)
                .take(67108865)
                .read_to_end(&mut bytes)
                .map_err(err)?;
            need(
                bytes.len() as u64 == m.len() && c["executable_digest"] == raw_digest(&bytes),
                "binding_mismatch",
            )?;
            let authority = ctx
                .value()
                .get("execution_store")
                .ok_or("verity_authority_required")?;
            let executable = crate::execution_store::resolve(
                authority,
                c,
                &p["material_inputs"][index],
                index,
                &bytes,
            ).map_err(err)?;
            let mut script = None;
            let argv = match text(&c["kind"]) {
                "exec" => c["argv"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| text(s).to_owned())
                    .collect(),
                "shell" | "script" => {
                    let inserted = if c["kind"] == "shell" {
                        text(&c["command"]).to_owned()
                    } else {
                        need(
                            roles.insert(text(&c["script_handle_role"]).to_owned()),
                            "binding_mismatch",
                        )?;
                        let bytes = unhex(text(&c["content_hex"]))?;
                        need(
                            c["content_digest"] == raw_digest(&bytes),
                            "binding_mismatch",
                        )?;
                        let f = sealed(&bytes)?;
                        let path = format!("/proc/self/fd/{}", f.as_raw_fd());
                        script = Some(f);
                        path
                    };
                    c["argv_prefix"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|s| text(s).to_owned())
                        .chain(std::iter::once(inserted))
                        .chain(
                            c["argv_suffix"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|s| text(s).to_owned()),
                        )
                        .collect()
                }
                _ => return Err("unready".into()),
            };
            commands.push(NativeCommand {
                executable,
                argv,
                script,
            });
        }
        let input = if inv["stdin"]["kind"] == "none" {
            need(stdin.is_empty(), "binding_mismatch")?;
            None
        } else {
            need(
                roles.insert(text(&inv["stdin"]["handle_role"]).to_owned())
                    && number(&inv["stdin"]["size"]) == stdin.len() as u64
                    && inv["stdin"]["content_digest"] == raw_digest(stdin),
                "binding_mismatch",
            )?;
            Some(sealed(stdin)?)
        };
        let environment = inv["environment"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| (text(&v["name"]).to_owned(), text(&v["value"]).to_owned()))
            .collect();
        Ok(Self {
            commands,
            cwd,
            workload,
            deployment,
            plan: plan.clone(),
            authorization: None,
            environment,
            stdin: input,
            limits: p["bounds"]["limits"].clone(),
            deadline,
            kernel_cutoff_ms: None,
        })
    }
    pub fn authorize(&mut self, permit: &Record, consumption: &Record) -> Result<()> {
        if self.workload.is_some() {
            need(self.authorization.is_none(), "workload_already_authorized")?;
            self.authorization = Some((climax_contracts::canonical::hex(permit.original_bytes()), climax_contracts::canonical::hex(consumption.original_bytes())));
        }
        Ok(())
    }
    pub fn len(&self) -> usize {
        self.commands.len()
    }
    pub fn execution_deadline(&self) -> Instant { self.deadline.running_until() }
    pub fn spawn(&mut self, index: usize, fail_setup: bool) -> LaunchResult<Running> {
        self.deadline.check().map_err(LaunchFailure::at("native_deadline"))
            .map_err(LaunchFailure::before_birth)?;
        let c = self.commands.get(index).ok_or_else(|| LaunchFailure::fixed("native_prepare", "invalid_transition"))?;
        let mut helper = None;
        let mut child = if let Some(workload) = &self.workload {
            let (permit, consumption) = self.authorization.as_ref().ok_or_else(|| LaunchFailure::fixed("native_prepare", "authorization_required"))?;
            // Observe the kernel clock before measuring the residual Instant.
            // Flooring both values can shorten the window but cannot extend it.
            let now = climax_helper::workload::monotonic_ms().map_err(LaunchFailure::io_at("native_deadline"))?;
            let residual = self.deadline.running_until().saturating_duration_since(Instant::now()).as_millis();
            let end = u64::try_from(residual).ok().filter(|ms| *ms > 0).and_then(|ms| now.checked_add(ms))
                .ok_or_else(|| LaunchFailure::fixed("native_deadline", "authority_denied").before_birth())?;
            // Keep the first published cutoff across a sequence, including rounding.
            // A later wall observation is allowed only to shorten it.
            let end = self.kernel_cutoff_ms.map_or(end, |previous| previous.min(end));
            self.kernel_cutoff_ms = Some(end);
            let boot = climax_helper::workload::boot_id().map_err(LaunchFailure::io_at("native_deadline"))?;
            let request = json!({"schema":"climax.workload-launch/3","boot_id":boot,"monotonic_end_ms":end,"context":workload,"deployment":self.deployment.as_ref().ok_or_else(|| LaunchFailure::fixed("native_prepare", "deployment_changed"))?.value(),"plan_hex":climax_contracts::canonical::hex(self.plan.original_bytes()),"permit_hex":permit,"consumption_hex":consumption,"command_index":index,"execution":c.executable.evidence});
            self.deadline.check().map_err(LaunchFailure::at("native_deadline"))
            .map_err(LaunchFailure::before_birth)?;
            let (child, control, evidence) = crate::workload_client::spawn(self.deployment.as_ref().ok_or_else(|| LaunchFailure::fixed("native_prepare", "deployment_changed"))?, &request, &c.executable.executable)?;
            helper = Some((control,evidence));
            child
        } else {
        let mut command = Command::new(format!(
            "/proc/self/fd/{}",
            c.executable.executable.as_raw_fd()
        ));
        command.as_std_mut().arg0(&c.argv[0]);
        command.args(&c.argv[1..]);
        command
            .current_dir(format!("/proc/self/fd/{}", self.cwd.as_ref().ok_or_else(|| LaunchFailure::fixed("native_prepare", "binding_mismatch"))?.as_raw_fd()))
            .env_clear()
            .envs(self.environment.iter().map(|(k, v)| (k, v)));
        if let Some(input) = &mut self.stdin {
            input.seek(SeekFrom::Start(0)).map_err(LaunchFailure::io_at("native_prepare"))?;
            command.stdin(Stdio::from(input.try_clone().map_err(LaunchFailure::io_at("native_prepare"))?));
        } else {
            command.stdin(Stdio::null());
        }
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        configure_child(
            &mut command,
            &self.limits,
            c.script.as_ref().map(AsRawFd::as_raw_fd),
            c.executable.executable.as_raw_fd(),
            &c.argv,
            &self.environment,
        ).map_err(LaunchFailure::at("native_prepare"))?;
        // Journal and command construction may have consumed the remaining
        // plan lifetime. A spent permit never authorizes a late physical birth.
        // This parent-side check is not atomic with fork/exec scheduling.
        self.deadline.check().map_err(LaunchFailure::at("native_deadline"))
            .map_err(LaunchFailure::before_birth)?;
        command.spawn().map_err(LaunchFailure::io_at("native_spawn"))?
        };
        let pid = Pid::from_raw(child.id().ok_or_else(|| LaunchFailure::fixed("native_post_spawn", "native_pid_missing"))? as i32)
            .ok_or_else(|| LaunchFailure::fixed("native_post_spawn", "native_pid_missing"))?;
        let setup = (|| -> LaunchResult<_> {
            need(!fail_setup, "synthetic_pidfd_failure").map_err(LaunchFailure::at("native_post_spawn"))?;
            let fd = rustix::process::pidfd_open(pid, PidfdFlags::empty())
                .map_err(|e| LaunchFailure::io_at("native_pidfd")(e.into()))?;
            let (ppid, ticks) = process_identity(pid.as_raw_nonzero().get() as u32)
                .map_err(LaunchFailure::at("native_identity"))?;
            need(ppid == std::process::id(), "native_parent_mismatch").map_err(LaunchFailure::at("native_identity"))?;
            let mut identity = json!({"pid":pid.as_raw_nonzero().get(),"start_ticks":ticks,
                "boot_id":fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(LaunchFailure::io_at("native_identity"))?.trim(),"supervisor_pid":std::process::id(),"execution":c.executable.evidence});
            if let Some((_, evidence)) = &helper { identity["workload"] = evidence.clone(); }
            Ok((fd, identity))
        })();
        let (fd, identity) = match setup {
            Ok(handles) => handles,
            Err(e) => {
                // Keep the leader unreaped while its group ID anchors cleanup, including
                // a failure before pidfd acquisition. This is still our direct Child.
                if helper.is_some() {
                    // Dropping the private control socket asks the root monitor
                    // to clean its exact children; never kill the monitor first.
                    drop(helper);
                    return Err(e);
                }
                let _ = rustix::process::kill_process_group(pid, Signal::KILL);
                let _ = child.start_kill();
                let deadline = Instant::now() + Duration::from_secs(3);
                while Instant::now() < deadline {
                    let clean = clean_adopted(pid, Signal::KILL).unwrap_or(false);
                    let exited = rustix::process::waitid(
                        WaitId::Pid(pid),
                        WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
                    )
                    .is_ok_and(|s| s.is_some());
                    if clean && exited {
                        let _ = child.try_wait();
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                return Err(e);
            }
        };
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let out = tokio::spawn(reader(
            child.stdout.take().ok_or_else(|| LaunchFailure::fixed("native_post_spawn", "native_pipe_missing"))?,
            0,
            tx.clone(),
        ));
        let stderr = tokio::spawn(reader(
            child.stderr.take().ok_or_else(|| LaunchFailure::fixed("native_post_spawn", "native_pipe_missing"))?,
            1,
            tx,
        ));
        Ok(Running {
            child,
            helper: helper.map(|(control,_)| control),
            pid,
            fd,
            identity,
            rx,
            readers: vec![out, stderr],
            stop: None,
            reaped: false,
            stop_handle: None,
        })
    }
}
/// The only unsafe boundary: pre_exec registration and async-signal-safe raw syscalls.
/// All C strings are allocated in the parent; the child uses fixed pointer arrays
/// and performs no allocation, locks, logging or unwinding. Explicit execveat avoids
/// execvp/ENOEXEC shell fallback and ambient PATH interpretation.
/// CLOEXEC closes all ambient descriptors at exec, preserving only the exact script role.
#[allow(unsafe_code)]
fn configure_child(
    command: &mut Command,
    limits: &Value,
    script: Option<i32>,
    executable: i32,
    argv: &[String],
    environment: &[(String, String)],
) -> Result<()> {
    need(
        !argv.is_empty() && argv.len() <= 256 && environment.len() <= 128,
        "bounds_exceeded",
    )?;
    let arguments = argv
        .iter()
        .map(|s| CString::new(s.as_str()).map_err(err))
        .collect::<Result<Vec<_>>>()?;
    let environment = environment
        .iter()
        .map(|(k, v)| CString::new(format!("{k}={v}")).map_err(err))
        .collect::<Result<Vec<_>>>()?;
    let parent = std::process::id() as i32;
    let resources = [
        (Resource::Cpu, number(&limits["cpu_ms"]).div_ceil(1000)),
        (Resource::As, number(&limits["memory_bytes"])),
        (Resource::Nofile, number(&limits["open_files"])),
        (Resource::Nproc, number(&limits["pids"])),
        (Resource::Fsize, number(&limits["disk_bytes"])),
        (Resource::Core, 0),
    ];
    // SAFETY: the closure only executes the syscall-only operations documented above.
    unsafe {
        command.pre_exec(move || {
            if libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as i32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(fd) = script
                && libc::fcntl(fd, libc::F_SETFD, 0) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
            }
            for (resource, value) in resources {
                rustix::process::setrlimit(
                    resource,
                    Rlimit {
                        current: Some(value),
                        maximum: Some(value),
                    },
                )
                .map_err(std::io::Error::from)?;
            }
            let mut arg_ptrs = [std::ptr::null(); 257];
            let mut env_ptrs = [std::ptr::null(); 129];
            for (i, s) in arguments.iter().enumerate() {
                arg_ptrs[i] = s.as_ptr();
            }
            for (i, s) in environment.iter().enumerate() {
                env_ptrs[i] = s.as_ptr();
            }
            libc::execveat(
                executable,
                c"".as_ptr(),
                arg_ptrs.as_ptr().cast(),
                env_ptrs.as_ptr().cast(),
                libc::AT_EMPTY_PATH,
            );
            Err(std::io::Error::last_os_error())
        });
    }
    Ok(())
}
pub struct StreamEvent {
    pub stream: usize,
    pub bytes: Vec<u8>,
    pub eof: bool,
    pub failed: bool,
}
async fn reader(mut r: impl AsyncRead + Unpin, stream: usize, tx: mpsc::Sender<StreamEvent>) {
    let mut buf = [0u8; CHUNK];
    let mut used = 0;
    // A short pipe read is not a durable event boundary. Full chunks and the
    // final partial chunk bound event count independently of OS fragmentation.
    // Bytes remain unacknowledged until the owner journals their StreamEvent.
    loop {
        let (eof, failed) = match r.read(&mut buf[used..]).await {
            Ok(0) => (true, false),
            Ok(n) => { used += n; (false, false) },
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => (true, true),
        };
        if used == CHUNK || eof {
            if tx.send(StreamEvent {stream, bytes:buf[..used].to_vec(), eof, failed}).await.is_err() {
                break;
            }
            used = 0;
        }
        if eof { break; }
    }
}
#[cfg(test)]
mod capture_tests {
    use super::*;
    use std::{pin::Pin, task::{Context, Poll}};
    use tokio::io::ReadBuf;
    struct Fragments { bytes: Vec<u8>, at: usize, fail: bool }
    impl AsyncRead for Fragments {
        fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, out: &mut ReadBuf<'_>)
            -> Poll<std::io::Result<()>> {
            if self.at == self.bytes.len() {
                return Poll::Ready(if self.fail { Err(std::io::Error::other("injected capture failure")) } else { Ok(()) });
            }
            out.put_slice(&self.bytes[self.at..self.at+1]);self.at+=1;Poll::Ready(Ok(()))
        }
    }
    #[tokio::test]
    async fn one_byte_fragments_preserve_both_full_streams_with_bounded_events() {
        let (tx,mut rx)=mpsc::channel(2);
        let bytes=(0..65536).map(|i|(i%251) as u8).collect::<Vec<_>>();
        let a=tokio::spawn(reader(Fragments{bytes:bytes.clone(),at:0,fail:false},0,tx.clone()));
        let b=tokio::spawn(reader(Fragments{bytes:bytes.clone(),at:0,fail:false},1,tx));
        let mut retained=[Vec::new(),Vec::new()];let mut counts=[0,0];let mut eof=[false,false];
        while let Some(event)=rx.recv().await {
            assert!(!eof[event.stream]);assert!(!event.failed);
            counts[event.stream]+=usize::from(!event.bytes.is_empty());
            retained[event.stream].extend(event.bytes);eof[event.stream]=event.eof;
        }
        a.await.unwrap();b.await.unwrap();
        assert_eq!(retained,[bytes.clone(),bytes]);assert_eq!(counts,[65536/CHUNK;2]);assert_eq!(eof,[true,true]);
    }
    #[tokio::test]
    async fn partial_capture_is_forwarded_before_eof_or_failure() {
        for failed in [false,true] {
            let (tx,mut rx)=mpsc::channel(1);
            let task=tokio::spawn(reader(Fragments{bytes:vec![42;CHUNK+7],at:0,fail:failed},0,tx));
            let full=rx.recv().await.unwrap();assert_eq!(full.bytes,vec![42;CHUNK]);assert!(!full.eof);
            let last=rx.recv().await.unwrap();assert_eq!(last.bytes,vec![42;7]);assert!(last.eof);assert_eq!(last.failed,failed);
            assert!(rx.recv().await.is_none());task.await.unwrap();
        }
    }
}

pub struct Running {
    child: Child,
    helper: Option<crate::workload_client::Control>,
    pid: Pid,
    fd: OwnedFd,
    pub identity: Value,
    pub rx: mpsc::Receiver<StreamEvent>,
    readers: Vec<JoinHandle<()>>,
    stop: Option<Instant>,
    reaped: bool,
    stop_handle: Option<std::sync::Arc<std::sync::Mutex<Option<StopTarget>>>>,
}
pub(super) enum StopTarget {
    Monitor(std::os::unix::net::UnixStream),
    // Successful leader signals while the bound child was live, by kind.
    Group(OwnedFd, Pid, [bool; 2]),
}
impl StopTarget {
    pub(super) fn signal(&mut self, force: bool) -> Result<()> {
        match self {
            Self::Monitor(stream) => stream.write_all(if force { b"K" } else { b"T" }).map_err(err),
            Self::Group(fd, pid, delivered) => {
                let signal = if force { Signal::KILL } else { Signal::TERM };
                // Signals to an unreaped zombie can succeed. Only a stop
                // preceding observed exit can establish cancellation.
                let live = child_status(fd)?.is_none();
                let leader = rustix::process::pidfd_send_signal(&*fd, signal);
                let group = rustix::process::kill_process_group(*pid, signal);
                delivered[usize::from(force)] |= live && leader.is_ok();
                for result in [leader, group] {
                    if let Err(error) = result && error != rustix::io::Errno::SRCH { return Err(err(error)); }
                }
                Ok(())
            }
        }
    }
}
fn child_status(fd: &OwnedFd) -> Result<Option<rustix::process::WaitIdStatus>> {
    rustix::process::waitid(WaitId::PidFd(fd.as_fd()),
        WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT).map_err(err)
}
pub(super) type StopHandle = std::sync::Weak<std::sync::Mutex<Option<StopTarget>>>;
impl Running {
    pub(super) fn independent_stop(&mut self) -> Result<StopHandle> {
        let target = match &self.helper {
            Some(helper) => StopTarget::Monitor(helper.stop_stream()?),
            None => StopTarget::Group(rustix::io::dup(&self.fd).map_err(err)?, self.pid, [false; 2]),
        };
        let handle = std::sync::Arc::new(std::sync::Mutex::new(Some(target)));
        let weak = std::sync::Arc::downgrade(&handle);
        self.stop_handle = Some(handle);
        Ok(weak)
    }
    fn disarm_stop(&mut self) {
        if let Some(handle) = self.stop_handle.take() {
            // Serialize with an in-flight group signal before the leader can be reaped.
            handle.lock().unwrap_or_else(|poison| poison.into_inner()).take();
        }
    }
    pub(super) fn interrupted(&self) -> Result<bool> {
        if let Some(helper)=&self.helper {
            return Ok(helper.poll()?.is_some_and(|v| v["exit"]=="signal"
                && (v["reason"]=="cancel" || v["reason"]=="deadline")));
        }
        let Some(handle)=&self.stop_handle else {return Ok(false)};
        let target=handle.lock().map_err(|_|"stop_fenced")?;
        let Some(StopTarget::Group(fd,_,sent))=target.as_ref() else {return Ok(false)};
        let signal=child_status(fd)?.and_then(|s| s.terminating_signal());
        Ok((sent[0] && signal==Some(Signal::TERM.as_raw()))
            || (sent[1] && signal==Some(Signal::KILL.as_raw())))
    }
    pub fn completion_evidence(&self) -> Result<Option<Value>> {
        self.helper.as_ref().map(|helper| helper.poll()).transpose().map(Option::flatten)
    }
    pub fn exit(&self) -> Result<Option<&'static str>> {
        if let Some(helper) = &self.helper {
            return helper.poll()?.map(|v| match text(&v["exit"]) { "zero" => Ok("zero"), "nonzero" => Ok("nonzero"), "signal" => Ok("signal"), _ => Err("workload_exit".into()) }).transpose();
        }
        let s = child_status(&self.fd)?;
        Ok(s.map(|s| {
            if s.exited() {
                if s.exit_status() == Some(0) {
                    "zero"
                } else {
                    "nonzero"
                }
            } else {
                "signal"
            }
        }))
    }
    pub fn exit_code(&self) -> Result<Option<i32>> {
        if let Some(helper) = &self.helper { return Ok(helper.poll()?.and_then(|v| v["exit_code"].as_i64().map(|n| n as i32))); }
        let status=child_status(&self.fd)?;
        Ok(status.and_then(|s|s.exit_status()))
    }
    pub fn residue_present(&self) -> Result<bool> {
        if let Some(helper) = &self.helper { return Ok(helper.poll()?.is_none()); }
        Ok(self.exit()?.is_none()
            || children()?
                .iter()
                .any(|p| *p != self.pid.as_raw_nonzero().get() as u32))
    }
    pub fn stop(&mut self) -> Result<()> {
        if self.stop.is_none() {
            self.signal(Signal::TERM)?;
            self.stop = Some(Instant::now());
        }
        Ok(())
    }
    fn signal(&self, s: Signal) -> Result<()> {
        if let Some(helper) = &self.helper { return helper.stop(); }
        if let Some(handle)=&self.stop_handle
            && let Some(target)=handle.lock().map_err(|_|"stop_fenced")?.as_mut() {
            return target.signal(s==Signal::KILL);
        }
        match rustix::process::pidfd_send_signal(&self.fd, s) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => {}
            Err(e) => return Err(err(e)),
        }
        // The leader remains an owned unreaped child: its process-group ID cannot be recycled.
        match rustix::process::kill_process_group(self.pid, s) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(e) => Err(err(e)),
        }
    }
    pub fn cleanup(&mut self) -> Result<bool> {
        if let Some(helper) = &self.helper { return Ok(helper.poll()?.is_some()); }
        if self.stop.is_none() {
            return Ok(false);
        }
        let signal = if self.stop.unwrap().elapsed() >= Duration::from_millis(100) {
            Signal::KILL
        } else {
            Signal::TERM
        };
        self.signal(signal)?;
        clean_adopted(self.pid, signal)
    }
    pub async fn emergency_cleanup(&mut self) -> Result<()> {
        if self.reaped {
            return Ok(());
        }
        self.stop()?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut eof = [false; 2];
        while Instant::now() < deadline {
            while let Ok(message) = self.rx.try_recv() {
                eof[message.stream] |= message.eof;
            }
            let clean = self.cleanup()?;
            if self.exit()?.is_some() && clean {
                // Reader EOF may already have been consumed by the normal loop.
                if eof == [true, true] || self.readers.iter().all(JoinHandle::is_finished) {
                    return self.finish().await;
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        Err("outcome_unknown".into())
    }
    pub async fn finish(&mut self) -> Result<()> {
        self.disarm_stop();
        let status = self.child.wait().await.map_err(err)?;
        if let Some(helper) = &self.helper { need(status.success() && helper.poll()?.is_some(), "workload_monitor_failed")?; }
        self.reaped = true;
        for task in self.readers.drain(..) {
            task.await.map_err(err)?;
        }
        Ok(())
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.disarm_stop();
        if !self.reaped && self.helper.is_none() {
            let _ = self.signal(Signal::KILL);
            let _ = self.child.start_kill();
        }
        for task in &self.readers {
            task.abort();
        }
    }
}
fn children() -> Result<Vec<u32>> {
    let raw = fs::read_to_string(format!("/proc/self/task/{}/children", std::process::id()))
        .map_err(err)?;
    raw.split_whitespace()
        .map(|p| p.parse().map_err(err))
        .collect()
}
pub fn process_identity(pid: u32) -> Result<(u32, u64)> {
    let s = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(err)?;
    let fields: Vec<_> = s[s.rfind(')').ok_or("native_stat_invalid")? + 1..]
        .split_whitespace()
        .collect();
    need(fields.len() > 19, "native_stat_invalid")?;
    Ok((
        fields[1].parse().map_err(err)?,
        fields[19].parse().map_err(err)?,
    ))
}

fn clean_adopted(leader: Pid, signal: Signal) -> Result<bool> {
    let mut left = false;
    for raw in children()? {
        if raw == leader.as_raw_nonzero().get() as u32 {
            continue;
        }
        let Some(pid) = Pid::from_raw(raw as i32) else {
            return Err("native_identity_invalid".into());
        };
        let fd = match rustix::process::pidfd_open(pid, PidfdFlags::empty()) {
            Ok(f) => f,
            Err(rustix::io::Errno::SRCH) => continue,
            Err(e) => return Err(err(e)),
        };
        // Only direct children of this dedicated supervisor are eligible. Adopted
        // descendants are held unreaped; never signal a persisted numeric PID.
        let (ppid, _) = match process_identity(raw) {
            Ok(p) => p,
            Err(_) => {
                left = true;
                continue;
            }
        };
        need(ppid == std::process::id(), "native_parent_mismatch")?;
        match rustix::process::waitid(
            WaitId::PidFd(fd.as_fd()),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
        ) {
            Ok(Some(_)) => {}
            Ok(None) => {
                left = true;
                match rustix::process::pidfd_send_signal(&fd, signal) {
                    Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                    Err(e) => return Err(err(e)),
                }
            }
            Err(e) => return Err(err(e)),
        }
    }
    Ok(!left
        && children()?
            .iter()
            .all(|p| *p == leader.as_raw_nonzero().get() as u32))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pinned_regular_read_survives_fifo_path_substitution() {
        let root = std::path::PathBuf::from(
            std::env::var_os("CLIMAX_TEST_ROOT").expect("task-owned scratch required"),
        );
        assert!(root.is_absolute());
        let root = root.join(format!(
            "m05-pinned-read-{}-{}",
            std::process::id(),
            now_ms().unwrap()
        ));
        fs::create_dir_all(&root).unwrap();
        let original = root.join("input");
        fs::write(&original, b"pinned task-owned bytes").unwrap();
        let pin = pin_regular(&original).unwrap();
        fs::rename(&original, root.join("retained-inode")).unwrap();
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &original,
            rustix::fs::Mode::from_bits_truncate(0o600),
        )
        .unwrap();
        let mut bytes = Vec::new();
        read_pinned_regular(&pin)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, b"pinned task-owned bytes");
        assert!(open_regular(&original).is_err());
    }
}
