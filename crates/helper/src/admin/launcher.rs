//! Fixed privileged launch boundary. Only a durable helper-owned admission token
//! can reach exec. Full host root is an explicit trusted-host choice, not a sandbox.
use super::{AdmittedLaunch, Completion, Exit, Owner, Stream};
use crate::{Result, need};
use climax_contracts::canonical::{canonical, raw_digest, unhex};
use rustix::{fd::{AsFd, OwnedFd}, process::{Pid, PidfdFlags, Signal, WaitId, WaitIdOptions}};
use serde_json::{Value, json};
use std::{collections::BTreeSet, ffi::CString, fs::{self, File}, io::{Read, Write},
    os::{fd::{AsRawFd, FromRawFd, RawFd}, unix::{fs::{FileExt, MetadataExt}, net::UnixStream, process::CommandExt}},
    path::Path, process::{Command, Stdio}, time::{Duration, Instant}};

pub const POLICY: &str = "/etc/climax/admin-launcher.json";
pub const LAUNCHER: &str = "/usr/libexec/climax/climax-admin-launcher";
const MAX: usize = 1_048_576;
#[path="completion_inspection.rs"]
mod completion_inspection;

/// Inherit only the reviewed fixed launcher's explicit descriptor roles. The
/// close-on-exec changes occur in the child after fork, never in the multithreaded
/// broker. This is transport setup, not a privilege or authorization decision.
#[allow(unsafe_code)]
pub fn inherit_broker_fds(command: &mut Command, fds: Vec<RawFd>) -> Result<()> {
    need(command.get_program() == Path::new(LAUNCHER).as_os_str(), "admin_launcher_path")?;
    need((3..=147).contains(&fds.len()) && fds.iter().all(|fd| *fd >= 3)
        && fds.iter().copied().collect::<BTreeSet<_>>().len() == fds.len(), "admin_fd_alias")?;
    let args = command.get_args().map(|arg| arg.to_str().and_then(|s| s.parse::<RawFd>().ok()))
        .collect::<Vec<_>>();
    need(args == fds.iter().copied().map(Some).collect::<Vec<_>>(), "admin_fd_arguments")?;
    // SAFETY: the child closure allocates nothing and calls only fixed syscalls;
    // the caller retains all supplied descriptor owners through Command::spawn.
    unsafe { command.pre_exec(move || {
        if libc::close_range(3,u32::MAX,libc::CLOSE_RANGE_CLOEXEC as i32) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        for fd in &fds {
            if libc::fcntl(*fd,libc::F_SETFD,0) != 0 { return Err(std::io::Error::last_os_error()); }
        }
        Ok(())
    }); }
    Ok(())
}

pub(super) fn read_file(file: &File, limit: usize) -> Result<Vec<u8>> {
    let size = usize::try_from(file.metadata()?.len())?;
    need(size <= limit, "admin_file_bounds")?;
    let mut out = vec![0; size];
    file.read_exact_at(&mut out, 0)?;
    Ok(out)
}
fn millis() -> Result<u64> {
    Ok(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_millis().try_into()?)
}
fn frame(stream: &mut UnixStream, value: &Value) -> Result<()> {
    let raw = canonical(value)?;
    need(raw.len() <= MAX, "admin_frame_bounds")?;
    stream.write_all(&(raw.len() as u32).to_be_bytes())?;
    stream.write_all(&raw)?;
    Ok(())
}
fn process(pid: u32) -> Result<(u32, u64)> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let fields: Vec<_> = raw
        .rsplit_once(')')
        .ok_or("admin_process")?
        .1
        .split_whitespace()
        .collect();
    need(fields.len() > 19, "admin_process")?;
    Ok((fields[1].parse()?, fields[19].parse()?))
}
fn children() -> Result<Vec<u32>> {
    fs::read_to_string(format!("/proc/self/task/{}/children", std::process::id()))?
        .split_whitespace()
        .map(|s| s.parse().map_err(Into::into))
        .collect()
}
fn signal(fd: &OwnedFd, group: Pid, sig: Signal) -> Result<()> {
    for r in [
        rustix::process::pidfd_send_signal(fd, sig),
        rustix::process::kill_process_group(group, sig),
    ] {
        match r {
            Ok(()) | Err(rustix::io::Errno::SRCH) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
fn adopted(leader: Pid, sig: Signal) -> Result<bool> {
    let mut clean = true;
    for raw in children()? {
        if raw == leader.as_raw_nonzero().get() as u32 {
            continue;
        }
        let pid = Pid::from_raw(i32::try_from(raw)?).ok_or("admin_process")?;
        let fd = match rustix::process::pidfd_open(pid, PidfdFlags::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::SRCH) => continue,
            Err(e) => return Err(e.into()),
        };
        let Ok((parent, _)) = process(raw) else {
            clean = false;
            continue;
        };
        need(parent == std::process::id(), "admin_parent")?;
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

struct CommandImage {
    image: File,
    argv: Vec<CString>,
    script: Option<File>,
}
/// Preflight is non-effecting. It owns all immutable executable and cwd handles;
/// a successful preflight is never itself permission to execute.
pub(crate) struct Prepared {
    plan_digest: String,
    target_digest: String,
    commands: Vec<CommandImage>,
    cwd: File,
    environment: Vec<CString>,
    capabilities: u64,
    _materials: MaterialPins,
    limits: Vec<(libc::__rlimit_resource_t, u64)>,
}
fn capability_mask(values: &Value) -> Result<u64> {
    let values = values.as_array().ok_or("admin_capabilities")?;
    let mut mask = 0u64;
    let mut previous = None;
    for value in values {
        let value = value.as_u64().ok_or("admin_capabilities")?;
        need(value < 64 && previous.is_none_or(|old| old < value), "admin_capabilities")?;
        mask |= 1u64 << value;
        previous = Some(value);
    }
    Ok(mask)
}
fn command_argv(command: &Value) -> Result<(Vec<CString>, Option<File>)> {
    let mut script = None;
    let values = if command["kind"] == "exec" {
        command["argv"].as_array().ok_or("admin_argv")?.iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or("admin_argv"))
            .collect::<std::result::Result<Vec<_>, _>>()?
    } else {
        let inserted = if command["kind"] == "shell" {
            command["command"].as_str().ok_or("admin_shell")?.to_owned()
        } else {
            need(command["kind"] == "script", "admin_command")?;
            let bytes = unhex(command["content_hex"].as_str().ok_or("admin_script")?)?;
            need(raw_digest(&bytes) == command["content_digest"], "admin_script_binding")?;
            let file = crate::protected::sealed(&bytes)?;
            let path = format!("/proc/self/fd/{}", file.as_raw_fd());
            script = Some(file);
            path
        };
        let strings = |key| -> Result<Vec<String>> {
            command[key].as_array().ok_or("admin_argv")?.iter()
                .map(|v| Ok(v.as_str().ok_or("admin_argv")?.to_owned())).collect()
        };
        strings("argv_prefix")?.into_iter().chain(std::iter::once(inserted))
            .chain(strings("argv_suffix")?).collect()
    };
    need(!values.is_empty() && values.len() <= 256, "admin_argv")?;
    Ok((values.into_iter().map(|s| CString::new(s).map_err(Into::into))
        .collect::<Result<_>>()?, script))
}
#[allow(unsafe_code)]
fn measure_image(file: &File, observation: &Value, command: &Value, material: &Value) -> Result<()> {
    use crate::workload::{current_material_mount, validate_stable_material_observation};
    use crate::workload::launcher::material_filesystem_uuid;
    validate_stable_material_observation(observation)?;
    let binding = &observation["binding"];
    need(material["digest"] == raw_digest(&canonical(binding)?)
        && binding["source_sha256"] == command["executable_digest"]
        && binding["role"] == if command["kind"] == "exec" { "executable" } else { "interpreter" },
        "admin_material_binding")?;
    let m = file.metadata()?;
    need(m.is_file() && m.nlink() == 1 && m.len() <= 67_108_864
        && m.len() == binding["source_size"].as_u64().ok_or("admin_material")?
        && json!({"device":m.dev(),"inode":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode()&0o7777})
            == observation["object"]
        && current_material_mount(file)? == observation["mount"]
        && raw_digest(&read_file(file,67_108_864)?) == binding["source_sha256"], "admin_material_changed")?;
    let mut flags = 0u64;
    let mut digest = [0u8;68];
    digest[2..4].copy_from_slice(&64u16.to_ne_bytes());
    // SAFETY: fixed Linux fs-verity UAPI commands and correctly sized objects.
    unsafe {
        need(libc::ioctl(file.as_raw_fd(),0x80086601 as libc::c_ulong,&mut flags)==0
            && flags&0x100000!=0,"admin_not_verity")?;
        need(libc::ioctl(file.as_raw_fd(),0xc0046686 as libc::c_ulong,digest.as_mut_ptr())==0,
            "admin_verity_measure")?;
    }
    need(digest[..4]==[1,0,32,0]
        && climax_contracts::canonical::hex(&digest[4..36])==binding["verity_digest"]
        && material_filesystem_uuid(file)?==binding["filesystem_uuid"]
        && rustix::fs::fstatvfs(file)?.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY),
        "admin_verity_binding")
}
impl Prepared {
    pub(crate) fn new(plan: &Value, target: &Value, images: Vec<File>, observations: &Value, policy: &Value) -> Result<Self> {
        need(plan["bounds"]["native_privilege"] == "host_root"
            && plan["bounds"]["trust"] == "trusted_host"
            && plan["bounds"]["scope"]["kind"] == "host"
            && plan["identity"]["workspace"].is_null()
            && target["uid"] == 0 && target["gid"] == 0 && target["groups"] == json!([])
            && plan["invocation"]["stdin"]["kind"] == "none"
            && plan["invocation"]["ambient_environment"] == false,
            "admin_profile")?;
        let commands = plan["invocation"]["commands"].as_array().ok_or("admin_commands")?;
        let observations = observations.as_array().ok_or("admin_observations")?;
        let materials = plan["material_inputs"].as_array().ok_or("admin_materials")?;
        need(!commands.is_empty() && commands.len() <= 16 && commands.len() == images.len()
            && commands.len() == observations.len() && commands.len() == materials.len(), "admin_image_count")?;
        let custody = MaterialPins::open(policy)?;
        let mut prepared = Vec::new();
        for (index, image) in images.into_iter().enumerate() {
            need(materials[index]["ref"] == format!("climax.execution-binding/2/{index}"), "admin_material_index")?;
            let expected=installed_binding(policy,&commands[index],&materials[index],index)?;
            need(observations[index]["binding"]==expected
                && observations[index]["generation"]==custody.generation_identity
                && observations[index]["mount"]==custody.mount,"admin_installed_material")?;
            measure_image(&image,&observations[index],&commands[index],&materials[index])?;
            let (argv,script) = command_argv(&commands[index])?;
            prepared.push(CommandImage {image,argv,script});
        }
        need(plan["invocation"]["cwd"] == target["cwd"], "admin_cwd_binding")?;
        let path = target["cwd"]["path"].as_str().ok_or("admin_cwd")?;
        let cwd = crate::workload::protected_path(Path::new(path),0,true,true)?;
        let meta = cwd.metadata()?;
        need(meta.gid()==0 && meta.mode()&0o7777==0o700
            && raw_digest(format!("{}:{}",meta.dev(),meta.ino()).as_bytes()) == target["cwd"]["root_identity"],
            "admin_cwd_changed")?;
        let rows = plan["invocation"]["environment"].as_array().ok_or("admin_environment")?;
        need(rows.len() <= 128,"admin_environment")?;
        let environment = rows.iter().map(|row| -> Result<CString> {
            need(row["kind"]=="literal","admin_secret_unavailable")?;
            Ok(CString::new(format!("{}={}",row["name"].as_str().ok_or("admin_environment")?,
                row["value"].as_str().ok_or("admin_environment")?))?)
        }).collect::<Result<_>>()?;
        let l=&plan["bounds"]["limits"];
        let mut limits=Vec::new();
        for (resource,key) in [(libc::RLIMIT_CPU,"cpu_ms"),(libc::RLIMIT_AS,"memory_bytes"),
            (libc::RLIMIT_NOFILE,"open_files"),(libc::RLIMIT_NPROC,"pids"),(libc::RLIMIT_FSIZE,"disk_bytes")] {
            let amount=l[key].as_u64().ok_or("admin_limits")?;
            need(amount>0,"admin_limits")?;
            limits.push((resource,if key=="cpu_ms"{amount.div_ceil(1000)}else{amount}));
        }
        limits.push((libc::RLIMIT_CORE,0));
        Ok(Self {plan_digest:raw_digest(&canonical(plan)?),target_digest:raw_digest(&canonical(target)?),
            commands:prepared,cwd,environment,capabilities:capability_mask(&target["capabilities"])?,_materials:custody,limits})
    }
}

#[repr(C)]
struct CapHeader { version:u32, pid:i32 }
#[repr(C)]
#[derive(Clone,Copy,Default,PartialEq,Eq)]
struct CapData { effective:u32, permitted:u32, inheritable:u32 }
/// All argv/environment allocation and descriptor resolution precede fork.
#[allow(unsafe_code)]
fn configure(command:&mut Command, image:CommandImage, cwd:File, environment:Vec<CString>,
    capabilities:u64, limits:Vec<(libc::__rlimit_resource_t,u64)>) -> Result<()> {
    let parent=std::process::id() as i32;
    unsafe {
        command.pre_exec(move || {
            let check=|ok|if ok {Ok(())}else{Err(std::io::Error::last_os_error())};
            check(libc::close_range(3,u32::MAX,libc::CLOSE_RANGE_CLOEXEC as i32)==0)?;
            check(libc::fchdir(cwd.as_raw_fd())==0)?;
            for &(resource,amount) in &limits {
                let limit=libc::rlimit{rlim_cur:amount,rlim_max:amount};
                check(libc::setrlimit(resource,&limit)==0)?;
            }
            check(libc::prctl(libc::PR_CAP_AMBIENT,libc::PR_CAP_AMBIENT_CLEAR_ALL,0,0,0)==0)?;
            for bit in 0..64 {
                let current=libc::prctl(libc::PR_CAPBSET_READ,bit,0,0,0);
                if capabilities&(1u64<<bit)!=0 {
                    if current!=1 {return Err(std::io::Error::from_raw_os_error(libc::EPERM));}
                } else if current==1 {
                    check(libc::prctl(libc::PR_CAPBSET_DROP,bit,0,0,0)==0)?;
                } else if current<0 && *libc::__errno_location()!=libc::EINVAL {
                    return Err(std::io::Error::last_os_error());
                }
            }
            check(libc::setgroups(0,std::ptr::null())==0)?;
            check(libc::setresgid(0,0,0)==0 && libc::setresuid(0,0,0)==0)?;
            // Disable UID-zero magic and later capability raising. These bits are
            // locked, and the exact installed mask—not caller/ambient privileges—
            // is made effective/permitted. This is still a full-root trust profile.
            check(libc::prctl(libc::PR_SET_SECUREBITS,1|2|4|8,0,0,0)==0)?;
            let header=CapHeader{version:0x2008_0522,pid:0};
            let wanted=[CapData{effective:capabilities as u32,permitted:capabilities as u32,inheritable:capabilities as u32},
                CapData{effective:(capabilities>>32) as u32,permitted:(capabilities>>32) as u32,inheritable:(capabilities>>32) as u32}];
            // Retain CAP_SETPCAP only for the final locked securebits setup;
            // it is removed before exec unless explicitly present in the target.
            let mut setup=wanted;
            setup[0].effective|=1u32<<8;
            setup[0].permitted|=1u32<<8;
            check(libc::syscall(libc::SYS_capset,&header,setup.as_ptr())==0)?;
            // Only the installed explicit mask survives exec. Never inherit an
            // ambient set from the launcher process or rely on UID-zero rules.
            for bit in 0..64 {
                if capabilities&(1u64<<bit)!=0 {
                    check(libc::prctl(libc::PR_CAP_AMBIENT,libc::PR_CAP_AMBIENT_RAISE,bit,0,0)==0)?;
                }
            }
            check(libc::prctl(libc::PR_SET_SECUREBITS,1|2|4|8|64|128,0,0,0)==0)?;
            check(libc::syscall(libc::SYS_capset,&header,wanted.as_ptr())==0)?;
            let mut actual=[CapData::default();2];
            check(libc::syscall(libc::SYS_capget,&header,actual.as_mut_ptr())==0)?;
            if actual!=wanted {return Err(std::io::Error::from_raw_os_error(libc::EPERM));}
            let (mut r,mut e,mut s)=(0,0,0);
            check(libc::getresuid(&mut r,&mut e,&mut s)==0)?;
            if [r,e,s]!=[0;3] {return Err(std::io::Error::from_raw_os_error(libc::EPERM));}
            check(libc::getresgid(&mut r,&mut e,&mut s)==0)?;
            if [r,e,s]!=[0;3] || libc::getgroups(0,std::ptr::null_mut())!=0 {return Err(std::io::Error::from_raw_os_error(libc::EPERM));}
            check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS,1,0,0,0)==0
                && libc::prctl(libc::PR_SET_PDEATHSIG,libc::SIGKILL,0,0,0)==0)?;
            if libc::getppid()!=parent {return Err(std::io::Error::from_raw_os_error(libc::ECHILD));}
            if let Some(script)=&image.script {check(libc::fcntl(script.as_raw_fd(),libc::F_SETFD,0)==0)?;}
            let mut argv=[std::ptr::null();257];
            let mut env=[std::ptr::null();129];
            for (i,v) in image.argv.iter().enumerate(){argv[i]=v.as_ptr();}
            for (i,v) in environment.iter().enumerate(){env[i]=v.as_ptr();}
            libc::execveat(image.image.as_raw_fd(),c"".as_ptr(),argv.as_ptr().cast(),env.as_ptr().cast(),libc::AT_EMPTY_PATH);
            Err(std::io::Error::last_os_error())
        });
    }
    Ok(())
}

fn nonblocking(fd: &impl rustix::fd::AsFd) -> Result<()> {
    let flags=rustix::fs::fcntl_getfl(fd)?;
    rustix::fs::fcntl_setfl(fd,flags|rustix::fs::OFlags::NONBLOCK)?;
    Ok(())
}
// One bounded buffer per command/stream. Only full chunks or the final partial
// chunk reach the native journal; WouldBlock is not a durable event boundary.
#[derive(Default)]
struct Capture { bytes: Vec<u8> }
impl Capture {
    const CHUNK: usize = 8192;
    fn flush(&mut self, emit: &mut impl FnMut(&[u8])->Result<()>) -> Result<()> {
        if !self.bytes.is_empty() { emit(&self.bytes)?;self.bytes.clear(); }
        Ok(())
    }
    fn drain(&mut self, reader:&mut impl Read, mut emit:impl FnMut(&[u8])->Result<()>) -> Result<bool> {
        let mut bytes=[0u8;Self::CHUNK];
        // Bounded reads retain cancellation/deadline fairness even for one-byte
        // fragments. Pending bytes are never exposed as durable output.
        for _ in 0..8 {
            match reader.read(&mut bytes[..Self::CHUNK-self.bytes.len()]) {
                Ok(0)=>{self.flush(&mut emit)?;return Ok(true);},
                Ok(n)=>{
                    self.bytes.extend_from_slice(&bytes[..n]);
                    if self.bytes.len()==Self::CHUNK {self.flush(&mut emit)?;}
                },
                Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>break,
                Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
                Err(e)=>{self.flush(&mut emit)?;return Err(e.into());},
            }
        }
        Ok(false)
    }
}
#[cfg(test)]
mod capture_tests {
    use super::*;
    struct Fragments { remaining:usize, block:bool, fail:bool }
    impl Read for Fragments {
        fn read(&mut self, out:&mut [u8])->std::io::Result<usize> {
            if self.block {self.block=false;return Err(std::io::ErrorKind::WouldBlock.into());}
            if self.remaining==0 {return if self.fail {Err(std::io::Error::other("injected"))} else {Ok(0)};}
            self.remaining-=1;self.block=true;out[0]=(self.remaining%251) as u8;Ok(1)
        }
    }
    #[test]
    fn one_byte_nonblocking_output_has_a_finite_event_bound() {
        for fail in [false,true] {
            let mut reader=Fragments{remaining:65536+7,block:false,fail};
            let mut capture=Capture::default();let mut chunks=Vec::new();
            loop {
                let result=capture.drain(&mut reader,|bytes|{chunks.push(bytes.to_vec());Ok(())});
                match result {Ok(false)=>{},Ok(true)=>{assert!(!fail);break;},Err(_)=>{assert!(fail);break;}}
            }
            assert_eq!(chunks.len(),9);
            assert_eq!(chunks.concat(),(0..65536+7).rev().map(|i|(i%251) as u8).collect::<Vec<_>>());
            assert!(capture.bytes.is_empty());
        }
    }
    #[test]
    fn failed_flush_retains_exact_pending_bytes() {
        let mut capture=Capture{bytes:vec![1,2,3]};
        assert!(capture.flush(&mut |_|Err("injected EIO".into())).is_err());
        assert_eq!(capture.bytes,vec![1,2,3]);
    }
}

fn send_evidence(control:&mut UnixStream, envelope:&Value, owner:&Owner, token:&AdmittedLaunch, stage:&str) -> Result<()> {
    let plan=token.plan();
    let evidence=owner.evidence(&plan["owner"],token.request().value()["attempt_id"].as_str().ok_or("admin_attempt")?,
        token.request().value()["plan_digest"].as_str().ok_or("admin_plan")?)?;
    frame(control,&json!({"schema":"climax.admin-result/1","action":envelope["action"],
        "request_id":envelope["request_id"],"stage":stage,"evidence":evidence.value()}))
}
/// The argument cannot be constructed/deserialized by a caller: the helper owner
/// creates it only after its durable consumption transaction. There is no generic
/// root command entry or callable fallback executor.
pub(crate) fn execute(token:AdmittedLaunch, prepared:Prepared, owner:&mut Owner,
    control:&mut UnixStream, envelope:&Value) -> Result<()> {
    need(raw_digest(&canonical(token.plan())?)==prepared.plan_digest
        && raw_digest(&canonical(token.target())?)==prepared.target_digest,"admin_prepared_changed")?;
    let wall=token.plan()["bounds"]["limits"]["wall_ms"].as_u64().ok_or("admin_deadline")?;
    let lifetime=token.plan()["bounds"]["lifetime"]["deadline_ms"].as_u64().ok_or("admin_deadline")?;
    let deadline=Instant::now()+Duration::from_millis(wall.min(lifetime.saturating_sub(millis()?)));
    need(Instant::now()<deadline,"admin_expired")?;
    control.set_write_timeout(Some(Duration::from_secs(1)))?;
    send_evidence(control,envelope,owner,&token,"admitted")?;
    control.set_nonblocking(true)?;
    let mut connected=true;
    let mut cancelled=false;
    let mut complete_cleanup=true;
    let mut all_eof=true;
    let total=prepared.commands.len();
    let mut started=false;
    let mut executed=0usize;
    let mut first_failure=None;
    let continue_sequence=token.plan()["invocation"]["sequence"]=="continue";
    for (index,image) in prepared.commands.into_iter().enumerate() {
        if Instant::now()>=deadline {complete_cleanup=false;break;}
        let mut command=Command::new(format!("/proc/self/fd/{}",image.image.as_raw_fd()));
        command.env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
        configure(&mut command,image,prepared.cwd.try_clone()?,prepared.environment.clone(),prepared.capabilities,prepared.limits.clone())?;
        let child=command.spawn()?;
        let pid=Pid::from_raw(i32::try_from(child.id())?).ok_or("admin_child")?;
        let mut tree=Tree{child,pid,reaped:false};
        let pidfd=rustix::process::pidfd_open(pid,PidfdFlags::empty())?;
        let (parent,_ticks)=process(tree.child.id())?;
        need(parent==std::process::id(),"admin_child_parent")?;
        if !started {owner.started(&token)?;started=true;}
        control.set_nonblocking(false)?;
        connected &= send_evidence(control,envelope,owner,&token,"running").is_ok();
        control.set_nonblocking(true)?;
        let mut stdout=tree.child.stdout.take().ok_or("admin_stdout")?;
        let mut stderr=tree.child.stderr.take().ok_or("admin_stderr")?;
        nonblocking(&stdout)?;nonblocking(&stderr)?;
        let (mut out_eof,mut err_eof)=(false,false);
        let (mut out_capture,mut err_capture)=(Capture::default(),Capture::default());
        let mut stopping=None;
        let mut killed=false;
        let command_exit=loop {
            if !out_eof {out_eof=out_capture.drain(&mut stdout,|bytes|owner.output(&token,Stream::Stdout,bytes))?;}
            if !err_eof {err_eof=err_capture.drain(&mut stderr,|bytes|owner.output(&token,Stream::Stderr,bytes))?;}
            let status=rustix::process::waitid(WaitId::PidFd(pidfd.as_fd()),
                WaitIdOptions::EXITED|WaitIdOptions::NOHANG|WaitIdOptions::NOWAIT)?;
            let mut bytes=[0u8;32];
            match control.read(&mut bytes) {
                Ok(0)=>{connected=false;cancelled=true;stopping.get_or_insert(Instant::now());},
                Ok(n)=>{
                    need(bytes[..n].iter().all(|b|[b'S',b'C',b'T',b'K'].contains(b)),"admin_control_message")?;
                    if bytes[..n].iter().any(|b|*b==b'T'||*b==b'K') {
                        owner.cancel(&token.plan()["owner"],token.request().value()["attempt_id"].as_str().ok_or("admin_attempt")?,
                            token.request().value()["plan_digest"].as_str().ok_or("admin_plan")?)?;
                        cancelled=true;killed|=bytes[..n].contains(&b'K');stopping.get_or_insert(Instant::now());
                    }
                    control.set_nonblocking(false)?;
                    connected &= send_evidence(control,envelope,owner,&token,"snapshot").is_ok();
                    control.set_nonblocking(true)?;
                },
                Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>{},
                Err(_)=>{connected=false;cancelled=true;stopping.get_or_insert(Instant::now());},
            }
            if !connected {stopping.get_or_insert(Instant::now());}
            if status.is_some() || Instant::now()>=deadline {stopping.get_or_insert(Instant::now());}
            if let Some(since)=stopping {
                let signal_kind=if killed||since.elapsed()>=Duration::from_millis(100){Signal::KILL}else{Signal::TERM};
                signal(&pidfd,pid,signal_kind)?;
                let clean=adopted(pid,signal_kind)?;
                if let Some(status)=status && clean && out_eof && err_eof {
                    let final_code=status.exit_status();
                    let final_exit=if status.exited(){if final_code==Some(0){Exit::Zero}else{Exit::Nonzero}}else{Exit::Signal};
                    owner.command_exit(&token,index,final_exit,final_code)?;
                    executed+=1;
                    if !matches!(final_exit,Exit::Zero)&&first_failure.is_none(){first_failure=Some((final_exit,final_code));}
                    tree.child.wait()?;tree.reaped=true;
                    break final_exit;
                }
                if since.elapsed()>=Duration::from_secs(3) {
                    complete_cleanup=false;all_eof&=out_eof&&err_eof;
                    break Exit::Unknown;
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        // A bounded cleanup timeout is still unknown EOF. Retain the bytes we
        // did capture before publishing that uncertainty; do not invent EOF.
        out_capture.flush(&mut |bytes|owner.output(&token,Stream::Stdout,bytes))?;
        err_capture.flush(&mut |bytes|owner.output(&token,Stream::Stderr,bytes))?;
        if !complete_cleanup || cancelled || (!matches!(command_exit,Exit::Zero)&&!continue_sequence) {break;}
        if index+1<total && Instant::now()>=deadline {break;}
    }
    let (final_exit,final_code)=if complete_cleanup && (executed==total || (!continue_sequence&&first_failure.is_some())) {
        first_failure.unwrap_or((Exit::Zero,Some(0)))
    }else{(Exit::Unknown,None)};
    owner.complete(&token,Completion{exit:final_exit,exit_code:final_code,cleanup:complete_cleanup,
        residue:!complete_cleanup,stdout_eof:all_eof&&started,stderr_eof:all_eof&&started,cancelled})?;
    if connected {
        control.set_nonblocking(false)?;
        let _=send_evidence(control,envelope,owner,&token,"complete");
    }
    Ok(())
}

pub(super) fn path(value:&Value) -> Result<&Path> {
    use std::path::Component;
    let raw=value.as_str().ok_or("admin_path")?;
    let path=Path::new(raw);
    need(path.is_absolute() && !raw.contains('\0')
        && path.components().all(|c|matches!(c,Component::RootDir|Component::Normal(_)))
        && path.components().collect::<std::path::PathBuf>().as_os_str()==path.as_os_str(),"admin_path")?;
    Ok(path)
}
/// Shape checking is not installed custody or authority; callers still require
/// the fixed root-owned policy and independently measured current code/OS peer.
pub fn validate_policy(value:&Value) -> Result<()> {
    super::keys(value,&["schema","enabled","installation","broker_peer","launcher_sha256",
        "state_root","floor_path","journal_key_path","activation","release","executables","execution_store","host_runtime"])?;
    need(["climax.admin-launcher-policy/1","climax.admin-launcher-policy/2"].iter().any(|s|value["schema"]==*s) && value["enabled"].is_boolean(),"admin_policy")?;
    let installation=super::Installation::decode(&canonical(&value["installation"])?)?;
    need(value["enabled"]==installation.value()["enabled"],"admin_policy_enabled")?;
    let peer=&value["broker_peer"];
    super::keys(peer,&["uid","gid","image_sha256"])?;
    for key in ["uid","gid"] {need(peer[key].as_u64().is_some_and(|n|n>0&&n<=u32::MAX as u64),"admin_broker_identity")?;}
    for digest in [&peer["image_sha256"],&value["launcher_sha256"]] {
        climax_contracts::schema::validate(digest,"digest")?;
    }
    for key in ["state_root","floor_path","journal_key_path"] {path(&value[key])?;}
    super::keys(&value["activation"],&["path","sha256","uid"])?;
    path(&value["activation"]["path"])?;
    need(value["activation"]["uid"]==0||value["activation"]["uid"]==peer["uid"],"admin_activation_owner")?;
    climax_contracts::schema::validate(&value["activation"]["sha256"],"digest")?;
    super::keys(&value["release"],&["manifest_path","sha256"])?;
    path(&value["release"]["manifest_path"])?;
    climax_contracts::schema::validate(&value["release"]["sha256"],"digest")?;
    let executables=value["executables"].as_array().ok_or("admin_executables")?;
    need(!executables.is_empty()&&executables.len()<=32,"admin_executables")?;
    let mut seen=BTreeSet::new();
    for executable in executables {
        super::keys(executable,&["path","sha256","material"])?;
        path(&executable["path"])?;
        need(seen.insert(executable["path"].as_str().unwrap()),"admin_executable_alias")?;
        climax_contracts::schema::validate(&executable["sha256"],"digest")?;
        super::keys(&executable["material"],&["ref","digest"])?;
        climax_contracts::schema::validate(&executable["material"]["digest"],"digest")?;
    }
    let runtime=value["host_runtime"].as_array().ok_or("admin_host_runtime")?;
    need(!runtime.is_empty()&&runtime.len()<=128,"admin_host_runtime")?;
    let mut runtime_paths=BTreeSet::new();
    for item in runtime {
        super::keys(item,&["path","sha256"])?;
        need(runtime_paths.insert(path(&item["path"])?),"admin_host_runtime_duplicate")?;
        climax_contracts::schema::validate(&item["sha256"],"digest")?;
    }
    // The shared material resolver validates its complete closed authority.
    // This metadata cannot authorize an image: measure_image checks the committed
    // descriptor and fs-verity binding independently before consumption.
    need(value["execution_store"].is_object(),"admin_execution_store")?;
    Ok(())
}
pub(super) struct Pins { policy:File, policy_raw:Vec<u8>, launcher:File, activation:File, release:File, _lease:File }
impl Pins {

    #[cfg(test)]
    pub(super) fn capacity_fixture_open()->Result<(Self,Value)> {
        // Storage-only fixture constructor, absent from production builds.
        // It cannot skip the source/path/activation checks of the native owner.
        let root=std::path::PathBuf::from(std::env::var_os("CLIMAX_ROOT_TEST_ROOT").ok_or("explicit_root_fixture")?);
        need(rustix::process::getuid().is_root() && rustix::process::geteuid().is_root()
            && root.parent()==Some(Path::new("/tmp"))
            && root.file_name().and_then(|v|v.to_str()).is_some_and(|v|v.starts_with("climax-migration-root-")),
            "explicit_root_fixture")?;
        for (view,relative) in [("/etc","etc"),("/mnt","mnt"),("/usr/libexec","libexec")] {
            let a=fs::metadata(view)?;let b=fs::metadata(root.join(relative))?;
            need((a.dev(),a.ino())==(b.dev(),b.ino()),"explicit_root_fixture")?;
        }
        let policy=crate::workload::protected_path(Path::new(POLICY),0,false,false)?;
        let policy_raw=read_file(&policy,MAX)?;
        let value=climax_contracts::canonical::committed(&policy_raw)?;validate_policy(&value)?;
        need(fs::read_link("/proc/self/exe")?==Path::new(LAUNCHER),"admin_launcher_path")?;
        let launcher=crate::workload::protected_path(Path::new(LAUNCHER),0,false,false)?;
        let executing=File::open("/proc/self/exe")?;
        need((launcher.metadata()?.dev(),launcher.metadata()?.ino())==
            (executing.metadata()?.dev(),executing.metadata()?.ino()),"admin_launcher_image")?;
        let activation=crate::workload::protected_path(path(&value["activation"]["path"])?,
            value["activation"]["uid"].as_u64().ok_or("admin_activation_owner")? as u32,false,false)?;
        let release=crate::workload::protected_path(path(&value["release"]["manifest_path"])?,0,false,false)?;
        let lease=activation_lease(&value,&activation)?;
        let pins=Self{policy,policy_raw,launcher,activation,release,_lease:lease};
        pins.check_storage(&value)?;Ok((pins,value))
    }
    /// Completion storage retains the exact deployment checks after the broker
    /// disconnects. New effects still use check() with the live original peer.
    pub(super) fn check_storage(&self,value:&Value)->Result<()> {self.check(value,&Value::Null)}
    pub(super) fn check_capacity(&self,value:&Value,dependencies:&Value)->Result<()> {
        self.check_storage(value)?;
        let raw=read_file(&self.activation,16_777_216)?;
        need(raw_digest(&raw)==value["activation"]["sha256"],"admin_deployment_changed")?;
        let activation:Value=serde_json::from_slice(&raw)?;
        let manifest:Value=serde_json::from_slice(&read_file(&self.release,16_777_216)?)?;
        need(crate::capacity::runtime_dependencies(&activation,&manifest,&value["release"]["sha256"])?==*dependencies,
            "capacity_admin_binding")?;
        crate::workload::committed_runtime_files(dependencies)?;
        for (domain,capability) in [("broker",crate::capacity::BROKER_CAPABILITY),
            ("broker",crate::capacity::OUTPUT_COLLECTION_CAPABILITY),("supervisor",crate::capacity::SUPERVISOR_CAPABILITY)] {
            need(activation["requirements"]["domains"][domain]["enabled_writes"].as_array()
                .is_some_and(|v|v.contains(&json!(capability))),"capacity_runtime_reader_required")?;
        }
        Ok(())
    }
    fn load(peer:&Value)->Result<(Self,Value)> {
        let policy=crate::workload::protected_path(Path::new(POLICY),0,false,false)?;
        let m=policy.metadata()?;
        need(m.mode()&0o7777==0o640 && m.gid() as u64==peer["gid"].as_u64().ok_or("admin_peer")?,"admin_policy_custody")?;
        let policy_raw=read_file(&policy,MAX)?;
        let value=climax_contracts::canonical::committed(&policy_raw)?;
        validate_policy(&value)?;
        need(value["broker_peer"]["uid"]==peer["uid"]&&value["broker_peer"]["gid"]==peer["gid"],"admin_peer_denied")?;
        let parent=peer["pid"].as_u64().ok_or("admin_peer")?;
        let executable=File::open(format!("/proc/{parent}/exe"))?;
        need(raw_digest(&read_file(&executable,134_217_728)?)==value["broker_peer"]["image_sha256"],"admin_peer_image")?;
        need(fs::read_link("/proc/self/exe")?==Path::new(LAUNCHER),"admin_launcher_path")?;
        let launcher=crate::workload::protected_path(Path::new(LAUNCHER),0,false,false)?;
        let executing=File::open("/proc/self/exe")?;
        need(launcher.metadata()?.mode()&0o7777==0o4755
            && launcher.metadata()?.dev()==executing.metadata()?.dev()
            && launcher.metadata()?.ino()==executing.metadata()?.ino()
            && raw_digest(&read_file(&executing,134_217_728)?)==value["launcher_sha256"],"admin_launcher_image")?;
        let activation=crate::workload::protected_path(path(&value["activation"]["path"])?,
            value["activation"]["uid"].as_u64().ok_or("admin_activation_owner")? as u32,false,false)?;
        let release=crate::workload::protected_path(path(&value["release"]["manifest_path"])?,0,false,false)?;
        let lease=activation_lease(&value,&activation)?;
        let pins=Self{policy,policy_raw,launcher,activation,release,_lease:lease};
        pins.check(&value,peer)?;
        Ok((pins,value))
    }
    fn check(&self,value:&Value,peer:&Value)->Result<()> {
        // A missing peer is internal deployment-only verification for installer
        // and already admitted completion storage, never new-effect authority.
        let peer=if peer.is_null(){&value["broker_peer"]}else{peer};
        for (named,held,uid,private) in [(Path::new(POLICY),&self.policy,0,false),
            (Path::new(LAUNCHER),&self.launcher,0,false),
            (path(&value["activation"]["path"])?,&self.activation,value["activation"]["uid"].as_u64().ok_or("admin_activation_owner")? as u32,false),
            (path(&value["release"]["manifest_path"])?,&self.release,0,false)] {
            let live=crate::workload::protected_path(named,uid,false,private)?;
            need(live.metadata()?.dev()==held.metadata()?.dev()&&live.metadata()?.ino()==held.metadata()?.ino(),"admin_deployment_changed")?;
        }
        need(self.policy.metadata()?.mode()&0o7777==0o640
            && self.policy.metadata()?.gid() as u64==peer["gid"].as_u64().ok_or("admin_peer")?
            && read_file(&self.policy,MAX)?==self.policy_raw
            && self.launcher.metadata()?.mode()&0o7777==0o4755
            && raw_digest(&read_file(&self.launcher,134_217_728)?)==value["launcher_sha256"]
            && raw_digest(&read_file(&self.activation,16_777_216)?)==value["activation"]["sha256"]
            && raw_digest(&read_file(&self.release,16_777_216)?)==value["release"]["sha256"],"admin_deployment_changed")?;
        let manifest:Value=serde_json::from_slice(&read_file(&self.release,16_777_216)?)?;
        let activation:Value=serde_json::from_slice(&read_file(&self.activation,16_777_216)?)?;
        check_activation_selection(value,&activation,&self._lease)?;
        need(activation["schema"]=="climax.production-activation/1"
            && activation["mode"]=="active" && activation["current"]==value["release"]["sha256"],"admin_activation_selection")?;
        if !manifest["runtime_host_contract"].is_null() {
            let receipt=&activation["runtime_host"];
            need(receipt["resolutions"].as_array().is_some_and(|rows|
                rows.iter().any(|row|row["image"]=="bin/climax-admin-launcher")),"admin_runtime_binding")?;
            let package=path(&value["release"]["manifest_path"])?.parent().ok_or("admin_runtime_binding")?;
            let local=climax_ipc::runtime_host::HostAdmission::open(package,&manifest,receipt,
                &activation["deployment"]["features"])?;
            need(local.projection()==&value["host_runtime"],"admin_runtime_release")?;
        } else {
            need(manifest["host_dependencies"]==value["host_runtime"],"admin_runtime_release")?;
            crate::workload::committed_runtime_files(&value["host_runtime"])?;
            climax_ipc::runtime_host::NativeLibraries::running()?;
        }
        let assets=manifest["files"].as_array().ok_or("admin_release_assets")?;
        for (name,digest) in [("bin/climax-admin-launcher",&value["launcher_sha256"]),
            ("bin/climax-broker-service",&value["broker_peer"]["image_sha256"])] {
            let found=assets.iter().filter(|v|v["path"]==name).collect::<Vec<_>>();
            need(found.len()==1&&found[0]["sha256"]==*digest,"admin_release_image")?;
        }
        if peer["pid"].is_null() {return Ok(());}
        let parent=peer["pid"].as_u64().ok_or("admin_peer")? as u32;
        need(process(parent)?.1==peer["start_ticks"].as_u64().ok_or("admin_peer")?
            && rustix::process::getppid().map(|p|p.as_raw_nonzero().get() as u32)==Some(parent)
            && raw_digest(&read_file(&File::open(format!("/proc/{parent}/exe"))?,134_217_728)?)==value["broker_peer"]["image_sha256"],"admin_peer_changed")?;
        Ok(())
    }
}

#[allow(unsafe_code)]
fn descriptors()->Result<(UnixStream,File,UnixStream,Vec<File>)> {
    let values=std::env::args().skip(1).collect::<Vec<_>>();
    need(values.len()>=3 && values.len()<=147,"admin_arguments")?;
    let fds=values.iter().map(|s|s.parse::<RawFd>()).collect::<std::result::Result<Vec<_>,_>>()?;
    need(fds.iter().all(|n|*n>=3)&&fds.iter().copied().collect::<BTreeSet<_>>().len()==fds.len(),"admin_fd_alias")?;
    for fd in &fds {need(rustix::fs::fcntl_getfl(unsafe{rustix::fd::BorrowedFd::borrow_raw(*fd)}).is_ok(),"admin_fd_missing")?;}
    // SAFETY: every role is a distinct verified inherited descriptor, transferred
    // to this entry exactly once. No descriptor is taken from a request payload.
    let (control,request,policy,files)=unsafe{(UnixStream::from_raw_fd(fds[0]),File::from_raw_fd(fds[1]),
        UnixStream::from_raw_fd(fds[2]),fds[3..].iter().map(|fd|File::from_raw_fd(*fd)).collect())};
    for stream in [&control,&policy] {need(stream.local_addr()?.is_unnamed()&&stream.peer_addr()?.is_unnamed(),"admin_private_socket")?;}
    let a=rustix::fs::fstat(&control)?;let b=rustix::fs::fstat(&policy)?;
    need((a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino),"admin_socket_alias")?;
    Ok((control,request,policy,files))
}
#[allow(unsafe_code)]
fn protect_monitor()->Result<()> {
    // No privileged IPC, state or executable descriptor survives command exec.
    unsafe {need(libc::close_range(3,u32::MAX,libc::CLOSE_RANGE_CLOEXEC as i32)==0
        && libc::prctl(libc::PR_SET_DUMPABLE,0,0,0,0)==0,"admin_monitor_protection")?;}
    rustix::process::set_child_subreaper(Pid::from_raw(1))?;
    rustix::process::setrlimit(rustix::process::Resource::Core,
        rustix::process::Rlimit{current:Some(0),maximum:Some(0)})?;
    Ok(())
}

/// Fixed one-shot entrance. The installation must already exist; runtime requests
/// cannot initialize root stores, select a policy/key path, or elevate a profile.
pub fn entry()->Result<()> {
    let args=std::env::args().skip(1).collect::<Vec<_>>();
    if args.first().is_some_and(|v|v=="--inspect-completion") {
        need(args.len()==2,"admin_completion_arguments")?;
        return completion_inspection::entry(&args[1]);
    }
    if args.first().is_some_and(|v|v=="--check-policy-update") {
        need(args.len()==1,"admin_update_arguments")?;
        return super::policy_update::entry();
    }
    if args.first().is_some_and(|v|v=="--initialize") {
        need(args.len()==2,"admin_initialize_arguments")?;
        return initialize(&args[1],None,false);
    }
    if args.first().is_some_and(|v|v=="--initialize-with-lease"||v=="--inspect-initialized-with-lease") {
        need(args.len()==3,"admin_initialize_arguments")?;
        // This is a trusted installer-only handoff, never the setuid request
        // entrance. The descriptor remains the parent's exact exclusive open
        // file description; it is closed, never unlocked or reacquired shared.
        let lease=inherited_installation_lease(&args[2])?;
        return initialize(&args[1],Some(lease),args[0]=="--inspect-initialized-with-lease");
    }
    need(climax_ipc::platform::current().is_ok(),"admin_platform_unavailable")?;
    need(rustix::process::geteuid().is_root()&&!rustix::process::getuid().is_root(),"admin_setuid_installation_required")?;
    let (mut control,request_file,policy_stream,files)=descriptors()?;
    protect_monitor()?;
    let cred=rustix::net::sockopt::socket_peercred(&control)?;
    let parent=rustix::process::getppid().ok_or("admin_parent")?;
    need(cred.pid==parent&&cred.uid==rustix::process::getuid()&&cred.gid==rustix::process::getgid(),"admin_peer_denied")?;
    let parent_pid=parent.as_raw_nonzero().get() as u32;
    let (_,ticks)=process(parent_pid)?;
    let _parent_pin=rustix::process::pidfd_open(parent,PidfdFlags::empty())?;
    let peer=json!({"pid":parent_pid,"uid":cred.uid.as_raw(),"gid":cred.gid.as_raw(),"start_ticks":ticks});
    let pinned_peer=climax_ipc::Peer::pin_root_owner_parent(&peer,&control)?;
    pinned_peer.verify_std(&control)?;
    pinned_peer.verify_std(&policy_stream)?;
    let (pins,policy)=Pins::load(&peer)?;
    let pins=std::sync::Arc::new(pins);
    let installation=super::Installation::decode(&canonical(&policy["installation"])?)?;
    let envelope_raw=crate::protected::read_sealed(&request_file)?;
    let envelope=climax_contracts::canonical::committed(&envelope_raw)?;
    super::keys(&envelope,&["schema","action","request_id","plan_hex","authorization_hex","t0_hex",
        "minimum_receipt_hex","observations","handle_roles","prestart","reservation"])?;
    need(envelope["schema"]=="climax.admin-call/2","admin_call")?;
    let action=envelope["action"].as_str().ok_or("admin_action")?;
    need(["prepare","reserve","start","status","collect","cancel","fence_prestart","status_prestart","retire_result","inspect_result","read_result"].contains(&action),"admin_action")?;
    climax_contracts::schema::validate(&envelope["request_id"],"id")?;
    let observations=envelope["observations"].as_array().ok_or("admin_observations")?;
    let roles=envelope["handle_roles"].as_array().ok_or("admin_handles")?;
    need(observations.len()<=16&&roles.len()<=128&&files.len()==observations.len()+roles.len(),"admin_fd_count")?;
    need(roles.iter().all(Value::is_string)&&roles.iter().map(|v|v.as_str().unwrap()).collect::<BTreeSet<_>>().len()==roles.len(),"admin_handle_roles")?;
    let mut files=files.into_iter();
    let images=files.by_ref().take(observations.len()).collect::<Vec<_>>();
    let handles=roles.iter().zip(files).map(|(role,file)|crate::protected::ProtectedHandle{role:role.as_str().unwrap().into(),file}).collect::<Vec<_>>();
    let plan=climax_contracts::native::Record::decode(&unhex(envelope["plan_hex"].as_str().ok_or("admin_plan")?)?,"plan",true)?;
    // These separately installed root-custody objects are never supplied by an
    // invocation. The fixed initial floor plus retained broker receipt prevent
    // replacing lost history with a new empty helper owner.
    let key_file=crate::workload::protected_path(path(&policy["journal_key_path"])?,0,false,true)?;
    need(key_file.metadata()?.mode()&0o7777==0o600&&key_file.metadata()?.gid()==0,"admin_key_custody")?;
    let key_raw=read_file(&key_file,32)?;
    let key:[u8;32]=key_raw.try_into().map_err(|_|"admin_key_size")?;
    let floor_file=crate::workload::protected_path(path(&policy["floor_path"])?,0,false,true)?;
    need(floor_file.metadata()?.mode()&0o7777==0o600&&floor_file.metadata()?.gid()==0,"admin_floor_custody")?;
    let floor=super::Floor::decode(&climax_contracts::canonical::committed(&read_file(&floor_file,MAX)?)?)?;
    let capacity=super::capacity::Capacity::open(pins.clone(),&policy)?;
    let mut owner=Owner::open_capacity(path(&policy["state_root"])?,&installation,key,&floor,
        path(&policy["floor_path"])?,capacity)?;
    if ["retire_result","inspect_result","read_result"].contains(&action) {
        need(observations.is_empty() && envelope["authorization_hex"].is_null()
            && envelope["minimum_receipt_hex"].is_null() && envelope["prestart"].is_null()
            && envelope["reservation"].is_null(), "admin_retention_request")?;
        let t0=super::rec_hex(&envelope,"t0_hex","t0")?;
        super::prestart::bind_installation(&installation,&plan,&handles)?;
        pins.check(&policy,&peer)?;
        let mut proof=json!({"owner":plan.value()["owner"],
            "plan_digest":climax_contracts::native::digest_v2("plan",plan.value())?});
        if action=="inspect_result" {
            proof["retained_bytes"]=json!(owner.result_bytes(&plan,&t0)?);
        } else if action=="read_result" {
            proof["output"]=json!(owner.retained_output(&plan,&t0)?);
        } else {
            owner.retire_finished(&plan,&t0,millis()?)?;
            proof["retired"]=json!(true);
        }
        proof["floor"]=owner.floor().value();
        return frame(&mut control,&json!({"schema":"climax.admin-result/1","action":action,
            "request_id":envelope["request_id"],"stage":"snapshot","evidence":proof}));
    }
    match owner.maintain_retention(millis()?) {
        Ok(())=>(),
        Err(error) if error.to_string()=="capacity_refused"=>(),
        Err(error)=>return Err(error),
    }
    if !envelope["minimum_receipt_hex"].is_null() {
        let minimum=climax_contracts::native::Record::decode(&unhex(envelope["minimum_receipt_hex"].as_str().ok_or("admin_checkpoint")?)?,"receipt",true)?;
        owner.verify_checkpoint(&minimum)?;
    }
    control.set_write_timeout(Some(Duration::from_secs(1)))?;
    if action=="reserve" {
        need(policy["schema"]=="climax.admin-launcher-policy/2"
            && envelope["authorization_hex"].is_null() && envelope["minimum_receipt_hex"].is_null()
            && envelope["prestart"].is_null(),"admin_reservation_required")?;
        super::keys(&envelope["reservation"], &["attempt_id","nonce"])?;
        let t0=climax_contracts::native::Record::decode(
            &unhex(envelope["t0_hex"].as_str().ok_or("admin_t0")?)?,"t0",true)?;
        installation.validate_plan(plan.value())?;
        let _prepared=Prepared::new(plan.value(),installation.target(),images,&envelope["observations"],&policy)?;
        pins.check(&policy,&peer)?;
        reservation_activation(&policy,&serde_json::from_slice(&read_file(&pins.activation,16_777_216)?)?)?;
        let evidence=owner.reserve_admission(&plan,&t0,&handles,
            envelope["reservation"]["attempt_id"].as_str().ok_or("admin_reservation_request")?,
            envelope["reservation"]["nonce"].as_str().ok_or("admin_reservation_request")?,millis()?)?;
        return frame(&mut control,&json!({"schema":"climax.admin-result/1","action":action,
            "request_id":envelope["request_id"],"stage":"snapshot","evidence":evidence}));
    }
    need(envelope["reservation"].is_null(),"admin_reservation_request")?;
    if action=="fence_prestart" || action=="status_prestart" {
        need(envelope["authorization_hex"].is_null() && observations.is_empty()
            && envelope["minimum_receipt_hex"].is_null(), "admin_prestart_request")?;
        let t0=climax_contracts::native::Record::decode(
            &unhex(envelope["t0_hex"].as_str().ok_or("admin_t0")?)?,"t0",true)?;
        let evidence=if action=="fence_prestart" {
            super::keys(&envelope["prestart"], &["reason_digest"])?;
            Some(owner.fence_prestart(&plan,&t0,&handles,
                envelope["prestart"]["reason_digest"].as_str().ok_or("admin_prestart_request")?,millis()?)?)
        } else {
            need(envelope["prestart"].is_null(), "admin_prestart_request")?;
            owner.status_prestart(&plan,&t0,&handles)?
        };
        return frame(&mut control,&json!({"schema":"climax.admin-result/1","action":action,
            "request_id":envelope["request_id"],"stage":if evidence.is_some(){"snapshot"}else{"absent"},"evidence":evidence}));
    }
    need(envelope["prestart"].is_null(), "admin_prestart_request")?;
    if action=="prepare" {
        need(envelope["authorization_hex"].is_null(),"admin_prepare_permit")?;
        let t0=climax_contracts::native::Record::decode(
            &unhex(envelope["t0_hex"].as_str().ok_or("admin_t0")?)?,"t0",true)?;
        owner.check_preparation(&plan,&t0)?;
        installation.validate_plan(plan.value())?;
        let _prepared=Prepared::new(plan.value(),installation.target(),images,&envelope["observations"],&policy)?;
        pins.check(&policy,&peer)?;
        return frame(&mut control,&json!({"schema":"climax.admin-result/1","action":action,
            "request_id":envelope["request_id"],"stage":"prepared","evidence":null}));
    }
    let authorization=climax_contracts::native::Record::decode(
        &unhex(envelope["authorization_hex"].as_str().ok_or("admin_authorization")?)?,"helper-authorization",true)?;
    need(authorization.value()["plan_hex"]==envelope["plan_hex"],"admin_plan_binding")?;
    let t0=climax_contracts::native::Record::decode(&unhex(envelope["t0_hex"].as_str().ok_or("admin_t0")?)?,"t0",true)?;
    let q=authorization.value();
    let attempt=q["attempt_id"].as_str().ok_or("admin_attempt")?;
    let digest=q["plan_digest"].as_str().ok_or("admin_plan")?;
    if action=="status"||action=="collect"||action=="cancel" {
        need(observations.is_empty(),"admin_control_images")?;
        let evidence=if action=="cancel" {owner.fence(&authorization,&t0,&handles,millis()?)?}
            else {owner.evidence(&q["owner"],attempt,digest)?};
        return frame(&mut control,&json!({"schema":"climax.admin-result/1","action":action,
            "request_id":envelope["request_id"],"stage":"snapshot","evidence":evidence.value()}));
    }
    if let Some(evidence)=owner.replay(&authorization,&t0,&handles)? {
        return frame(&mut control,&json!({"schema":"climax.admin-result/1","action":action,
            "request_id":envelope["request_id"],"stage":"complete","evidence":evidence.value()}));
    }
    need(policy["enabled"]==true,"admin_disabled")?;
    need(policy["schema"]=="climax.admin-launcher-policy/2","admin_reservation_required")?;
    installation.validate_plan(plan.value())?;
    let prepared=Prepared::new(plan.value(),installation.target(),images,&envelope["observations"],&policy)?;
    let reader=climax_ipc::online::PolicyReader::new(policy_stream,pinned_peer)?;
    pins.check(&policy,&peer)?;
    // Fresh broker-selected signed policy, exact one-use permit, expiry and root
    // ceiling are checked in the same final serialized durable consume entrance.
    reservation_activation(&policy,&serde_json::from_slice(&read_file(&pins.activation,16_777_216)?)?)?;
    let decision=owner.consume(&authorization,&t0,&handles,
        || Ok(climax_contracts::authorization::Time{now_ms:millis()?,skew_ms:0}),&reader)?;
    match decision {
        super::StartDecision::Replay(evidence)=>frame(&mut control,&json!({"schema":"climax.admin-result/1","action":action,
            "request_id":envelope["request_id"],"stage":"complete","evidence":evidence.value()})),
        super::StartDecision::Start(token)=>execute(token,prepared,&mut owner,&mut control,&envelope),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn logical_reservation_requires_both_policy_version_and_enabled_cohort_semantics() {
        let mut policy=json!({"schema":"climax.admin-launcher-policy/2"});
        let mut activation=json!({"requirements":{"domains":{"broker":{"enabled_writes":[super::super::RESERVATION_CAPABILITY]}}}});
        reservation_activation(&policy,&activation).unwrap();
        policy["schema"]=json!("climax.admin-launcher-policy/1");
        assert!(reservation_activation(&policy,&activation).is_err());
        policy["schema"]=json!("climax.admin-launcher-policy/2");
        activation["requirements"]["domains"]["broker"]["enabled_writes"]=json!(["broker.history/1"]);
        assert!(reservation_activation(&policy,&activation).is_err());
        assert!(reservation_activation(&policy,&Value::Null).is_err());
    }
    #[test]
    fn broker_inheritance_cannot_choose_a_program_or_extra_descriptor() {
        let mut other=Command::new("/bin/sh");other.args(["3","4","5"]);
        assert!(inherit_broker_fds(&mut other,vec![3,4,5]).is_err());
        let mut fixed=Command::new(LAUNCHER);fixed.args(["3","4","5"]);
        assert!(inherit_broker_fds(&mut fixed,vec![3,4,4]).is_err());
        assert!(inherit_broker_fds(&mut fixed,vec![3,4,6]).is_err());
        assert!(inherit_broker_fds(&mut fixed,vec![0,4,5]).is_err());
        assert!(inherit_broker_fds(&mut fixed,vec![3,4,5]).is_ok());
        // No spawn: this is a pure setup/negative-boundary test, not root proof.
    }
    #[test]
    fn capabilities_are_explicit_unique_ordered_and_bounded() {
        assert_eq!(capability_mask(&json!([])).unwrap(),0);
        assert_eq!(capability_mask(&json!([0,8,40,63])).unwrap(),1|(1<<8)|(1<<40)|(1<<63));
        for bad in [json!(null),json!([1,1]),json!([2,1]),json!([64]),json!([-1]),json!(["0"])] {
            assert!(capability_mask(&bad).is_err());
        }
    }
    #[test]
    fn arbitrary_policy_paths_and_shell_fallback_are_absent() {
        for bad in [json!("relative"),json!("/var/../etc/key"),json!("/var//lib/key"),json!("/var/./key")] {
            assert!(path(&bad).is_err());
        }
        assert_eq!(path(&json!("/var/lib/climax/admin")).unwrap(),Path::new("/var/lib/climax/admin"));
    }
    #[test]
    fn invocation_arguments_are_preserved_without_shell_interpretation() {
        let command=json!({"kind":"exec","argv":["printf","%s","a b","$HOME",""]});
        let (argv,script)=command_argv(&command).unwrap();
        assert!(script.is_none());
        assert_eq!(argv.into_iter().map(|v|v.into_string().unwrap()).collect::<Vec<_>>(),
            ["printf","%s","a b","$HOME",""]);
        assert!(command_argv(&json!({"kind":"exec","argv":[]})).is_err());
        assert!(command_argv(&json!({"kind":"exec","argv":["bad\u{0}arg"]})).is_err());
    }
}

fn file_identity(file:&File)->Result<Value> {
    let m=file.metadata()?;
    Ok(json!({"device":m.dev(),"inode":m.ino(),"uid":m.uid(),"gid":m.gid(),"mode":m.mode()&0o7777}))
}
fn expected_identity(file:&File,expected:&Value,uuid:&Value)->Result<()> {
    let current=file_identity(file)?;
    let actual=if expected.get("filesystem_uuid").is_some() {
        crate::workload::stable_material_identity(&current,uuid)?
    }else{current};
    need(actual==*expected,"admin_material_custody")
}
struct MaterialPins { _root:File,_control:File,_lease:File,_generation:File,
    generation_identity:Value,mount:Value }
impl MaterialPins {
    fn open(policy:&Value)->Result<Self> {
        let authority=&policy["execution_store"];
        super::keys(authority,&["schema","root","control","policy","head_sha256","sequence","generation","physical"])?;
        let p=&authority["policy"];
        need(authority["schema"]=="climax.execution-authority/2"&&p["schema"]=="climax.execution-store/3"
            && p["object_mode"]==0o555&&p["filesystem_profile"]=="ext4-verity-v1","admin_material_version")?;
        let uid=policy["broker_peer"]["uid"].as_u64().ok_or("admin_peer")? as u32;
        let gid=policy["broker_peer"]["gid"].as_u64().ok_or("admin_peer")? as u32;
        let root=crate::workload::protected_path(path(&authority["root"])?,uid,true,true)?;
        let control=crate::workload::protected_path(path(&authority["control"])?,uid,true,true)?;
        for file in [&root,&control] {need(file.metadata()?.gid()==gid&&file.metadata()?.mode()&0o7777==0o700,"admin_material_custody")?;}
        expected_identity(&root,&p["root_identity"],&p["filesystem_uuid"])?;
        expected_identity(&control,&p["control_identity"],&p["filesystem_uuid"])?;
        need(crate::workload::launcher::material_filesystem_uuid(&root)?==p["filesystem_uuid"]
            && rustix::fs::fstatvfs(&root)?.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY),"admin_material_filesystem")?;
        let open_control=|name:&str|->Result<File>{
            let file=crate::workload::protected_path(&path(&authority["control"])?.join(name),uid,false,true)?;
            need(file.metadata()?.gid()==gid&&file.metadata()?.mode()&0o7777==0o600,"admin_material_control")?;
            Ok(file)
        };
        let policy_file=open_control("policy")?;
        need(climax_contracts::canonical::committed(&read_file(&policy_file,MAX)?)?==*p,"admin_material_policy")?;
        let lease=open_control("lease")?;
        expected_identity(&lease,&p["lease_identity"],&p["filesystem_uuid"])?;
        rustix::fs::flock(&lease,rustix::fs::FlockOperation::NonBlockingLockShared)?;
        let head_file=open_control("head")?;
        let head=climax_contracts::canonical::committed(&read_file(&head_file,MAX)?)?;
        let g=&authority["generation"];
        let name=g["generation_id"].as_str().ok_or("admin_generation")?;
        need(!name.is_empty()&&name.len()<=64&&name.bytes().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||c==b'_'||c==b'-'),"admin_generation")?;
        need(raw_digest(&canonical(&head)?)==authority["head_sha256"]&&head["sequence"]==authority["sequence"]
            && head["policy_sha256"]==raw_digest(&canonical(p)?)&&head["active"]==g["generation_id"]
            && head["generations"][name]["retired"]==false&&head["generations"][name]["manifest"]==*g
            && head["generations"][name]["physical"]==authority["physical"],"admin_material_activation")?;
        let generation_path=path(&authority["root"])?.join("generations").join(name);
        let generation=crate::workload::protected_path(&generation_path,uid,true,true)?;
        expected_identity(&generation,&authority["physical"]["generation"],&p["filesystem_uuid"])?;
        let mount=crate::workload::current_material_mount(&root)?;
        need(crate::workload::current_material_mount(&generation)?==mount,"admin_material_mount")?;
        let marker=crate::workload::protected_path(&generation_path.join("manifest"),uid,false,true)?;
        need(marker.metadata()?.mode()&0o7777==0o400&&marker.metadata()?.gid()==gid,"admin_material_manifest")?;
        expected_identity(&marker,&authority["physical"]["manifest"],&p["filesystem_uuid"])?;
        need(read_file(&marker,MAX)?==canonical(g)?,"admin_material_manifest")?;
        Ok(Self{generation_identity:file_identity(&generation)?,mount,_root:root,_control:control,_lease:lease,_generation:generation})
    }
}
/// Reconstruct from independently installed catalog and store authority. Caller
/// observations may describe a held inode, but cannot choose the authority or
/// authorize a new object merely by supplying a digest that matches itself.
fn installed_binding(policy:&Value,command:&Value,material:&Value,index:usize)->Result<Value> {
    need(material["ref"]==format!("climax.execution-binding/2/{index}"),"admin_material_index")?;
    let catalog=policy["executables"].as_array().ok_or("admin_executables")?;
    let matches=catalog.iter().filter(|v|v["path"]==command["executable"]
        &&v["sha256"]==command["executable_digest"]&&v["material"]["digest"]==material["digest"]).count();
    need(matches==1,"admin_catalog_binding")?;
    let authority=&policy["execution_store"];
    let g=&authority["generation"];
    let role=if command["kind"]=="exec"{"executable"}else{"interpreter"};
    let mut found=None;
    for (id,d) in g["objects"].as_object().ok_or("admin_material_objects")? {
        if d["role"]!=role||d["source_sha256"]!=command["executable_digest"] {continue;}
        let expected=json!({"schema":"climax.execution-binding/2","store_id":g["store_id"],
            "generation_id":g["generation_id"],"generation_sha256":raw_digest(&canonical(g)?),
            "candidate_sha256":g["candidate_sha256"],"activation_sha256":authority["head_sha256"],"object_id":id,
            "policy_sha256":raw_digest(&canonical(&authority["policy"])?),"filesystem_uuid":authority["policy"]["filesystem_uuid"],
            "physical_generation":authority["physical"]["generation"],"physical_object":authority["physical"]["objects"][id],
            "source_sha256":d["source_sha256"],"source_size":d["source_size"],"role":d["role"],
            "verity":d["verity"],"verity_digest":d["verity_digest"]});
        if material["digest"]==raw_digest(&canonical(&expected)?) {need(found.is_none(),"admin_ambiguous_material")?;found=Some(expected);}
    }
    found.ok_or_else(||"admin_installed_material".into())
}

#[allow(unsafe_code)]
fn inherited_installation_lease(argument:&str)->Result<File> {
    need(rustix::process::getuid().is_root()&&rustix::process::geteuid().is_root(),"admin_initialize_root_required")?;
    let fd=argument.parse::<RawFd>()?;
    need(fd>=3,"admin_initialize_lease_fd")?;
    // SAFETY: only a real-root installer may pass this explicit owned descriptor;
    // F_GETFD verifies it is open before ownership is transferred exactly once.
    unsafe {
        need(libc::fcntl(fd,libc::F_GETFD)>=0,"admin_initialize_lease_fd")?;
        let lease=File::from_raw_fd(fd);
        need(libc::fcntl(fd,libc::F_SETFD,libc::FD_CLOEXEC)==0,"admin_initialize_lease_fd")?;
        Ok(lease)
    }
}

/// Installation-only initialization. Partial creation is retained and blocks a
/// second attempt; there is no adoption/reset/cleanup path hidden in runtime.
fn initialize(expected:&str,borrowed:Option<File>,inspect:bool)->Result<()> {
    need(rustix::process::getuid().is_root()&&rustix::process::geteuid().is_root(),"admin_initialize_root_required")?;
    climax_contracts::schema::validate(&json!(expected),"digest")?;
    let policy_file=crate::workload::protected_path(Path::new(POLICY),0,false,false)?;
    let policy_raw=read_file(&policy_file,MAX)?;
    need(raw_digest(&policy_raw)==expected,"admin_initialize_commitment")?;
    let policy=climax_contracts::canonical::committed(&policy_raw)?;
    validate_policy(&policy)?;
    let installation=super::Installation::decode(&canonical(&policy["installation"])?)?;
    need(policy["enabled"]==false&&!installation.enabled(),"admin_initialize_disabled_required")?;
    need(policy_file.metadata()?.mode()&0o7777==0o640
        && policy_file.metadata()?.gid() as u64==policy["broker_peer"]["gid"].as_u64().ok_or("admin_peer")?,"admin_policy_custody")?;
    need(fs::read_link("/proc/self/exe")?==Path::new(LAUNCHER),"admin_launcher_path")?;
    let launcher=crate::workload::protected_path(Path::new(LAUNCHER),0,false,false)?;
    let own=File::open("/proc/self/exe")?;
    need(own.metadata()?.dev()==launcher.metadata()?.dev()&&own.metadata()?.ino()==launcher.metadata()?.ino(),"admin_launcher_image")?;
    let activation=crate::workload::protected_path(path(&policy["activation"]["path"])?,
        policy["activation"]["uid"].as_u64().ok_or("admin_activation_owner")? as u32,false,false)?;
    let release=crate::workload::protected_path(path(&policy["release"]["manifest_path"])?,0,false,false)?;
    let lease=match borrowed {
        Some(lease)=>super::installation::borrow_activation_lease(&policy,&activation,lease)?,
        None=>{need(!inspect,"admin_initialize_arguments")?;activation_lease(&policy,&activation)?},
    };
    let pins=Pins{policy:policy_file,policy_raw,launcher,activation,release,_lease:lease};
    pins.check(&policy,&Value::Null)?;
    let floor=if inspect {
        super::installation::inspect_owner(&policy,&installation)?
    } else {
        super::installation::create_owner(&policy,&installation)?
    };
    pins.check(&policy,&Value::Null)?;
    println!("{}",String::from_utf8(canonical(&json!({"schema":"climax.admin-initialized/1",
        "policy_sha256":expected,"enabled":false,"floor":floor.value(),"inspected":inspect}))?)?);
    Ok(())
}

pub(crate) fn activation_lease(policy:&Value,file:&File)->Result<File> {
    let value:Value=serde_json::from_slice(&read_file(file,16_777_216)?)?;
    let root=path(&value["root"])?;
    need(path(&policy["activation"]["path"])?==root.join("lifecycle/activation.json"),"admin_activation_locator")?;
    let uid=policy["activation"]["uid"].as_u64().ok_or("admin_activation_owner")? as u32;
    let lease=activation_file(&root.join("lifecycle/writer.lock"),uid)?;
    need(lease.metadata()?.len()==0,"admin_activation_lease")?;
    lease.try_lock_shared().map_err(|_|"admin_activation_busy")?;
    check_activation_selection(policy,&value,&lease)?;
    Ok(lease)
}
pub(crate) fn check_activation_selection(policy:&Value,value:&Value,lease:&File)->Result<()> {
    let root=path(&value["root"])?;
    let uid=policy["activation"]["uid"].as_u64().ok_or("admin_activation_owner")? as u32;
    let current=activation_file(&root.join("lifecycle/writer.lock"),uid)?;
    need(current.metadata()?.len()==0&&current.metadata()?.dev()==lease.metadata()?.dev()
        && current.metadata()?.ino()==lease.metadata()?.ino(),"admin_activation_lease_changed")?;
    need(!root.join("lifecycle/transition.json").try_exists()?,"admin_activation_transition")?;
    let read=|relative:&str|->Result<Value>{
        let file=activation_file(&root.join(relative),uid)?;
        Ok(serde_json::from_slice(&read_file(&file,16_777_216)?)?)
    };
    let floor=read("lifecycle/floor.json")?;
    need(floor["schema"]=="climax.activation-floor/1"&&floor["epoch"]==value["epoch"]
        &&floor["activation_digest"]==policy["activation"]["sha256"],"admin_activation_floor")?;
    let installation=read("installation.json")?;
    need(installation["schema"]=="climax.installation/3"
        &&installation["activation_digest"]==policy["activation"]["sha256"]
        &&installation["activation_epoch"]==value["epoch"]&&installation["release"]==value["current"]
        &&installation["release_store"]==value["release_store"],"admin_activation_installation")?;
    let release=value["current"].as_str().ok_or("admin_release")?;
    climax_contracts::schema::validate(&json!(release),"digest")?;
    need(path(&policy["release"]["manifest_path"])?==path(&value["release_store"])?.join(release).join("manifest.json"),"admin_release_locator")?;
    Ok(())
}

pub(super) fn activation_file(path:&Path,uid:u32)->Result<File> {
    let m=fs::symlink_metadata(path)?;
    need(m.uid()==0||m.uid()==uid,"admin_activation_custody")?;
    crate::workload::protected_path(path,m.uid(),false,false)
}

/// New starts require the current cohort's explicit logical-reservation write
/// semantics. Historical status/cancel paths do not acquire a new start grant.
fn reservation_activation(policy:&Value,activation:&Value)->Result<()> {
    need(policy["schema"]=="climax.admin-launcher-policy/2"
        && activation["requirements"]["domains"]["broker"]["enabled_writes"].as_array()
            .is_some_and(|v|v.contains(&json!(super::RESERVATION_CAPABILITY))),"admin_reservation_required")
}
