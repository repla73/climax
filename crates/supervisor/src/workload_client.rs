//! Private descriptor transport to the fixed one-shot launcher. No request flag
//! can select a helper image, policy file, signal target or arbitrary FD role.
use crate::{Result, err, need};
use crate::launch_failure::{LaunchFailure, LaunchResult};
use climax_contracts::canonical::{canonical, raw_digest};
use climax_helper::workload as contract;
use serde_json::Value;
use std::{
    cell::RefCell,
    fs::File,
    io::{Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::process::{Child, Command};
fn read_start_frame(stream: &mut UnixStream) -> LaunchResult<Value> {
    let mut size = [0u8; 4];
    stream.read_exact(&mut size).map_err(LaunchFailure::io_at("launcher_start_frame"))?;
    let size = u32::from_be_bytes(size) as usize;
    if size == 0 || size > contract::MAX {
        return Err(LaunchFailure::fixed("launcher_start_frame", "invalid_frame"));
    }
    let mut raw = vec![0; size];
    stream.read_exact(&mut raw).map_err(LaunchFailure::io_at("launcher_start_frame"))?;
    let value = climax_ipc::decode(&raw)
        .map_err(|_| LaunchFailure::fixed("launcher_start_frame", "invalid_frame"))?;
    if value["schema"] == contract::LAUNCH_REFUSAL_SCHEMA {
        let (stage, category, errno) = contract::decode_launch_refusal(&value, size)
            .ok_or_else(|| LaunchFailure::fixed("launcher_start_frame", "invalid_refusal"))?;
        return Err(LaunchFailure::launcher(stage, category, errno));
    }
    Ok(value)
}
// Require the exact private reply AND a normally reaped one-shot child.
// The legacy refusal, partial frames, extra bytes, and post-spawn failures
// retain the uncertain outcome. No workload streams are used as evidence.
fn check_no_birth(stream: &mut UnixStream, reply: &Value, sealed: &[u8],
    child: &mut Child) -> LaunchFailure {
    let invalid = || LaunchFailure::fixed("launcher_start_frame", "invalid_refusal");
    let refusal = &reply["refusal"];
    let Some((stage, category, errno)) = canonical(refusal).ok()
        .and_then(|raw| contract::decode_launch_refusal(refusal, raw.len())) else { return invalid() };
    if stage == "launcher_post_spawn" || reply != &serde_json::json!({
        "schema":contract::NO_BIRTH_SCHEMA,"request_sha256":raw_digest(sealed),"refusal":refusal
    }) { return invalid(); }
    let failure = LaunchFailure::launcher(stage, category, errno);
    let until = std::time::Instant::now() + Duration::from_secs(1);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.code() == Some(125) => break,
            Ok(None) if std::time::Instant::now() < until => std::thread::sleep(Duration::from_millis(1)),
            _ => return failure,
        }
    }
    if stream.set_nonblocking(true).is_ok() && matches!(stream.read(&mut [0u8;1]), Ok(0)) {
        failure.before_birth()
    } else { failure }
}

/// A current root-authorized deployment and the existing native activation lease.
/// The store and any prepared/running work retain this object; no future/history
/// binding is written to another journal.
pub struct DeploymentBinding {
    runtime: std::sync::Arc<climax_ipc::production::RuntimePin>,
    context: Value,
    value: Value,
    files: Vec<PinnedPath>,
}
struct PinnedPath {
    path: std::path::PathBuf,
    file: File,
    stamp: Vec<u64>,
    ancestors: Vec<(std::path::PathBuf, Vec<u64>)>,
}
fn stamp(m: &std::fs::Metadata) -> Vec<u64> {
    use std::os::unix::fs::MetadataExt;
    vec![
        m.dev(),
        m.ino(),
        m.uid() as u64,
        m.gid() as u64,
        m.mode() as u64,
        m.nlink(),
        m.len(),
        m.mtime() as u64,
        m.mtime_nsec() as u64,
        m.ctime() as u64,
        m.ctime_nsec() as u64,
    ]
}
fn directory_stamp(m: &std::fs::Metadata) -> Vec<u64> {
    use std::os::unix::fs::MetadataExt;
    // Unrelated changes to a directory's entries do not replace its identity.
    vec![
        m.dev(),
        m.ino(),
        m.uid() as u64,
        m.gid() as u64,
        m.mode() as u64,
    ]
}
impl PinnedPath {
    fn pin(path: &Path, file: File) -> Result<Self> {
        let metadata = file.metadata().map_err(err)?;
        let is_directory = metadata.is_dir();
        let wanted = if is_directory {
            directory_stamp(&metadata)
        } else {
            stamp(&metadata)
        };
        let mut ancestors = vec![];
        for parent in path.parent().ok_or("workload_path")?.ancestors() {
            let m = std::fs::symlink_metadata(parent).map_err(err)?;
            need(
                m.is_dir() && !m.file_type().is_symlink(),
                "workload_path_custody",
            )?;
            ancestors.push((parent.into(), directory_stamp(&m)));
        }
        let out = Self {
            path: path.into(),
            file,
            stamp: wanted,
            ancestors,
        };
        out.check()?;
        Ok(out)
    }
    fn root(path: &Path, mode: Option<u32>) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let file = contract::protected_path(path, 0, false, false).map_err(err)?;
        if let Some(mode) = mode {
            need(
                file.metadata().map_err(err)?.mode() & 0o7777 == mode,
                "workload_deployment_custody",
            )?;
        }
        Self::pin(path, file)
    }
    fn host_runtime(path: &Path) -> Result<Self> {
        let file = contract::protected_host_runtime_path(path).map_err(err)?;
        Self::pin(path, file)
    }
    fn directory(path: &Path, uid: u32, gid: Option<u32>) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        // O_PATH proves an inaccessible workload directory's inode without
        // conferring read access to the native control UID.
        let fd = rustix::fs::openat2(
            rustix::fs::CWD,
            path,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(err)?;
        let out = Self::pin(path, File::from(fd))?;
        let m = out.file.metadata().map_err(err)?;
        need(
            m.is_dir()
                && m.uid() == uid
                && gid.is_none_or(|gid| m.gid() == gid)
                && m.mode() & 0o7777 == 0o700,
            "workload_target_custody",
        )?;
        for (_, m) in &out.ancestors {
            need(
                (m[2] == 0 || m[2] == uid as u64) && m[4] & 0o022 == 0,
                "workload_path_custody",
            )?;
        }
        Ok(out)
    }
    fn bytes(&self, limit: usize) -> Result<Vec<u8>> {
        use std::os::unix::fs::FileExt;
        self.check()?;
        let size = usize::try_from(self.file.metadata().map_err(err)?.len()).map_err(err)?;
        need(size <= limit, "workload_file_bounds")?;
        let mut bytes = vec![0; size];
        self.file.read_exact_at(&mut bytes, 0).map_err(err)?;
        self.check()?;
        Ok(bytes)
    }
    fn check(&self) -> Result<()> {
        let live = std::fs::symlink_metadata(&self.path).map_err(err)?;
        let held = self.file.metadata().map_err(err)?;
        let measure = |m: &std::fs::Metadata| {
            if held.is_dir() {
                directory_stamp(m)
            } else {
                stamp(m)
            }
        };
        need(
            !live.file_type().is_symlink()
                && measure(&live) == self.stamp
                && measure(&held) == self.stamp,
            "workload_deployment_changed",
        )?;
        for (path, wanted) in &self.ancestors {
            let actual = std::fs::symlink_metadata(path).map_err(err)?;
            need(
                actual.is_dir()
                    && !actual.file_type().is_symlink()
                    && directory_stamp(&actual) == *wanted,
                "workload_deployment_changed",
            )?;
        }
        Ok(())
    }
}
impl DeploymentBinding {
    pub fn open(
        context: &Value,
        runtime: std::sync::Arc<climax_ipc::production::RuntimePin>,
    ) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        contract::validate_context(context).map_err(err)?;
        let release = runtime.current_release()?.clone();
        let expected_helper = runtime
            .current_asset("bin/climax-workload-launcher")?
            .clone();
        let expected_supervisor = runtime
            .current_asset("bin/climax-supervisor-service")?
            .clone();
        let expected_runtime = runtime.current_host_dependencies()?.clone();
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        need(
            rustix::process::getuid().as_raw() == uid && rustix::process::getgid().as_raw() == gid,
            "workload_control_identity",
        )?;
        let policy = PinnedPath::root(Path::new(contract::POLICY), Some(0o640))?;
        need(
            policy.file.metadata().map_err(err)?.gid() == gid,
            "workload_policy_custody",
        )?;
        let raw = policy.bytes(contract::MAX)?;
        let policy_value = climax_ipc::decode(&raw)?;
        need(
            canonical(&policy_value)? == raw,
            "workload_policy_canonical",
        )?;
        let own_path = std::env::current_exe().map_err(err)?;
        let own_image = PinnedPath::root(&own_path, None)?;
        let actual_image = raw_digest(&own_image.bytes(134_217_728)?);
        let running = File::open("/proc/self/exe")
            .map_err(err)?
            .metadata()
            .map_err(err)?;
        let pinned = own_image.file.metadata().map_err(err)?;
        need(
            running.dev() == pinned.dev() && running.ino() == pinned.ino(),
            "workload_supervisor_changed",
        )?;
        let value = contract::authorize_deployment(&policy_value, context, uid, gid, &actual_image)
            .map_err(err)?;
        need(
            value["release_sha256"] == release
                && value["launcher_sha256"] == expected_helper
                && value["supervisor_image_sha256"] == expected_supervisor
                && policy_value["host_runtime"] == expected_runtime,
            "workload_current_release_binding",
        )?;
        let helper = PinnedPath::root(Path::new(contract::LAUNCHER), Some(0o4755))?;
        need(
            raw_digest(&helper.bytes(134_217_728)?) == expected_helper,
            "workload_launcher_changed",
        )?;
        let mut files = vec![policy, own_image, helper];
        for item in policy_value["host_runtime"]
            .as_array()
            .ok_or("workload_runtime")?
        {
            let file = PinnedPath::host_runtime(
                Path::new(item["path"].as_str().ok_or("workload_runtime")?),
            )?;
            need(
                raw_digest(&file.bytes(134_217_728)?) == item["sha256"],
                "workload_host_runtime_changed",
            )?;
            // Root OS dependency bytes are dispatch-time evidence. RuntimePin
            // owns their fresh-admission check; retaining pathname checks here
            // would abort post-start evidence/completion after a trusted patch.
        }
        for target in policy_value["targets"]
            .as_array()
            .ok_or("workload_targets")?
        {
            for root in target["control_roots"].as_array().ok_or("workload_roots")? {
                files.push(PinnedPath::directory(
                    Path::new(root.as_str().ok_or("workload_path")?),
                    uid,
                    None,
                )?);
            }
        }
        let out = Self {
            runtime,
            context: context.clone(),
            value,
            files,
        };
        out.check()?;
        Ok(out)
    }
    pub fn check(&self) -> Result<()> {
        self.runtime.check()?;
        for file in &self.files {
            file.check()?;
        }
        Ok(())
    }
    pub fn require_admission(&self) -> Result<()> {
        self.runtime.require_dispatch_with("supervisor.native-execution/2", &["supervisor.separated-workload/2"])?;
        for file in &self.files { file.check()?; }
        Self::check_workspace(&self.context["target"])
    }
    fn check_workspace(target: &Value) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let w = &target["workspace"];
        let directory = PinnedPath::directory(Path::new(w["path"].as_str().ok_or("workload_path")?),
            contract::uint(&target["uid"]).map_err(err)?, Some(contract::uint(&target["gid"]).map_err(err)?))?;
        let m = directory.file.metadata().map_err(err)?;
        need(w["device"] == m.dev() && w["inode"] == m.ino(), "workload_workspace_changed")?;
        directory.check()
    }
    pub fn context(&self) -> &Value {
        &self.context
    }
    pub fn value(&self) -> &Value {
        &self.value
    }
}
#[allow(unsafe_code)]
fn inherit(command: &mut Command, fds: [i32; 3]) {
    // SAFETY: fixed descriptor set, no allocation or locks in the child.
    unsafe {
        command.pre_exec(move || {
            if libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as i32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for fd in fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}
pub fn spawn(
    binding: &DeploymentBinding,
    request: &Value,
    image: &File,
) -> LaunchResult<(Child, Control, Value)> {
    binding.require_admission().map_err(LaunchFailure::at("launcher_prepare"))?;
    need(
        request["context"] == *binding.context() && request["deployment"] == *binding.value(),
        "workload_deployment_changed",
    ).map_err(LaunchFailure::at("launcher_prepare"))?;
    let sealed = canonical(request).map_err(LaunchFailure::at("launcher_prepare"))?;
    let request_file = climax_helper::protected::sealed(&sealed)
        .map_err(LaunchFailure::at("launcher_prepare"))?;
    let (mut stream, child_stream) = UnixStream::pair().map_err(LaunchFailure::io_at("launcher_prepare"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(LaunchFailure::io_at("launcher_prepare"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(1)))
        .map_err(LaunchFailure::io_at("launcher_prepare"))?;
    let fds = [
        child_stream.as_raw_fd(),
        request_file.as_raw_fd(),
        image.as_raw_fd(),
    ];
    let mut command = Command::new(contract::LAUNCHER);
    command
        .args(fds.map(|n| n.to_string()))
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(false);
    inherit(&mut command, fds);
    let mut child = command.spawn().map_err(LaunchFailure::io_at("launcher_exec"))?;
    drop(child_stream);
    drop(request_file);
    // Custody: this channel is an inherited unnamed socket, no public listener.
    // Only our exact root-owned image child receives the other descriptor.
    let start = read_start_frame(&mut stream)?;
    if start["schema"] == contract::NO_BIRTH_SCHEMA {
        return Err(check_no_birth(&mut stream, &start, &sealed, &mut child));
    }
    let plan = climax_contracts::wire::decode(
        &climax_contracts::canonical::unhex(
            request["plan_hex"].as_str().ok_or_else(|| LaunchFailure::fixed("launcher_start_validation", "invalid_request"))?,
        ).map_err(LaunchFailure::at("launcher_start_validation"))?,
        "plan",
        true,
    ).map_err(LaunchFailure::at("launcher_start_validation"))?;
    let permit = climax_contracts::wire::decode(
        &climax_contracts::canonical::unhex(
            request["permit_hex"].as_str().ok_or_else(|| LaunchFailure::fixed("launcher_start_validation", "invalid_request"))?,
        ).map_err(LaunchFailure::at("launcher_start_validation"))?,
        "t1",
        true,
    ).map_err(LaunchFailure::at("launcher_start_validation"))?;
    let consumption = climax_contracts::wire::decode(
        &climax_contracts::canonical::unhex(
            request["consumption_hex"]
                .as_str()
                .ok_or_else(|| LaunchFailure::fixed("launcher_start_validation", "invalid_request"))?,
        ).map_err(LaunchFailure::at("launcher_start_validation"))?,
        "consumption",
        true,
    ).map_err(LaunchFailure::at("launcher_start_validation"))?;
    contract::validate_evidence(
        &start,
        &request["context"],
        plan.value(),
        permit.value(),
        consumption.value(),
        request["command_index"].as_u64().ok_or_else(|| LaunchFailure::fixed("launcher_start_validation", "invalid_request"))? as usize,
    )
    .map_err(LaunchFailure::at("launcher_start_validation"))?;
    contract::validate_current_evidence(&start, binding.value()).map_err(LaunchFailure::at("launcher_start_validation"))?;
    binding.check().map_err(LaunchFailure::at("launcher_start_validation"))?;
    need(
        start["request_sha256"] == raw_digest(&sealed),
        "workload_start_authentication",
    ).map_err(LaunchFailure::at("launcher_start_validation"))?;
    stream.set_nonblocking(true).map_err(LaunchFailure::io_at("launcher_start_validation"))?;
    let control = Control {
        stream: RefCell::new(stream),
        state: RefCell::new(State {
            bytes: vec![],
            completion: None,
        }),
        start: start.clone(),
    };
    Ok((child, control, start))
}
struct State {
    bytes: Vec<u8>,
    completion: Option<Value>,
}
pub struct Control {
    stream: RefCell<UnixStream>,
    state: RefCell<State>,
    start: Value,
}
impl Control {
    pub fn poll(&self) -> Result<Option<Value>> {
        let mut state = self.state.borrow_mut();
        if state.completion.is_some() {
            return Ok(state.completion.clone());
        }
        let mut bytes = [0u8; 4096];
        let mut stream = self.stream.borrow_mut();
        loop {
            match stream.read(&mut bytes) {
                Ok(0) => return Err("outcome_unknown".into()),
                Ok(n) => {
                    state.bytes.extend_from_slice(&bytes[..n]);
                    need(state.bytes.len() <= contract::MAX + 4, "workload_frame")?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(err(e)),
            }
            if state.bytes.len() >= 4 {
                let size = u32::from_be_bytes(state.bytes[..4].try_into().unwrap()) as usize;
                need(size > 0 && size <= contract::MAX, "workload_frame")?;
                if state.bytes.len() >= size + 4 {
                    need(state.bytes.len() == size + 4, "workload_frame")?;
                    let value = climax_ipc::decode(&state.bytes[4..])?;
                    contract::validate_completion(&value, &self.start).map_err(err)?;
                    state.completion = Some(value);
                    return Ok(state.completion.clone());
                }
            }
        }
        Ok(None)
    }
    pub(super) fn stop_stream(&self) -> Result<UnixStream> {
        self.stream.borrow().try_clone().map_err(err)
    }
    pub fn stop(&self) -> Result<()> {
        if self.poll()?.is_some() {
            return Ok(());
        }
        self.stream.borrow_mut().write_all(b"T").map_err(err)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn start() -> Value {
        json!({"request_sha256":"a".repeat(64),"pid":42,"start_ticks":123})
    }
    fn complete() -> Value {
        json!({"schema":"climax.workload-completion/1","request_sha256":"a".repeat(64),"pid":42,"start_ticks":123,"exit":"zero","exit_code":0,"cleanup":"proven","residue":"none","stop_requested":false,"signal_rounds":1,"reason":"exit"})
    }
    fn pair() -> (Control, UnixStream) {
        let (a, b) = UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        (
            Control {
                stream: RefCell::new(a),
                state: RefCell::new(State {
                    bytes: vec![],
                    completion: None,
                }),
                start: start(),
            },
            b,
        )
    }
    #[test]
    fn launch_failure_private_frame_is_validated_without_reading_workload_stderr() {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        let refusal = json!({"schema":contract::LAUNCH_REFUSAL_SCHEMA,
            "stage":"launcher_spawn","category":"os_error","errno":libc::EACCES});
        let raw = canonical(&refusal).unwrap();
        writer.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
        writer.write_all(&raw).unwrap();
        assert_eq!(read_start_frame(&mut reader).unwrap_err(),
            LaunchFailure::launcher("launcher_spawn", "os_error", Some(libc::EACCES)));
        let mut malformed = refusal;
        malformed["category"] = json!("private-token");
        let raw = canonical(&malformed).unwrap();
        writer.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
        writer.write_all(&raw).unwrap();
        assert_eq!(read_start_frame(&mut reader).unwrap_err(),
            LaunchFailure::fixed("launcher_start_frame", "invalid_refusal"));
        let positive = json!({"schema":"climax.workload-start/2"});
        let raw = canonical(&positive).unwrap();
        writer.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
        writer.write_all(&raw).unwrap();
        assert_eq!(read_start_frame(&mut reader).unwrap(), positive);
        // A transport loss is not an authenticated refusal.
        drop(writer);
        assert_eq!(read_start_frame(&mut reader).unwrap_err(),
            LaunchFailure::fixed("launcher_start_frame", "unexpected_eof"));
    }

    #[test]
    fn no_birth_requires_exact_private_frame_eof_and_reaped_launcher() {
        // A real child and socket pair exercise the same exit and EOF checks.
        // The launcher itself is covered separately at its last spawn gate.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _entered = rt.enter();
        let request = b"sealed-plan-permit-consumption-index";
        let proof = json!({"schema":contract::NO_BIRTH_SCHEMA,"request_sha256":raw_digest(request),
            "refusal":{"schema":contract::LAUNCH_REFUSAL_SCHEMA,"stage":"launcher_pre_spawn",
                       "category":"deadline_expired","errno":null}});
        let check = |reply: &Value, bytes: &[u8], exit: &str, tail: &[u8]| {
            let (mut reader, mut writer) = UnixStream::pair().unwrap();
            let raw = canonical(reply).unwrap();
            writer.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
            writer.write_all(&raw).unwrap();
            writer.write_all(tail).unwrap();
            drop(writer);
            let mut child = Command::new("/bin/sh").args(["-c",exit]).spawn().unwrap();
            let frame = read_start_frame(&mut reader).unwrap();
            let result = check_no_birth(&mut reader, &frame, bytes, &mut child);
            rt.block_on(child.wait()).unwrap();
            result.excluded()
        };
        assert!(check(&proof, request, "exit 125", &[]));
        assert!(!check(&proof, b"other-index", "exit 125", &[]));
        assert!(!check(&proof, request, "exit 0", &[]));
        assert!(!check(&proof, request, "exit 125", &[1]));
        let mut stale = proof.clone();
        stale["refusal"]["stage"] = json!("launcher_post_spawn");
        assert!(!check(&stale, request, "exit 125", &[]));
        let mut extra = proof.clone();
        extra["extra"] = json!(true);
        assert!(!check(&extra, request, "exit 125", &[]));
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(&[0, 0, 0, 50, 123]).unwrap();
        drop(writer);
        assert!(!read_start_frame(&mut reader).unwrap_err().excluded());
    }

    #[test]
    fn completion_requires_authenticated_exact_attempt_and_full_frame() {
        let (c, mut peer) = pair();
        let raw = canonical(&complete()).unwrap();
        peer.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
        peer.write_all(&raw[..5]).unwrap();
        assert!(c.poll().unwrap().is_none());
        peer.write_all(&raw[5..]).unwrap();
        assert_eq!(c.poll().unwrap(), Some(complete()));
        drop(peer);
        assert!(c.poll().unwrap().is_some());
    }
    #[test]
    fn helper_loss_and_unknown_cleanup_cannot_settle() {
        let (c, peer) = pair();
        drop(peer);
        assert!(c.poll().is_err());
        let (c, mut peer) = pair();
        let mut bad = complete();
        bad["pid"] = json!(43);
        let raw = canonical(&bad).unwrap();
        peer.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
        peer.write_all(&raw).unwrap();
        assert!(c.poll().is_err());
    }
    #[test]
    fn workspace_suitability_is_selected_at_admission() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let path = Path::new(&std::env::var_os("CLIMAX_TEST_ROOT").unwrap()).join(format!("selected-ws-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let m = std::fs::metadata(&path).unwrap();
        let target = json!({"uid":m.uid(),"gid":m.gid(),"workspace":{"path":path,"device":m.dev(),"inode":m.ino()}});
        DeploymentBinding::check_workspace(&target).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(DeploymentBinding::check_workspace(&target).is_err());
        std::fs::remove_dir(&path).unwrap();
    }
    #[test]
    fn held_file_and_ancestor_replacements_fail_before_a_consuming_callback() {
        use std::{
            fs,
            os::unix::fs::{DirBuilderExt, PermissionsExt},
        };
        let base = std::path::PathBuf::from(
            std::env::var_os("CLIMAX_TEST_ROOT").expect("private test root"),
        );
        let directory = base.join(format!("deployment-pins-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let path = directory.join("policy");
        fs::write(&path, b"first deployment").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let pin = PinnedPath::pin(&path, File::open(&path).unwrap()).unwrap();
        pin.check().unwrap();
        let replacement = directory.join("replacement");
        fs::write(&replacement, b"first deployment").unwrap();
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
        fs::rename(replacement, &path).unwrap();
        let mut consumed = 0;
        let result = (|| -> Result<()> {
            pin.check()?;
            consumed += 1;
            Ok(())
        })();
        assert!(result.is_err());
        assert_eq!(consumed, 0);
        let pin = PinnedPath::pin(&path, File::open(&path).unwrap()).unwrap();
        fs::write(&path, b"changed deployment").unwrap();
        assert!(pin.check().is_err());
        let pin = PinnedPath::pin(&path, File::open(&path).unwrap()).unwrap();
        let old = base.join(format!("deployment-old-{}", std::process::id()));
        fs::rename(&directory, &old).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        fs::write(&path, b"changed deployment").unwrap();
        assert!(pin.check().is_err());
        fs::remove_dir_all(directory).unwrap();
        fs::remove_dir_all(old).unwrap();
    }

    #[test]
    fn hardlinked_runtime_pin_rejects_alias_mutation_and_link_or_inode_changes() {
        use std::{fs, os::unix::fs::{DirBuilderExt, PermissionsExt}};
        let base = std::path::PathBuf::from(std::env::var_os("CLIMAX_TEST_ROOT").unwrap());
        let directory = base.join(format!("runtime-pins-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&directory).unwrap();
        let path = directory.join("runtime");
        let alias = directory.join("package-alias");
        let original = b"first runtime";
        fs::write(&path, original).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::hard_link(&path, &alias).unwrap();
        let pin = PinnedPath::pin(&path, File::open(&path).unwrap()).unwrap();
        assert_eq!(raw_digest(&pin.bytes(1024).unwrap()), raw_digest(original));
        let added = directory.join("new-alias");
        fs::hard_link(&path, &added).unwrap();
        assert!(pin.check().is_err());
        fs::remove_file(added).unwrap();
        let pin = PinnedPath::pin(&path, File::open(&path).unwrap()).unwrap();
        fs::remove_file(&alias).unwrap();
        assert!(pin.check().is_err());
        fs::hard_link(&path, &alias).unwrap();
        let pin = PinnedPath::pin(&path, File::open(&path).unwrap()).unwrap();
        fs::write(&alias, b"other runtime").unwrap(); // Same length, different bytes.
        let mut consumed = false;
        let admitted = (|| -> Result<()> {
            need(raw_digest(&pin.bytes(1024)?) == raw_digest(original), "workload_host_runtime_changed")?;
            consumed = true;
            Ok(())
        })();
        assert!(admitted.is_err());
        assert!(!consumed);
        let pin = PinnedPath::pin(&path, File::open(&path).unwrap()).unwrap();
        fs::set_permissions(&alias, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(pin.check().is_err());
        fs::set_permissions(&alias, fs::Permissions::from_mode(0o644)).unwrap();
        let pin = PinnedPath::pin(&path, File::open(&path).unwrap()).unwrap();
        let replacement = directory.join("replacement");
        fs::write(&replacement, b"other runtime").unwrap();
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o644)).unwrap();
        fs::rename(replacement, &path).unwrap();
        assert!(pin.check().is_err());
        fs::remove_dir_all(directory).unwrap();
    }
}
