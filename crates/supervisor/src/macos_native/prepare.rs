use super::running::Running;
use crate::launch_failure::{LaunchFailure, LaunchResult};
use crate::{Result, err, model::SyntheticContext, need, number, text};
use climax_contracts::{canonical::raw_digest, schema::Record};
use rustix::process::{Resource, Rlimit};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Stdio,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::process::Command;

const MAX_EXECUTABLE: usize = 67_108_864;
const QUALIFICATION_MARKER: &[u8] = b"Climax M11 GitHub Actions native qualification only\n";

pub(crate) fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(err)?
        .as_millis()
        .try_into()
        .map_err(err)
}

pub(crate) fn root_identity(path: &Path) -> Result<String> {
    let m = fs::symlink_metadata(path).map_err(err)?;
    need(
        m.is_dir() && !m.file_type().is_symlink(),
        "root_identity_invalid",
    )?;
    Ok(raw_digest(format!("{}:{}", m.dev(), m.ino()).as_bytes()))
}

pub(crate) fn initialize() -> Result<()> {
    need(
        !rustix::process::getuid().is_root()
            && rustix::process::getuid() == rustix::process::geteuid()
            && rustix::process::getgid() == rustix::process::getegid(),
        "nonprivileged_only",
    )
}

fn read_limited(file: &File, limit: usize) -> Result<Vec<u8>> {
    let mut file = file.try_clone().map_err(err)?;
    file.seek(SeekFrom::Start(0)).map_err(err)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    need(bytes.len() <= limit, "bounds_exceeded")?;
    Ok(bytes)
}

fn pinned_regular(path: &Path, executable: bool) -> Result<(File, Value)> {
    need(path.is_absolute(), "unready")?;
    need(fs::canonicalize(path).map_err(err)? == path, "unready")?;
    let expected = fs::symlink_metadata(path).map_err(err)?;
    let owner = rustix::process::geteuid().as_raw();
    need(
        expected.is_file()
            && !expected.file_type().is_symlink()
            && expected.nlink() == 1
            && expected.uid() == owner
            && expected.mode() & 0o6000 == 0
            && (!executable || expected.mode() & 0o111 != 0)
            && expected.len() <= MAX_EXECUTABLE as u64,
        "unready",
    )?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(err)?;
    let actual = file.metadata().map_err(err)?;
    need(
        actual.dev() == expected.dev()
            && actual.ino() == expected.ino()
            && actual.len() == expected.len(),
        "binding_mismatch",
    )?;
    let bytes = read_limited(&file, MAX_EXECUTABLE)?;
    need(bytes.len() as u64 == actual.len(), "binding_mismatch")?;
    Ok((
        file,
        json!({
            "device":actual.dev(),
            "inode":actual.ino(),
            "mode":actual.mode(),
            "sha256":raw_digest(&bytes)
        }),
    ))
}

pub(crate) fn open_regular(path: &Path) -> Result<File> {
    Ok(pinned_regular(path, false)?.0)
}

fn verify_pinned(path: &Path, held: &File, identity: &Value, executable: bool) -> Result<()> {
    let (fresh, current) = pinned_regular(path, executable)?;
    let held_meta = held.metadata().map_err(err)?;
    let fresh_meta = fresh.metadata().map_err(err)?;
    need(
        current == *identity
            && held_meta.dev() == fresh_meta.dev()
            && held_meta.ino() == fresh_meta.ino(),
        "binding_mismatch",
    )
}

fn open_cwd(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(err)
}

#[cfg(feature = "m11-native-qualification-fixture")]
fn candidate_preflight(
    installation: &climax_macos::Installation,
    ctx: &SyntheticContext,
) -> Result<()> {
    let qualification = climax_macos::qualification().map_err(err)?;
    need(
        qualification["status"] == "unqualified"
            && installation.value()["policy"]["profile"] == climax_macos::HOST_USER,
        "macos_unqualified_target",
    )?;
    let root = Path::new(ctx.root());
    need(
        fs::read(root.join("TASK-OWNED-M11")).map_err(err)? == QUALIFICATION_MARKER,
        "not_m11_native_qualification",
    )?;
    let measured = climax_macos::measure().map_err(err)?;
    let version = measured["target"]["version"]
        .as_str()
        .ok_or("macos_unqualified_target")?;
    let major = version
        .split('.')
        .next()
        .ok_or("macos_unqualified_target")?
        .parse::<u32>()
        .map_err(err)?;
    need(
        major >= 26
            && measured["target"]["arch"] == "arm64"
            && measured == installation.value()["measured"],
        "macos_unqualified_target",
    )?;
    let identity = &measured["identity"];
    let uid = identity["uid"]
        .as_u64()
        .ok_or("macos_identity_unavailable")? as u32;
    need(
        uid != 0 && installation.value()["run_as"]["ref"] == format!("uid-{uid}"),
        "macos_run_as_mismatch",
    )?;
    let service = &installation.value()["service"];
    need(
        service["expected_uid"] == identity["uid"] && service["expected_gid"] == identity["gid"],
        "macos_service_identity_changed",
    )?;
    let service_path = Path::new(
        service["binary_path"]
            .as_str()
            .ok_or("macos_service_identity_invalid")?,
    );
    let (_, current_service) = pinned_regular(service_path, true)?;
    need(
        current_service == service["binary_identity"],
        "macos_service_identity_changed",
    )?;
    let keychain = &service["keychain"];
    let keychain_path = Path::new(
        keychain["path"]
            .as_str()
            .ok_or("macos_keychain_identity_invalid")?,
    );
    let metadata = fs::symlink_metadata(keychain_path).map_err(err)?;
    need(
        fs::canonicalize(keychain_path).map_err(err)? == keychain_path
            && metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.nlink() == 1
            && metadata.uid() == uid
            && metadata.mode() & 0o077 == 0
            && metadata.dev() == keychain["device"].as_u64().unwrap_or(u64::MAX)
            && metadata.ino() == keychain["inode"].as_u64().unwrap_or(u64::MAX)
            && raw_digest(keychain_path.as_os_str().as_encoded_bytes()) == keychain["path_digest"],
        "macos_keychain_identity_changed",
    )?;
    Ok(())
}

struct NativeCommand {
    path: PathBuf,
    file: File,
    identity: Value,
    argv: Vec<String>,
}

pub struct Prepared {
    commands: Vec<NativeCommand>,
    cwd_path: PathBuf,
    cwd: File,
    cwd_identity: String,
    environment: Vec<(String, String)>,
    stdin: Vec<u8>,
    limits: Value,
    deadline: crate::launch_deadline::LaunchDeadline,
}

impl Prepared {
    pub fn new(plan: &Record, ctx: &SyntheticContext, stdin: &[u8]) -> Result<Self> {
        let p = plan.value();
        let limits = &p["bounds"]["limits"];
        let deadline = crate::launch_deadline::LaunchDeadline::new(
            number(&p["bounds"]["lifetime"]["deadline_ms"]), number(&limits["wall_ms"]))?;
        need(
            ctx.linux.is_none(),
            "linux_installation_unavailable_on_macos",
        )?;
        let installation = ctx.macos.as_ref().ok_or("macos_installation_required")?;
        installation.bind(plan).map_err(err)?;
        match installation.preflight() {
            Ok(()) => {}
            Err(error) => {
                #[cfg(feature = "m11-native-qualification-fixture")]
                {
                    let _ = error;
                    candidate_preflight(installation, ctx)?;
                }
                #[cfg(not(feature = "m11-native-qualification-fixture"))]
                return Err(err(error));
            }
        }
        let inv = &p["invocation"];
        need(
            ctx.value()["run_as"] == format!("uid-{}", rustix::process::geteuid().as_raw())
                && number(&limits["pids"]) == 1,
            "macos_direct_process_boundary_required",
        )?;
        need(
            inv["environment"].as_array().is_some_and(|items| {
                items.len() <= 128 && items.iter().all(|v| v["kind"] == "literal")
            }),
            "unready",
        )?;
        crate::storage::check_root(Path::new(ctx.root()))?;
        let cwd_path = PathBuf::from(ctx.root());
        need(
            inv["cwd"]["path"] == ctx.root()
                && inv["cwd"]["root_identity"] == root_identity(&cwd_path)?,
            "binding_mismatch",
        )?;
        let cwd = open_cwd(&cwd_path)?;
        let cwd_meta = cwd.metadata().map_err(err)?;
        let cwd_identity = raw_digest(format!("{}:{}", cwd_meta.dev(), cwd_meta.ino()).as_bytes());
        need(
            inv["cwd"]["root_identity"] == cwd_identity,
            "binding_mismatch",
        )?;

        let commands = inv["commands"].as_array().ok_or("schema_invalid")?;
        need(commands.len() == 1, "macos_single_process_required")?;
        let c = &commands[0];
        need(c["kind"] == "exec", "macos_direct_exec_only")?;
        let path = PathBuf::from(text(&c["executable"]));
        need(path.starts_with(ctx.root()), "unready")?;
        let (file, identity) = pinned_regular(&path, true)?;
        need(
            c["executable_digest"] == identity["sha256"],
            "binding_mismatch",
        )?;
        let argv = c["argv"]
            .as_array()
            .ok_or("schema_invalid")?
            .iter()
            .map(|v| v.as_str().map(ToOwned::to_owned).ok_or("schema_invalid"))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        need(!argv.is_empty() && argv.len() <= 256, "bounds_exceeded")?;

        let input = if inv["stdin"]["kind"] == "none" {
            need(stdin.is_empty(), "binding_mismatch")?;
            Vec::new()
        } else {
            need(
                number(&inv["stdin"]["size"]) == stdin.len() as u64
                    && inv["stdin"]["content_digest"] == raw_digest(stdin),
                "binding_mismatch",
            )?;
            stdin.to_vec()
        };
        let environment = inv["environment"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| (text(&v["name"]).to_owned(), text(&v["value"]).to_owned()))
            .collect();
        Ok(Self {
            commands: vec![NativeCommand {
                path,
                file,
                identity,
                argv,
            }],
            cwd_path,
            cwd,
            cwd_identity,
            environment,
            stdin: input,
            limits: limits.clone(),
            deadline,
        })
    }

    pub fn len(&self) -> usize {
        self.commands.len()
    }
    pub fn execution_deadline(&self) -> std::time::Instant { self.deadline.running_until() }

    pub fn spawn(&mut self, index: usize, fail_setup: bool) -> LaunchResult<Running> {
        self.deadline.check().map_err(LaunchFailure::at("native_deadline"))?;
        let c = self.commands.get(index).ok_or_else(|| LaunchFailure::fixed("native_prepare", "invalid_transition"))?;
        need(!fail_setup, "synthetic_native_identity_failure").map_err(LaunchFailure::at("native_prepare"))?;
        verify_pinned(&c.path, &c.file, &c.identity, true).map_err(LaunchFailure::at("native_prepare"))?;
        let path_cwd = fs::symlink_metadata(&self.cwd_path).map_err(LaunchFailure::io_at("native_prepare"))?;
        let held_cwd = self.cwd.metadata().map_err(LaunchFailure::io_at("native_prepare"))?;
        need(
            !path_cwd.file_type().is_symlink()
                && path_cwd.dev() == held_cwd.dev()
                && path_cwd.ino() == held_cwd.ino()
                && self.cwd_identity
                    == raw_digest(format!("{}:{}", path_cwd.dev(), path_cwd.ino()).as_bytes()),
            "binding_mismatch",
        ).map_err(LaunchFailure::at("native_prepare"))?;

        let mut command = Command::new(&c.path);
        command.as_std_mut().arg0(&c.argv[0]);
        command.args(&c.argv[1..]);
        command
            .current_dir(&self.cwd_path)
            .env_clear()
            .envs(self.environment.iter().map(|(k, v)| (k, v)))
            .stdin(if self.stdin.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        configure_child(&mut command, &self.limits).map_err(LaunchFailure::at("native_prepare"))?;
        self.deadline.check().map_err(LaunchFailure::at("native_deadline"))?;
        let child = command.spawn().map_err(LaunchFailure::io_at("native_spawn"))?;
        let pid = child.id().ok_or_else(|| LaunchFailure::fixed("native_post_spawn", "native_pid_missing"))?;
        verify_pinned(&c.path, &c.file, &c.identity, true).map_err(LaunchFailure::at("native_identity"))?;
        let measured = climax_macos::measure().map_err(LaunchFailure::at("native_identity"))?;
        let identity = json!({
            "platform":"darwin",
            "pid":pid,
            "supervisor_pid":std::process::id(),
            "process_group":pid,
            "launch_ms":now_ms().map_err(LaunchFailure::at("native_identity"))?,
            "executable_digest":c.identity["sha256"],
            "executable_device":c.identity["device"],
            "executable_inode":c.identity["inode"],
            "cwd_identity":self.cwd_identity,
            "uid":measured["identity"]["uid"],
            "gid":measured["identity"]["gid"],
            "groups":measured["identity"]["groups"]
        });
        Running::new(
            child,
            i32::try_from(pid).map_err(LaunchFailure::at("native_post_spawn"))?,
            identity,
            self.stdin.clone(),
        ).map_err(LaunchFailure::at("native_post_spawn"))
    }
}

/// Child-local Darwin limits only. This does not attempt Linux no-new-privs,
/// PDEATHSIG, seccomp, namespaces, cgroups or an OCI boundary.
#[allow(unsafe_code)]
fn configure_child(command: &mut Command, limits: &Value) -> Result<()> {
    let parent = std::process::id() as libc::pid_t;
    let resources = [
        (
            Resource::Cpu,
            number(&limits["cpu_ms"]).div_ceil(1000).max(1),
        ),
        (Resource::As, number(&limits["memory_bytes"])),
        (Resource::Nofile, number(&limits["open_files"])),
        (Resource::Nproc, 1),
        (Resource::Fsize, number(&limits["disk_bytes"])),
        (Resource::Core, 0),
    ];
    unsafe {
        command.pre_exec(move || {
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
            Ok(())
        });
    }
    Ok(())
}
