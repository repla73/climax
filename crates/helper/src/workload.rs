//! Separated-workload contract and one-shot launcher. This is NOT the M09
//! simulated helper. Root installation and kernel qualification are separate.
//! No caller-selected policy path, root command, shell fallback, or daemon API.
use crate::{Result, need};
use climax_contracts::{
    canonical::{canonical, raw_digest, unhex},
    wire::{decode, digest, validate},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Component, Path},
};
pub const PROFILE: &[u8] = climax_ipc::platform::SEPARATED_PROFILE;
pub const PROFILE_REF: &str = "climax-separated-workload-verity-v1";
pub const LAUNCHER: &str = "/usr/libexec/climax/climax-workload-launcher";
pub const POLICY: &str = "/etc/climax/workload-launcher.json";
pub const MAX: usize = 1_048_576;
fn keys(v: &Value, names: &[&str]) -> Result<()> {
    let object = v.as_object().ok_or("workload_schema")?;
    need(
        object.len() == names.len() && names.iter().all(|k| object.contains_key(*k)),
        "workload_schema",
    )
}
pub fn uint(v: &Value) -> Result<u32> {
    Ok(u32::try_from(v.as_u64().ok_or("workload_integer")?)?)
}
fn absolute(v: &Value) -> Result<&Path> {
    let p = Path::new(v.as_str().ok_or("workload_path")?);
    need(
        p.is_absolute()
            && p != Path::new("/")
            && p.components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "workload_path",
    )?;
    need(
        p.components().collect::<std::path::PathBuf>().as_os_str() == p.as_os_str()
            && !v.as_str().unwrap().contains('\0'),
        "workload_path",
    )?;
    Ok(p)
}
fn hash(v: &Value) -> Result<String> {
    Ok(raw_digest(&canonical(v)?))
}

/// Current kernel evidence, never a durable material identity. Read only the
/// fdinfo of a still-held descriptor, with bounded, unique mount-ID parsing.
fn parse_material_mount_id(raw: &str) -> Result<String> {
    need(raw.len() <= 4096, "workload_mount_bounds")?;
    need(raw.lines().all(|line| !line.trim_start().starts_with("mnt_id") || line.starts_with("mnt_id:")), "workload_mount_id")?;
    let mut ids = raw.lines().filter_map(|line| line.strip_prefix("mnt_id:"));
    let id = ids.next().ok_or("workload_mount_id")?.trim_matches([' ', '\t']);
    let number = id.parse::<u64>()?;
    need(number > 0 && number.to_string() == id && ids.next().is_none(), "workload_mount_id")?;
    Ok(id.to_owned())
}

fn material_boot_id(raw: &str) -> Result<&str> {
    let id = raw.strip_suffix('\n').unwrap_or(raw);
    need(id.len() == 36 && id.bytes().enumerate().all(|(i, b)| {
        if [8, 13, 18, 23].contains(&i) { b == b'-' }
        else { b.is_ascii_digit() || (b'a'..=b'f').contains(&b) }
    }), "workload_material_boot")?;
    Ok(id)
}

pub fn current_material_mount(file: &File) -> Result<Value> {
    use std::{io::Read, os::fd::AsRawFd};
    fn bounded(path: &str, limit: u64) -> Result<String> {
        let mut bytes = Vec::new();
        File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
        need(bytes.len() as u64 <= limit, "workload_mount_bounds")?;
        Ok(String::from_utf8(bytes)?)
    }
    let info = bounded(&format!("/proc/self/fdinfo/{}", file.as_raw_fd()), 4096)?;
    let boot = bounded("/proc/sys/kernel/random/boot_id", 128)?;
    Ok(json!({"device":file.metadata()?.dev(), "mount_id":parse_material_mount_id(&info)?,
        "boot_id":material_boot_id(&boot)?}))
}

/// Project fresh descriptor evidence to the explicitly versioned stable
/// identity. Full device checks stay in descriptor pins and current observations.
pub fn stable_material_identity(current: &Value, uuid: &Value) -> Result<Value> {
    keys(current, &["device", "inode", "uid", "gid", "mode"])?;
    for key in ["device", "inode", "uid", "gid", "mode"] {
        validate(&current[key], "uint")?;
    }
    need(current["inode"].as_u64().is_some_and(|n| n > 0), "workload_material_inode")?;
    let uuid = uuid.as_str().ok_or("workload_material_uuid")?;
    need(uuid.len() == 32 && uuid.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "workload_material_uuid")?;
    Ok(json!({"filesystem_uuid":uuid, "inode":current["inode"], "uid":current["uid"],
        "gid":current["gid"], "mode":current["mode"]}))
}

/// Internal consistency only: historical receipts never depend on today's boot.
pub fn validate_stable_material_observation(value: &Value) -> Result<()> {
    keys(value, &["schema", "binding", "filesystem_uuid", "generation", "object", "measured_verity_digest", "mount"])?;
    let b = &value["binding"];
    need(value["schema"] == "climax.execution-observation/2" && b["schema"] == "climax.execution-binding/2", "workload_material_version")?;
    keys(b, &["schema", "store_id", "generation_id", "generation_sha256", "candidate_sha256", "activation_sha256",
        "object_id", "policy_sha256", "filesystem_uuid", "physical_generation", "physical_object",
        "source_sha256", "source_size", "role", "verity", "verity_digest"])?;
    let mount = &value["mount"];
    keys(mount, &["device", "mount_id", "boot_id"])?;
    let id = mount["mount_id"].as_str().ok_or("workload_mount_id")?;
    need(id.len() <= 20 && parse_material_mount_id(&format!("mnt_id:{id}"))? == id, "workload_mount_id")?;
    let boot = mount["boot_id"].as_str().ok_or("workload_material_boot")?;
    need(material_boot_id(boot)? == boot, "workload_material_boot")?;
    validate(&mount["device"], "uint")?;
    need(value["filesystem_uuid"] == b["filesystem_uuid"]
        && value["generation"]["device"] == mount["device"] && value["object"]["device"] == mount["device"]
        && stable_material_identity(&value["generation"], &value["filesystem_uuid"])? == b["physical_generation"]
        && stable_material_identity(&value["object"], &value["filesystem_uuid"])? == b["physical_object"]
        && b["physical_generation"]["mode"] == 0o700 && b["physical_object"]["mode"] == 0o555
        && value["measured_verity_digest"] == b["verity_digest"], "workload_material_observation")
}
fn target(t: &Value) -> Result<()> {
    keys(
        t,
        &[
            "principal",
            "run_as",
            "uid",
            "gid",
            "groups",
            "workspace",
            "control_roots",
        ],
    )?;
    // Native workload identity is a subject, not a complete principal record.
    // Dispatch the exact declared subject version; both shapes remain closed.
    if t["principal"]["schema"] == "climax.native-subject/1" {
        climax_contracts::native::validate(&t["principal"], "native-subject")?;
    } else {
        climax_contracts::schema::validate(&t["principal"], "principal")?;
    }
    keys(&t["run_as"], &["ref", "generation"])?;
    validate(&t["run_as"]["ref"], "id")?;
    validate(&t["run_as"]["generation"], "generation")?;
    let uid = uint(&t["uid"])?;
    let gid = uint(&t["gid"])?;
    need(
        uid != 0 && gid != 0 && t["run_as"]["ref"] == format!("uid-{uid}"),
        "workload_identity",
    )?;
    // No ambient group memberships. Cross-principal GID reuse is also rejected.
    need(t["groups"] == json!([]), "workload_groups")?;
    keys(&t["workspace"], &["path", "device", "inode"])?;
    let workspace = absolute(&t["workspace"]["path"])?;
    validate(&t["workspace"]["device"], "uint")?;
    validate(&t["workspace"]["inode"], "positive")?;
    let roots = t["control_roots"].as_array().ok_or("workload_roots")?;
    need(!roots.is_empty() && roots.len() <= 32, "workload_roots")?;
    let mut unique = BTreeSet::new();
    for root in roots {
        let p = absolute(root)?;
        need(
            !p.starts_with(workspace) && !workspace.starts_with(p) && unique.insert(p),
            "workload_root_overlap",
        )?;
    }
    Ok(())
}
pub fn validate_context(v: &Value) -> Result<()> {
    keys(v, &["schema", "profile_sha256", "target"])?;
    need(
        v["schema"] == "climax.workload-context/2" && v["profile_sha256"] == raw_digest(PROFILE),
        "workload_version",
    )?;
    target(&v["target"])
}
pub fn validate_policy(v: &Value) -> Result<()> {
    keys(
        v,
        &[
            "schema",
            "generation",
            "release_sha256",
            "profile_sha256",
            "launcher_sha256",
            "supervisors",
            "targets",
            "host_runtime",
        ],
    )?;
    need(
        v["schema"] == "climax.workload-launcher-policy/2"
            && v["profile_sha256"] == raw_digest(PROFILE),
        "workload_policy_version",
    )?;
    validate(&v["generation"], "generation")?;
    validate(&v["release_sha256"], "digest")?;
    validate(&v["launcher_sha256"], "digest")?;
    let peers = v["supervisors"].as_array().ok_or("workload_peers")?;
    need(!peers.is_empty() && peers.len() <= 16, "workload_peers")?;
    let selected_image = peers[0]["image_sha256"].clone();
    let mut controls = BTreeSet::new();
    let mut groups = BTreeSet::new();
    let mut pins = BTreeSet::new();
    for p in peers {
        keys(p, &["uid", "gid", "image_sha256"])?;
        let uid = uint(&p["uid"])?;
        let gid = uint(&p["gid"])?;
        need(uid != 0 && gid != 0, "workload_control_identity")?;
        validate(&p["image_sha256"], "digest")?;
        need(
            p["image_sha256"] == selected_image,
            "workload_mixed_supervisor_images",
        )?;
        need(pins.insert(hash(p)?), "workload_duplicate_peer")?;
        controls.insert(uid);
        groups.insert(gid);
    }
    let targets = v["targets"].as_array().ok_or("workload_targets")?;
    need(
        !targets.is_empty() && targets.len() <= 64,
        "workload_targets",
    )?;
    let mut uids = BTreeSet::new();
    let mut gids = BTreeSet::new();
    let mut principals = BTreeSet::new();
    let mut workspaces: Vec<&Path> = vec![];
    for t in targets {
        target(t)?;
        let uid = uint(&t["uid"])?;
        let gid = uint(&t["gid"])?;
        need(
            !controls.contains(&uid)
                && !groups.contains(&gid)
                && uids.insert(uid)
                && gids.insert(gid)
                && principals.insert(hash(&t["principal"])?),
            "workload_principal_collision",
        )?;
        let workspace = absolute(&t["workspace"]["path"])?;
        need(
            workspaces
                .iter()
                .all(|p| !workspace.starts_with(p) && !p.starts_with(workspace)),
            "workload_workspace_overlap",
        )?;
        workspaces.push(workspace);
    }
    let runtime = v["host_runtime"].as_array().ok_or("workload_runtime")?;
    need(
        !runtime.is_empty() && runtime.len() <= 128,
        "workload_runtime",
    )?;
    let mut paths = BTreeSet::new();
    for file in runtime {
        keys(file, &["path", "sha256"])?;
        need(
            paths.insert(absolute(&file["path"])?),
            "workload_runtime_duplicate",
        )?;
        validate(&file["sha256"], "digest")?;
    }
    Ok(())
}
/// These are recorded measurements, never an authorization supplied by a caller.
/// Only the current root policy and independently measured peer can produce a
/// live binding. Replay checks their shape without reopening an old deployment.
pub fn validate_deployment(v: &Value) -> Result<()> {
    keys(
        v,
        &[
            "schema",
            "release_sha256",
            "policy_sha256",
            "launcher_sha256",
            "supervisor_image_sha256",
            "supervisor_uid",
            "supervisor_gid",
        ],
    )?;
    need(
        v["schema"] == "climax.workload-deployment/1",
        "workload_version",
    )?;
    for name in [
        "release_sha256",
        "policy_sha256",
        "launcher_sha256",
        "supervisor_image_sha256",
    ] {
        validate(&v[name], "digest")?;
    }
    need(
        uint(&v["supervisor_uid"])? != 0 && uint(&v["supervisor_gid"])? != 0,
        "workload_control_identity",
    )
}
/// `image` is measured by the native owner before consumption and independently
/// from /proc/<peer>/exe by the root launcher. Policy is fixed root-owned input.
pub fn authorize_deployment(
    policy: &Value,
    context: &Value,
    uid: u32,
    gid: u32,
    image: &str,
) -> Result<Value> {
    validate_policy(policy)?;
    validate_context(context)?;
    need(
        policy["profile_sha256"] == context["profile_sha256"]
            && policy["targets"]
                .as_array()
                .unwrap()
                .contains(&context["target"]),
        "workload_policy_binding",
    )?;
    need(
        policy["supervisors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["uid"] == uid && p["gid"] == gid && p["image_sha256"] == image),
        "workload_peer_denied",
    )?;
    Ok(json!({"schema":"climax.workload-deployment/1",
        "release_sha256":policy["release_sha256"], "policy_sha256":hash(policy)?,
        "launcher_sha256":policy["launcher_sha256"], "supervisor_image_sha256":image,
        "supervisor_uid":uid, "supervisor_gid":gid}))
}
/// Fresh journal appends and the private launch channel must use this stricter
/// check in addition to structural replay validation.
pub fn validate_current_evidence(evidence: &Value, current: &Value) -> Result<()> {
    validate_deployment(current)?;
    need(
        evidence["deployment"] == *current,
        "workload_deployment_changed",
    )
}
/// Structural replay verification does not re-open today's installation.
pub fn validate_evidence(
    v: &Value,
    context: &Value,
    plan: &Value,
    permit: &Value,
    consumption: &Value,
    index: usize,
) -> Result<()> {
    validate_context(context)?;
    keys(
        v,
        &[
            "schema",
            "request_sha256",
            "deployment",
            "profile_sha256",
            "plan_digest",
            "permit_digest",
            "consumption_digest",
            "command_index",
            "target",
            "pid",
            "start_ticks",
            "denied_roots",
        ],
    )?;
    need(
        v["schema"] == "climax.workload-start/2"
            && v["profile_sha256"] == context["profile_sha256"]
            && v["target"] == context["target"]
            && v["plan_digest"] == digest("plan", plan)?
            && v["permit_digest"] == digest("permit", permit)?
            && v["consumption_digest"] == digest("consumption", consumption)?
            && v["command_index"] == index,
        "workload_evidence_binding",
    )?;
    validate(&v["request_sha256"], "digest")?;
    validate_deployment(&v["deployment"])?;
    need(
        v["deployment"]["supervisor_uid"] != context["target"]["uid"]
            && v["deployment"]["supervisor_gid"] != context["target"]["gid"],
        "workload_principal_collision",
    )?;
    validate(&v["pid"], "positive")?;
    validate(&v["start_ticks"], "positive")?;
    need(
        v["target"]["principal"] == plan["identity"]["principal"]
            && v["target"]["run_as"] == plan["identity"]["run_as"]
            && v["denied_roots"].as_array().is_some_and(|rows| {
                rows.iter().all(|p| p.is_string())
                    && context["target"]["control_roots"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|p| rows.contains(p))
            }),
        "workload_evidence_identity",
    )
}
pub fn validate_completion(v: &Value, start: &Value) -> Result<()> {
    validate(&start["request_sha256"], "digest")?;
    validate(&start["pid"], "positive")?;
    validate(&start["start_ticks"], "positive")?;
    keys(
        v,
        &[
            "schema",
            "request_sha256",
            "pid",
            "start_ticks",
            "exit",
            "exit_code",
            "cleanup",
            "residue",
            "stop_requested",
            "signal_rounds",
            "reason",
        ],
    )?;
    need(
        v["schema"] == "climax.workload-completion/1"
            && v["request_sha256"] == start["request_sha256"]
            && v["pid"] == start["pid"]
            && v["start_ticks"] == start["start_ticks"]
            && v["cleanup"] == "proven"
            && v["residue"] == "none"
            && v["stop_requested"].is_boolean()
            && v["signal_rounds"].as_u64().is_some_and(|n| n > 0)
            && ["exit", "cancel", "deadline", "owner_lost"]
                .iter()
                .any(|s| v["reason"] == *s),
        "workload_completion_binding",
    )?;
    need(
        ["zero", "nonzero", "signal"]
            .iter()
            .any(|s| v["exit"] == *s),
        "workload_exit",
    )?;
    need(
        if v["exit"] == "signal" {
            v["exit_code"].is_null()
        } else {
            v["exit_code"]
                .as_u64()
                .is_some_and(|n| n <= 255 && (n == 0) == (v["exit"] == "zero"))
        },
        "workload_exit_code",
    )
}
pub fn monotonic_ms() -> std::io::Result<u64> {
    clock_ms(rustix::time::ClockId::Monotonic)
}
fn clock_ms(clock: rustix::time::ClockId) -> std::io::Result<u64> {
    let stamp = rustix::time::clock_gettime(clock);
    u64::try_from(stamp.tv_sec).ok().and_then(|sec| sec.checked_mul(1000))
        .and_then(|ms| ms.checked_add(u64::try_from(stamp.tv_nsec).ok()? / 1_000_000))
        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))
}
pub fn boot_id() -> std::io::Result<String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let id = id.trim();
    if id.len() != 36 { return Err(std::io::Error::from_raw_os_error(libc::EINVAL)); }
    Ok(id.to_owned())
}
pub struct Verified {
    pub monotonic_end_ms: Option<u64>,
    pub plan: Value,
    pub permit: Value,
    pub consumption: Value,
    pub context: Value,
    pub deployment: Value,
    pub index: usize,
    pub observation: Value,
    pub request_sha256: String,
}
/// Authority comes from the pinned native supervisor OS peer AND the installed
/// root policy. Neither a wire digest nor merely possessing an FD authorizes it.
pub fn verify_request(
    policy: &Value,
    request: &[u8],
    uid: u32,
    gid: u32,
    image: &str,
    now: u64,
) -> Result<Verified> {
    let q = climax_contracts::canonical::parse(request)?;
    need(canonical(&q)? == request, "workload_noncanonical")?;
    let fields = ["schema", "context", "deployment", "plan_hex", "permit_hex",
        "consumption_hex", "command_index", "execution"];
    let monotonic_end_ms = match q["schema"].as_str() {
        Some("climax.workload-launch/2") => { keys(&q, &fields)?; None }
        Some("climax.workload-launch/3") => {
            let mut fields = fields.to_vec();
            fields.extend(["boot_id", "monotonic_end_ms"]);
            keys(&q, &fields)?;
            let end = q["monotonic_end_ms"].as_u64().ok_or("workload_expired")?;
            need(q["boot_id"] == boot_id()? && monotonic_ms()? < end, "workload_expired")?;
            Some(end)
        }
        _ => return Err("workload_version".into()),
    };
    let context = q["context"].clone();
    let deployment = authorize_deployment(policy, &context, uid, gid, image)?;
    need(q["deployment"] == deployment, "workload_deployment_changed")?;
    let rec = |field: &str, def| -> Result<Value> {
        Ok(decode(
            &unhex(q[field].as_str().ok_or("workload_record")?)?,
            def,
            true,
        )?
        .value()
        .clone())
    };
    let plan = rec("plan_hex", "plan")?;
    let permit = rec("permit_hex", "t1")?;
    let consumption = rec("consumption_hex", "consumption")?;
    let index = usize::try_from(q["command_index"].as_u64().ok_or("workload_index")?)?;
    let commands = plan["invocation"]["commands"]
        .as_array()
        .ok_or("workload_commands")?;
    need(
        index < commands.len() && commands.len() <= 16,
        "workload_index",
    )?;
    let t = &context["target"];
    need(
        plan["identity"]["profile"]["ref"] == PROFILE_REF
            && plan["identity"]["profile"]["policy_digest"] == raw_digest(PROFILE)
            && plan["bounds"]["profile_digest"] == raw_digest(PROFILE)
            && plan["identity"]["principal"] == t["principal"]
            && plan["identity"]["run_as"] == t["run_as"]
            && plan["bounds"]["run_as"] == t["run_as"]["ref"]
            && plan["bounds"]["native_privilege"] == "host_user"
            && plan["bounds"]["trust"] == "trusted_host"
            && plan["components"]["helper"].is_null(),
        "workload_authority",
    )?;
    need(
        plan["invocation"]["cwd"]["path"] == t["workspace"]["path"]
            && plan["invocation"]["cwd"]["root_identity"]
                == raw_digest(
                    format!("{}:{}", t["workspace"]["device"], t["workspace"]["inode"]).as_bytes(),
                ),
        "workload_cwd",
    )?;
    need(
        plan["bounds"]["acquisition"] == "denied"
            && plan["bounds"]["network"] == json!([])
            && plan["bounds"]["secrets"] == json!([])
            && plan["bounds"]["publication"].is_null()
            && plan["invocation"]["stdin"]["kind"] == "none",
        "workload_bounds",
    )?;
    for (key, limit) in [
        ("wall_ms", 10000),
        ("cpu_ms", 10000),
        ("memory_bytes", 536870912),
        ("disk_bytes", 16777216),
        ("open_files", 256),
        ("pids", 4096),
        ("stdout_bytes", 65536),
        ("stderr_bytes", 65536),
    ] {
        need(
            plan["bounds"]["limits"][key]
                .as_u64()
                .is_some_and(|n| n > 0 && n <= limit),
            "workload_limits",
        )?;
    }
    need(
        plan["bounds"]["lifetime"]["kind"] == "bounded"
            && plan["bounds"]["lifetime"]["deadline_ms"]
                .as_u64()
                .is_some_and(|n| now < n)
            && permit["not_before_ms"].as_u64().is_some_and(|n| n <= now)
            && permit["expires_ms"].as_u64().is_some_and(|n| now < n),
        "workload_expired",
    )?;
    need(
        permit["owner"] == plan["owner"]
            && permit["identity"] == plan["identity"]
            && permit["plan_digest"] == digest("plan", &plan)?
            && permit["invocation_digest"] == plan["invocation_digest"]
            && plan["invocation_digest"] == digest("invocation", &plan["invocation"])?
            && permit["endpoint"] == plan["components"]["supervisor"]
            && consumption["owner"] == plan["owner"]
            && consumption["attempt_id"] == permit["attempt_id"]
            && consumption["permit_digest"] == digest("permit", &permit)?
            && consumption["endpoint"] == permit["endpoint"]
            && consumption["possible_start"] == true,
        "workload_consumption_binding",
    )?;
    let observation = q["execution"].clone();
    let binding = &observation["binding"];
    let stable = observation["schema"] == "climax.execution-observation/2";
    if stable { validate_stable_material_observation(&observation)?; }
    need(
        observation["schema"] == if stable { "climax.execution-observation/2" } else { "climax.execution-observation/1" }
            && binding["schema"] == if stable { "climax.execution-binding/2" } else { "climax.execution-binding/1" }
            && plan["material_inputs"][index]["ref"]
                == format!("{}/{index}", if stable { "climax.execution-binding/2" } else { "climax.execution-binding/1" })
            && plan["material_inputs"][index]["digest"] == hash(binding)?
            && binding["source_sha256"] == commands[index]["executable_digest"]
            && binding["role"]
                == if commands[index]["kind"] == "exec" {
                    "executable"
                } else {
                    "interpreter"
                }
            && binding["physical_object"]["mode"] == 0o555
            && binding["physical_object"]["uid"] == uid
            && binding["physical_object"]["gid"] == gid
            && (stable || observation["object"] == binding["physical_object"])
            && observation["measured_verity_digest"] == binding["verity_digest"],
        "workload_material_binding",
    )?;
    Ok(Verified {
        monotonic_end_ms,
        plan,
        permit,
        consumption,
        context,
        deployment,
        index,
        observation,
        request_sha256: raw_digest(request),
    })
}
#[derive(Clone, Copy)]
enum ProtectedPathPurpose {
    Strict { owner: u32, directory: bool, private: bool },
    HostRuntime,
}
impl ProtectedPathPurpose {
    fn custody(self) -> (u32, bool, bool) {
        match self {
            Self::Strict { owner, directory, private } => (owner, directory, private),
            Self::HostRuntime => (0, false, false),
        }
    }
    fn leaf(self, uid: u32, mode: u32, links: u64) -> bool {
        let (owner, directory, private) = self.custody();
        uid == owner && mode & 0o022 == 0 && (!private || mode & 0o077 == 0)
            && if directory {
                mode & libc::S_IFMT == libc::S_IFDIR
            } else {
                mode & libc::S_IFMT == libc::S_IFREG
                    && match self {
                        Self::Strict { .. } => links == 1,
                        Self::HostRuntime => links > 0,
                    }
            }
    }
}
/// Every ancestor is pinned without following symlinks and checked for custody.
/// Package, policy and private state files retain exclusive single-link custody.
pub fn protected_path(path: &Path, owner: u32, directory: bool, private: bool) -> Result<File> {
    protected_path_for(path, ProtectedPathPurpose::Strict { owner, directory, private })
}
/// Root-managed OS receipt inputs may have package-manager hardlinks. This is
/// only for host_runtime entries already bound to the admitted root policy;
/// callers must still verify their bounded descriptor reads against that SHA.
pub fn protected_host_runtime_path(path: &Path) -> Result<File> {
    protected_path_for(path, ProtectedPathPurpose::HostRuntime)
}

/// Old policies can also commit a non-library executable. Only canonical OS
/// library names and the loader cache participate in functional ABI admission.
pub(crate) fn committed_runtime_files(rows:&Value) -> Result<()> {
    let abi=climax_ipc::platform::target(&climax_ipc::platform::current()?)?;
    let roots=abi["runtime_abi"]["library_roots"].as_array().ok_or("workload_runtime")?;
    for row in rows.as_array().ok_or("workload_runtime")? {
        let path=absolute(&row["path"])?;
        if path==Path::new("/etc/ld.so.cache")||roots.iter().any(|root|
            root.as_str().is_some_and(|parent|path.starts_with(parent))){continue;}
        let file=protected_host_runtime_path(path)?;
        need(raw_digest(&read_file(&file,134_217_728)?)==row["sha256"],"workload_host_runtime_changed")?;
    }
    Ok(())
}

fn protected_path_for(path: &Path, purpose: ProtectedPathPurpose) -> Result<File> {
    let (owner, directory, _) = purpose.custody();
    need(path.is_absolute(), "workload_path")?;
    let mut walked = std::path::PathBuf::from("/");
    for component in path.components().skip(1) {
        let Component::Normal(name) = component else {
            return Err("workload_path".into());
        };
        walked.push(name);
        let m = fs::symlink_metadata(&walked)?;
        let last = walked == path;
        need(
            !m.file_type().is_symlink()
                && (m.uid() == 0 || m.uid() == owner)
                && m.mode() & 0o022 == 0,
            "workload_path_custody",
        )?;
        if last {
            need(
                purpose.leaf(m.uid(), m.mode(), m.nlink()),
                "workload_path_owner",
            )?;
        } else {
            need(m.is_dir(), "workload_path_parent")?;
        }
    }
    let fd = rustix::fs::openat2(
        rustix::fs::CWD,
        path,
        rustix::fs::OFlags::PATH
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW
            | if directory {
                rustix::fs::OFlags::DIRECTORY
            } else {
                rustix::fs::OFlags::empty()
            },
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
    )?;
    let pin = File::from(fd);
    let actual = pin.metadata()?;
    need(
        purpose.leaf(actual.uid(), actual.mode(), actual.nlink()),
        "workload_path_owner",
    )?;
    let expected = fs::symlink_metadata(path)?;
    need(
        actual.dev() == expected.dev() && actual.ino() == expected.ino(),
        "workload_path_race",
    )?;
    // Reopen only the still-held inode. O_NONBLOCK prevents FIFO substitution
    // from turning metadata validation into a privileged blocking path open.
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?;
    let reopened = file.metadata()?;
    need(
        reopened.dev() == actual.dev() && reopened.ino() == actual.ino(),
        "workload_path_race",
    )?;
    Ok(file)
}

fn read_file(file: &File, limit: usize) -> Result<Vec<u8>> {
    let size = usize::try_from(file.metadata()?.len())?;
    need(size <= limit, "workload_file_bounds")?;
    let mut raw = vec![0; size];
    file.read_exact_at(&mut raw, 0)?;
    Ok(raw)
}
// Private start-channel diagnostic only. It is never start or cleanup evidence.
pub const LAUNCH_REFUSAL_SCHEMA: &str = "climax.workload-launch-refusal/1";
// Only on the inherited one-shot socket. The digest binds every byte of
// the sealed request, including T1, consumption and sequence index.
pub const NO_BIRTH_SCHEMA: &str = "climax.workload-no-birth/1";
pub const LAUNCH_REFUSAL_MAX: usize = 256;
const LAUNCH_REFUSAL_STAGES: &[&str] = &[
    "launcher_pre_spawn", "launcher_task_budget", "launcher_spawn", "launcher_post_spawn",
];
const LAUNCH_REFUSAL_CATEGORIES: &[&str] = &[
    "os_error", "deadline_expired", "owner_abandoned", "deployment_changed",
    "authority_denied", "material_rejected", "task_budget_rejected", "other",
];

fn launch_refusal(stage: &'static str, error: &(dyn std::error::Error + Send + Sync + 'static)) -> Value {
    let (category, errno) = if let Some(e) = error.downcast_ref::<std::io::Error>() {
        ("os_error", e.raw_os_error())
    } else if let Some(e) = error.downcast_ref::<rustix::io::Errno>() {
        ("os_error", Some(e.raw_os_error()))
    } else {
        let category = match error.to_string().as_str() {
            "workload_expired" => "deadline_expired",
            "workload_owner_abandoned_before_start" => "owner_abandoned",
            "workload_deployment_changed" | "workload_host_runtime_changed"
            | "runtime_host_refresh_required" | "workload_launcher_image"
            | "workload_policy_custody" | "workload_policy_canonical"
            | "workload_workspace_changed" => "deployment_changed",
            "workload_peer_denied" | "workload_parent_changed"
            | "authority_denied" => "authority_denied",
            "workload_image_identity" | "workload_image_digest" | "workload_not_verity"
            | "workload_verity_measure" | "workload_measurement_binding"
            | "workload_readonly_required" | "workload_material_mount_changed"
            | "workload_material_marker_custody" | "workload_material_marker_mount"
            | "workload_material_marker_changed" => "material_rejected",
            "workload_cgroup_service" | "workload_cgroup_custody" | "workload_cgroup_control"
            | "workload_cgroup_bounds" | "workload_cgroup_limit" | "workload_cgroup_pids_required"
            | "workload_cgroup_pid" => "task_budget_rejected",
            _ => "other",
        };
        (category, None)
    };
    json!({"schema":LAUNCH_REFUSAL_SCHEMA,"stage":stage,"category":category,
        "errno":errno.filter(|n| (1..=4095).contains(n))})
}

/// Return only known static labels and a bounded native errno, never caller text.
pub fn decode_launch_refusal(value: &Value, raw_len: usize) -> Option<(&'static str, &'static str, Option<i32>)> {
    if raw_len > LAUNCH_REFUSAL_MAX || value["schema"] != LAUNCH_REFUSAL_SCHEMA
        || keys(value, &["schema", "stage", "category", "errno"]).is_err()
    {
        return None;
    }
    let stage = value["stage"].as_str()?;
    let category = value["category"].as_str()?;
    let stage = LAUNCH_REFUSAL_STAGES.iter().copied().find(|s| *s == stage)?;
    let category = LAUNCH_REFUSAL_CATEGORIES.iter().copied().find(|s| *s == category)?;
    let errno = if value["errno"].is_null() {
        None
    } else {
        let n = value["errno"].as_i64()?;
        if category != "os_error" || !(1..=4095).contains(&n) {
            return None;
        }
        Some(n as i32)
    };
    Some((stage, category, errno))
}

#[cfg(test)]
mod launch_refusal_tests {
    use super::*;
    #[test]
    fn fixed_refusal_categories_and_errno_exclude_raw_errors() {
        let secret: Box<dyn std::error::Error + Send + Sync> =
            "token=private /home/private/secret\nworkload_expired".into();
        let value = launch_refusal("launcher_pre_spawn", secret.as_ref());
        let raw = canonical(&value).unwrap();
        assert_eq!(decode_launch_refusal(&value, raw.len()),
            Some(("launcher_pre_spawn", "other", None)));
        assert!(!String::from_utf8(raw).unwrap().contains("private"));
        let expired: Box<dyn std::error::Error + Send + Sync> = "workload_expired".into();
        let value = launch_refusal("launcher_pre_spawn", expired.as_ref());
        assert_eq!(decode_launch_refusal(&value, canonical(&value).unwrap().len()),
            Some(("launcher_pre_spawn", "deadline_expired", None)));
        let os = std::io::Error::from_raw_os_error(libc::EACCES);
        let value = launch_refusal("launcher_spawn", &os);
        assert_eq!(decode_launch_refusal(&value, canonical(&value).unwrap().len()),
            Some(("launcher_spawn", "os_error", Some(libc::EACCES))));
        let unavailable: Box<dyn std::error::Error + Send + Sync>="workload_cgroup_pids_required".into();
        let value=launch_refusal("launcher_task_budget",unavailable.as_ref());
        assert_eq!(decode_launch_refusal(&value,canonical(&value).unwrap().len()),
            Some(("launcher_task_budget","task_budget_rejected",None)));
    }

    #[test]
    fn refusal_shape_and_size_are_strict() {
        let value = launch_refusal("launcher_post_spawn",
            &std::io::Error::from_raw_os_error(libc::ENOENT));
        let len = canonical(&value).unwrap().len();
        assert!(len <= LAUNCH_REFUSAL_MAX);
        assert!(decode_launch_refusal(&value, LAUNCH_REFUSAL_MAX + 1).is_none());
        for (field, bad) in [
            ("stage", json!("secret/path")), ("category", json!("arbitrary-token")),
            ("errno", json!(4096)), ("errno", json!(-1)), ("errno", json!("13")),
            ("extra", json!("token")),
        ] {
            let mut malformed = value.clone();
            malformed[field] = bad;
            assert!(decode_launch_refusal(&malformed, len).is_none());
        }
        let mut malformed = value;
        malformed["category"] = json!("other");
        assert!(decode_launch_refusal(&malformed, len).is_none());
    }
}

pub mod launcher;
mod task_group;

#[cfg(test)]
mod protected_path_tests {
    use super::*;

    #[test]
    fn host_runtime_leaf_allows_stable_root_package_hardlinks_only() {
        let runtime = ProtectedPathPurpose::HostRuntime;
        assert_eq!(runtime.custody(), (0, false, false));
        for links in [1, 2, 8] {
            assert!(runtime.leaf(0, libc::S_IFREG | 0o644, links));
            assert!(runtime.leaf(0, libc::S_IFREG | 0o755, links));
        }
        assert!(!runtime.leaf(0, libc::S_IFREG | 0o644, 0));
        assert!(!runtime.leaf(1001, libc::S_IFREG | 0o644, 2));
        for mode in [0o664, 0o646, 0o666] {
            assert!(!runtime.leaf(0, libc::S_IFREG | mode, 2));
        }
        for kind in [libc::S_IFDIR, libc::S_IFLNK, libc::S_IFIFO,
                     libc::S_IFSOCK, libc::S_IFCHR, libc::S_IFBLK] {
            assert!(!runtime.leaf(0, kind | 0o644, 2));
        }
    }

    #[test]
    fn strict_leaf_preserves_private_package_and_directory_contracts() {
        for owner in [0, 1001] {
            for private in [false, true] {
                let file = ProtectedPathPurpose::Strict { owner, directory: false, private };
                assert!(file.leaf(owner, libc::S_IFREG | 0o600, 1));
                for links in [0, 2, 8] {
                    assert!(!file.leaf(owner, libc::S_IFREG | 0o600, links));
                }
                assert_eq!(file.leaf(owner, libc::S_IFREG | 0o644, 1), !private);
                assert!(!file.leaf(owner + 1, libc::S_IFREG | 0o600, 1));
                assert!(!file.leaf(owner, libc::S_IFREG | 0o620, 1));
                let directory = ProtectedPathPurpose::Strict { owner, directory: true, private };
                assert!(directory.leaf(owner, libc::S_IFDIR | 0o700, 2));
                assert!(!directory.leaf(owner, libc::S_IFREG | 0o700, 1));
            }
        }
    }
}

#[cfg(test)]
mod material_mount_tests {
    use super::*;
    #[test]
    fn mount_id_parser_is_bounded_unique_and_canonical() {
        assert_eq!(parse_material_mount_id("pos:\t0\nflags:\t0100000\nmnt_id:\t123\nino:\t9\n").unwrap(), "123");
        for text in ["", "mnt_id:0", "mnt_id:+1", "mnt_id:01", "mnt_id:-1", "mnt_id:1\nmnt_id:2", "mnt_id:1\n mnt_id:2", "mnt_id:18446744073709551616"] {
            assert!(parse_material_mount_id(text).is_err(), "{text}");
        }
        assert!(parse_material_mount_id(&format!("mnt_id:1\n{}", "x".repeat(4096))).is_err());
    }
    #[test]
    fn current_mount_observes_held_real_fd_without_running_material() {
        let directory = File::open(std::env::temp_dir()).unwrap();
        let duplicate = directory.try_clone().unwrap();
        let first = current_material_mount(&directory).unwrap();
        assert_eq!(first, current_material_mount(&duplicate).unwrap());
        assert_eq!(first["device"], directory.metadata().unwrap().dev());
        assert!(first["mount_id"].as_str().unwrap().parse::<u64>().unwrap() > 0);
        assert_eq!(first["boot_id"].as_str().unwrap().len(), 36);
    }
}
