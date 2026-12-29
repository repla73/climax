//! M10 trusted installation policy. No authority issuance, process launcher,
//! privileged operation, OCI invocation, service or mutable runtime selector.
use climax_contracts::{
    canonical::{canonical, raw_digest},
    schema::{Record, validate},
};
use rustix::process::{PidfdFlags, getpid, pidfd_open};
use serde_json::{Value, json};
use std::{fs, io::Read};
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub const HOST_USER: &str = "climax-linux-host-user-v1";
pub const WORKSPACE: &str = "climax-linux-workspace-scoped-v1";
pub const ADMIN: &str = "climax-linux-administrative-v1";
pub const OCI: &str = "climax-linux-restricted-oci-v1";
pub const BACKEND: &str = "climax-linux-supervisor-native-v1";
fn need(ok: bool, message: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(message.into()) }
}
fn keys(v: &Value, names: &[&str]) -> Result<()> {
    let m = v.as_object().ok_or("linux_schema_invalid")?;
    need(
        m.len() == names.len() && names.iter().all(|n| m.contains_key(*n)),
        "linux_schema_invalid",
    )
}
fn read(path: &str, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    need(bytes.len() <= limit, "linux_inventory_bounds")?;
    Ok(bytes)
}
fn historical_target() -> Value {
    serde_json::from_str(include_str!("../qualified-target.json"))
        .expect("compiled historical target")
}
/// Exact compiled tuples only; observations can select but never register one.
pub fn qualified_targets() -> Vec<Value> {
    let mut targets = vec![historical_target()];
    let additional: Vec<Value> =
        serde_json::from_str(include_str!("../m16-qualified-targets.json"))
            .expect("compiled additional exact targets");
    targets.extend(additional);
    targets
}
pub fn qualified_target() -> Value {
    let historical = historical_target();
    if let Ok(current) = measure_target(&historical)
        && let Some(target) = qualified_targets().into_iter().find(|t| *t == current)
    {
        return target;
    }
    // Unknown hosts retain a compiled policy but fail exact-target preflight.
    historical
}
pub fn policy(profile: &str) -> Result<Value> {
    policy_for_target(profile, qualified_target())
}
fn policy_for_target(profile: &str, target: Value) -> Result<Value> {
    need(
        qualified_targets().contains(&target),
        "linux_unqualified_target",
    )?;
    let (backend, reason) = match profile {
        HOST_USER => (BACKEND, Value::Null),
        WORKSPACE => (
            "climax-linux-workspace-unavailable-v1",
            json!("workspace_boundary_not_qualified"),
        ),
        ADMIN => (
            "climax-linux-helper-unavailable-v1",
            json!("privileged_qualification_not_authorized"),
        ),
        OCI => (
            "climax-linux-crun-unavailable-v1",
            json!("q9_unqualified_q10_no_verified_fixed_artifact"),
        ),
        _ => return Err("linux_unknown_profile".into()),
    };
    Ok(
        json!({"schema":"climax.linux-profile-policy/1", "profile":profile,"generation":"1",
            "backend":backend,"enabled":profile == HOST_USER,"reason":reason,
            "qualification":"task_owned_trusted_fixture_only","target":target,
            "required":match profile {
                HOST_USER => json!(["same_unprivileged_identity","exact_inputs","bounded_native_lifecycle"]),
                WORKSPACE => json!(["workspace_filesystem_boundary","process_tree_boundary","declared_network_enforcement","aggregate_resource_bounds"]),
                ADMIN => json!(["separately_authorized_privileged_run_as","independent_helper_verification_and_physical_receipts"]),
                _ => json!(["fixed_crun_artifact","recursive_mount_propagation","filesystem","network","cgroup_v2","capabilities","seccomp","namespaces","process_tree_cleanup"])
            },
            "mechanisms":if profile == HOST_USER { json!({
                "identity":"exact_current_real_effective_saved_fs_uid_gid_and_supplementary_groups_no_switch",
                "filesystem":"host_DAC_only_cwd_inode_and_sealed_executable_inputs_no_workspace_isolation",
                "network":"host_network_no_egress_enforcement_no_network_authority",
                "resources":"wall_deadline_output_caps_RLIMIT_CPU_seconds_AS_per_process_FSIZE_per_file_NPROC_per_real_uid_NOFILE_per_process_CORE_zero",
                "capabilities":"zero_inheritable_permitted_effective_ambient_no_new_privs_in_child_no_bounding_set_drop",
                "namespaces":"inherit_exact_installed_namespace_identities_no_isolation",
                "seccomp":"inherit_exact_installed_state_no_added_filter",
                "process_tree":"pidfd_leader_process_group_subreaper_bounded_cleanup_unknown_on_owner_loss",
                "mounts":"inherited_host_mounts_no_change",
                "apparmor_selinux":"no_added_policy",
                "runtime":"native_supervisor_host_loader_and_libraries_no_OCI"
            }) } else { json!({"state":"disabled","enforcement":"none","reason":reason}) },
            "isolation":{"filesystem":false,"network":false,"cgroup":false,"namespaces":false,"seccomp":false,"hostile_descendants":false,"hostile_root":false},
            "q10":{"shippable":false,"affected_release":"1.29.1","fixed_source":"ea4672d34ca7057ea46d537f0183bddfef250e9c","artifact":null}
        }),
    )
}
fn measure_target(q: &Value) -> Result<Value> {
    let target = json!({"os":std::env::consts::OS,"arch":std::env::consts::ARCH,
        "kernel":String::from_utf8(read("/proc/sys/kernel/osrelease",1024)?)?.trim(),
        "distro_sha256":raw_digest(&read("/etc/os-release",16384)?),
        "libc_path":q["libc_path"],"libc_sha256":raw_digest(&read(q["libc_path"].as_str().unwrap(),16777216)?),"libc":q["libc"]});
    Ok(target)
}
/// Read-only inventory. Namespace/cgroup observations are not enforcement claims.
pub fn measure() -> Result<Value> {
    need(std::env::consts::OS == "linux", "linux_unsupported_os")?;
    let q = historical_target();
    let status = String::from_utf8(read("/proc/self/status", 65536)?)?;
    let mut identity = serde_json::Map::new();
    for key in ["Uid", "Gid", "Groups"] {
        let line = status
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}:")))
            .ok_or("linux_unknown_identity")?;
        let values = line
            .split_whitespace()
            .map(str::parse::<u32>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        need(values.len() <= 128, "linux_identity_bounds")?;
        identity.insert(key.into(), json!(values));
    }
    for key in [
        "CapInh",
        "CapPrm",
        "CapEff",
        "CapBnd",
        "CapAmb",
        "Seccomp",
        "Seccomp_filters",
    ] {
        let value = status
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}:")))
            .ok_or("linux_unknown_mechanism")?
            .trim();
        identity.insert(key.into(), json!(value));
    }
    let mut namespaces = serde_json::Map::new();
    for n in ["user", "mnt", "pid", "net", "ipc", "uts", "cgroup", "time"] {
        namespaces.insert(
            n.into(),
            json!(
                fs::read_link(format!("/proc/self/ns/{n}"))?
                    .to_str()
                    .ok_or("linux_unknown_namespace")?
            ),
        );
    }
    let target = measure_target(&q)?;
    // A successful descriptor acquisition is direct, task-local pidfd availability.
    let _fd = pidfd_open(getpid(), PidfdFlags::empty())?;
    Ok(json!({"target":target,"identity":identity,"namespaces":namespaces}))
}
/// Provisioned through the trusted fixture bootstrap, separately from candidate
/// plan/request/authorization bytes. Immutable once bound to a receipt store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installation {
    value: Value,
}
impl Installation {
    pub fn capture(profile: &str, run_as: Value) -> Result<Self> {
        Self::decode(
            &json!({"schema":"climax.linux-installation/1","policy":policy(profile)?,"run_as":run_as,"measured":measure()?}),
        )
    }
    pub fn decode(v: &Value) -> Result<Self> {
        keys(v, &["schema", "policy", "run_as", "measured"])?;
        need(
            v["schema"] == "climax.linux-installation/1",
            "linux_unsupported_version",
        )?;
        let name = v["policy"]["profile"]
            .as_str()
            .ok_or("linux_unknown_profile")?;
        need(
            v["policy"] == policy_for_target(name, v["policy"]["target"].clone())?,
            "linux_policy_substitution",
        )?;
        keys(&v["run_as"], &["ref", "generation"])?;
        validate(&v["run_as"]["ref"], "id")?;
        validate(&v["run_as"]["generation"], "generation")?;
        keys(&v["measured"], &["target", "identity", "namespaces"])?;
        // Exact measured values are checked again at every fresh prestart. Decode
        // remains usable for retained status after current readiness is lost.
        Ok(Self { value: v.clone() })
    }
    pub fn value(&self) -> &Value {
        &self.value
    }
    pub fn profile(&self) -> Result<Value> {
        Ok(
            json!({"ref":self.value["policy"]["profile"],"generation":"1","policy_digest":raw_digest(&canonical(&self.value)?)}),
        )
    }
    pub fn preflight(&self) -> Result<()> {
        need(
            self.value["policy"]["enabled"] == true,
            "linux_profile_disabled",
        )?;
        let current = measure()?;
        need(
            current["target"] == self.value["policy"]["target"]
                && qualified_targets().contains(&current["target"]),
            "linux_unqualified_target",
        )?;
        need(
            current == self.value["measured"],
            "linux_installed_identity_changed",
        )?;
        let i = &current["identity"];
        for key in ["Uid", "Gid"] {
            let ids = i[key].as_array().ok_or("linux_unknown_identity")?;
            need(
                ids.len() == 4
                    && ids[0].as_u64().is_some_and(|x| x != 0)
                    && ids.iter().all(|x| x == &ids[0]),
                "linux_identity_switch_unavailable",
            )?;
        }
        need(
            self.value["run_as"]["ref"]
                == format!(
                    "uid-{}",
                    i["Uid"][0].as_u64().ok_or("linux_unknown_identity")?
                ),
            "linux_run_as_mismatch",
        )?;
        for key in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            need(
                i[key] == "0000000000000000",
                "linux_capabilities_unavailable",
            )?;
        }
        need(
            i["Seccomp"] == "0" && i["Seccomp_filters"] == "0",
            "linux_unqualified_seccomp",
        )?;
        Ok(())
    }
    /// Structural commitment check only: status/replay never re-resolves a plan.
    pub fn bind(&self, plan: &Record) -> Result<()> {
        need(plan.definition() == "plan", "linux_plan_required")?;
        let p = plan.value();
        let b = &p["bounds"];
        need(
            p["identity"]["profile"] == self.profile()?
                && b["profile_digest"] == self.profile()?["policy_digest"]
                && p["identity"]["run_as"] == self.value["run_as"]
                && b["run_as"] == self.value["run_as"]["ref"],
            "linux_profile_binding_mismatch",
        )?;
        need(
            p["owner"]["runtime"] == "climax-target",
            "linux_backend_mismatch",
        )?;
        if self.value["policy"]["profile"] == HOST_USER {
            need(
                b["native_privilege"] == "host_user"
                    && b["trust"] == "trusted_host"
                    && p["components"]["helper"].is_null()
                    && p["identity"]["workspace"].is_null()
                    && b["scope"] == json!({"kind":"host","host_ref":p["identity"]["host_ref"]})
                    && b["filesystem"] == json!(["climax-linux-host-dac-v1"])
                    && b["network"] == json!([]),
                "linux_unsupported_bounds",
            )?;
        }
        Ok(())
    }
}
pub fn reserved(profile: &str) -> bool {
    profile.starts_with("climax-linux-")
}
/// M09 remains simulated administrative verification. Real Linux and native
/// macOS profile labels cannot be consumed by that simulation or used to
/// manufacture physical execution evidence.
pub fn helper_profile(profile: &str) -> Result<()> {
    let macos_reserved = profile.starts_with("climax-macos-native-")
        || profile == "climax-apple-container-linux-vm-v1";
    need(
        !reserved(profile) && !macos_reserved && profile != "climax-separated-workload-verity-v1",
        "linux_helper_profile_disabled",
    )
}
pub fn report() -> Result<Value> {
    let mut profiles = Vec::new();
    for name in [HOST_USER, WORKSPACE, ADMIN, OCI] {
        let mut p = policy(name)?;
        let support = Installation::capture(
            name,
            json!({"ref":format!("uid-{}",rustix::process::geteuid().as_raw()),"generation":"1"}),
        )
        .and_then(|i| i.preflight());
        p["supported_on_current_target"] = json!(support.is_ok());
        p["current_failure"] = support.err().map_or(Value::Null, |e| json!(e.to_string()));
        profiles.push(p);
    }
    let (measured, failure) = match measure() {
        Ok(v) => (v, Value::Null),
        Err(e) => (Value::Null, json!(e.to_string())),
    };
    Ok(
        json!({"schema":"climax.linux-support/1","measured":measured,"inventory_failure":failure,"profiles":profiles}),
    )
}
