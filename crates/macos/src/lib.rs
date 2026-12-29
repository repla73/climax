//! M11 native macOS installation policy and exact-target inventory.
//! This crate issues no authority, starts no workload, installs no service and
//! reads no existing login/system Keychain item. Native support is fail-closed
//! until the embedded target qualification is complete and matches fresh facts.
use climax_contracts::{
    canonical::{canonical, raw_digest},
    schema::{Record, validate},
};
use serde_json::{Value, json};
use std::path::Path;

#[cfg(target_os = "macos")]
use std::{fs, io::Read, os::unix::fs::MetadataExt, process::Command};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub const HOST_USER: &str = "climax-macos-native-host-user-v1";
pub const HOST_USER_INTEL: &str = "climax-macos-native-host-user-intel-v1";
pub const SERVICE_USER: &str = "climax-macos-native-service-user-v1";
pub const ADMIN: &str = "climax-macos-native-administrative-v1";
pub const APPLE_CONTAINER: &str = "climax-apple-container-linux-vm-v1";
pub const BACKEND: &str = "climax-macos-supervisor-native-v1";
pub const XPC_ENTRANCE: &str = "climax-macos-anonymous-xpc-entrance-v1";
pub const MAX_OPAQUE_BYTES: usize = 131_072;

fn need(ok: bool, message: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(message.into()) }
}

fn keys(v: &Value, names: &[&str]) -> Result<()> {
    let map = v.as_object().ok_or("macos_schema_invalid")?;
    need(
        map.len() == names.len() && names.iter().all(|name| map.contains_key(*name)),
        "macos_schema_invalid",
    )
}

fn text<'a>(v: &'a Value, message: &'static str) -> Result<&'a str> {
    v.as_str().ok_or(message.into())
}

fn uint32(v: &Value, message: &'static str) -> Result<u32> {
    v.as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or(message.into())
}

#[cfg(target_os = "macos")]
fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    need(bytes.len() <= limit, "macos_inventory_bounds")?;
    Ok(bytes)
}

#[cfg(target_os = "macos")]
fn command(path: &str, args: &[&str], limit: usize) -> Result<String> {
    let output = Command::new(path)
        .args(args)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .output()?;
    need(output.status.success(), "macos_inventory_command_failed")?;
    need(
        output.stdout.len() <= limit && output.stderr.len() <= limit,
        "macos_inventory_bounds",
    )?;
    let value = String::from_utf8(output.stdout)?;
    let value = value.trim();
    need(!value.is_empty(), "macos_inventory_command_empty")?;
    Ok(value.into())
}

pub fn qualification() -> Result<Value> {
    let value: Value = serde_json::from_slice(include_bytes!("../qualified-target.json"))?;
    keys(
        &value,
        &[
            "schema",
            "status",
            "profile",
            "target",
            "service",
            "evidence",
            "limitations",
            "reason",
        ],
    )?;
    need(
        value["schema"] == "climax.m11-target-qualification/1",
        "macos_qualification_version",
    )?;
    let status = text(&value["status"], "macos_qualification_status")?;
    need(
        status == "unqualified" || status == "qualified",
        "macos_qualification_status",
    )?;
    validate(&value["profile"], "id")?;
    need(
        value["profile"] == HOST_USER || value["profile"] == HOST_USER_INTEL,
        "macos_qualification_profile",
    )?;
    need(value["limitations"].is_array(), "macos_schema_invalid")?;
    for item in value["limitations"].as_array().unwrap() {
        validate(item, "os_text")?;
    }
    if status == "unqualified" {
        need(
            value["target"].is_null()
                && value["service"].is_null()
                && value["evidence"].is_object()
                && value["evidence"].as_object().unwrap().is_empty()
                && value["reason"].is_string(),
            "macos_unqualified_record_invalid",
        )?;
    } else {
        validate_qualified(&value)?;
    }
    Ok(value)
}

fn validate_target(value: &Value) -> Result<()> {
    keys(
        value,
        &[
            "os", "version", "build", "arch", "sdk", "swift", "clang", "rust", "codesign",
        ],
    )?;
    need(value["os"] == "macos", "macos_qualified_target")?;
    for field in [
        "version", "build", "arch", "sdk", "swift", "clang", "rust", "codesign",
    ] {
        validate(&value[field], "os_text")?;
    }
    need(
        value["arch"] == "arm64" || value["arch"] == "x86_64",
        "macos_qualified_target",
    )
}

fn validate_qualified(value: &Value) -> Result<()> {
    need(value["reason"].is_null(), "macos_qualified_reason")?;
    validate_target(&value["target"])?;
    let arch = text(&value["target"]["arch"], "macos_qualified_target")?;
    need(
        (value["profile"] == HOST_USER && arch == "arm64")
            || (value["profile"] == HOST_USER_INTEL && arch == "x86_64"),
        "macos_qualification_profile",
    )?;
    keys(
        &value["service"],
        &[
            "protocol",
            "mode",
            "generation",
            "binary_sha256",
            "requirement_sha256",
            "cdhash",
            "keychain_kind",
        ],
    )?;
    need(
        value["service"]["protocol"] == "climax.m11-xpc/1"
            && value["service"]["mode"] == "anonymous_xpc_task_fixture"
            && value["service"]["keychain_kind"] == "task_owned_private_keychain",
        "macos_service_identity_invalid",
    )?;
    validate(&value["service"]["generation"], "generation")?;
    for field in ["binary_sha256", "requirement_sha256"] {
        validate(&value["service"][field], "digest")?;
    }
    validate_cdhash(&value["service"]["cdhash"])?;
    keys(
        &value["evidence"],
        &[
            "opaque_bytes",
            "peer_positive",
            "peer_substitution",
            "stale_identity",
            "keychain_roundtrip",
            "keychain_replacement",
            "process_lifecycle",
            "cancel_deadline",
            "cleanup_residue",
            "crash_restart",
            "lost_ack",
            "tcc_sip",
            "no_persistent_effects",
        ],
    )?;
    need(
        value["evidence"]
            .as_object()
            .unwrap()
            .values()
            .all(|item| item == "pass"),
        "macos_qualification_incomplete",
    )
}

fn validate_cdhash(value: &Value) -> Result<()> {
    let cdhash = text(value, "macos_service_identity_invalid")?;
    need(
        (40..=128).contains(&cdhash.len()) && cdhash.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "macos_service_identity_invalid",
    )
}

pub fn policy(profile: &str) -> Result<Value> {
    let qualification = qualification()?;
    let qualified = qualification["status"] == "qualified" && qualification["profile"] == profile;
    let (platform, backend, native, container, reason) = match profile {
        HOST_USER => (
            "native_macos",
            BACKEND,
            true,
            false,
            if qualified {
                Value::Null
            } else {
                json!("macos_arm64_target_not_qualified")
            },
        ),
        HOST_USER_INTEL => (
            "native_macos",
            BACKEND,
            true,
            false,
            if qualified {
                Value::Null
            } else {
                json!("macos_intel_target_not_qualified")
            },
        ),
        SERVICE_USER => (
            "native_macos",
            "climax-macos-service-user-unavailable-v1",
            true,
            false,
            json!("persistent_service_installation_not_authorized_or_qualified"),
        ),
        ADMIN => (
            "native_macos",
            "climax-macos-administrative-unavailable-v1",
            true,
            false,
            json!("privileged_run_as_not_authorized_or_qualified"),
        ),
        APPLE_CONTAINER => (
            "apple_container_linux_vm",
            "climax-apple-container-linux-vm-unavailable-v1",
            false,
            true,
            json!("linux_vm_execution_is_not_native_macos_evidence"),
        ),
        _ => return Err("macos_unknown_profile".into()),
    };
    let enabled = matches!(profile, HOST_USER | HOST_USER_INTEL) && qualified;
    Ok(json!({
        "schema":"climax.macos-profile-policy/1",
        "profile":profile,
        "generation":"1",
        "platform":platform,
        "backend":backend,
        "entrance":if native { json!(XPC_ENTRANCE) } else { Value::Null },
        "enabled":enabled,
        "reason":reason,
        "qualification_digest":raw_digest(&canonical(&qualification)?),
        "required":match profile {
            HOST_USER | HOST_USER_INTEL => json!([
                "same_unprivileged_identity",
                "exact_target_tuple",
                "dynamic_peer_code_identity",
                "task_owned_private_keychain",
                "bounded_opaque_bytes",
                "bounded_native_process_lifecycle",
                "conservative_restart_and_lost_ack"
            ]),
            SERVICE_USER => json!([
                "separately_authorized_persistent_service_registration",
                "service_owned_keychain_identity",
                "release_signing_and_update_identity"
            ]),
            ADMIN => json!([
                "separately_authorized_privileged_run_as",
                "independent_helper_verification_and_physical_receipts"
            ]),
            _ => json!([
                "separate_linux_vm_profile",
                "linux_kernel_containment_qualification",
                "no_native_macos_projection"
            ]),
        },
        "mechanisms":if enabled { json!({
            "identity":"fresh_exact_euid_egid_groups_no_run_as_switch",
            "filesystem":"host_DAC_only_exact_cwd_and_input_identity_no_root_or_workspace_containment",
            "network":"host_network_no_egress_enforcement",
            "resources":"wall_deadline_output_and_process_limits_only_as_directly_observed",
            "process_tree":"native_process_group_bounded_term_kill_reap_and_residue_observation",
            "service_peer":"anonymous_XPC_connection_euid_egid_pid_dynamic_code_requirement_and_cdhash",
            "keychain":"synthetic_secret_in_task_owned_private_keychain_no_login_or_system_keychain",
            "tcc_sip":"no_bypass_no_mutation_observed_limitations_only",
            "signing":"task_owned_ad_hoc_or_ephemeral_test_signing_only",
            "transport":"Foundation_Data_forwarded_as_bounded_opaque_bytes_without_JSON_decode",
            "receipts":"existing_Rust_supervisor_owner_and_durable_journal"
        }) } else { json!({"state":"disabled","enforcement":"none","reason":reason}) },
        "isolation":{
            "native_macos":native,
            "apple_container_linux_vm":container,
            "filesystem":false,
            "network":false,
            "root":false,
            "tcc_bypass":false,
            "sip_bypass":false,
            "hostile_same_user":false,
            "hostile_root":false
        }
    }))
}

/// Fresh read-only inventory. Fixed system tools are used only for exact target
/// facts; no caller input becomes an executable name or argument.
pub fn measure() -> Result<Value> {
    #[cfg(not(target_os = "macos"))]
    {
        Err("macos_native_target_required".into())
    }
    #[cfg(target_os = "macos")]
    {
        let version = command("/usr/bin/sw_vers", &["-productVersion"], 1024)?;
        let build = command("/usr/bin/sw_vers", &["-buildVersion"], 1024)?;
        let arch = command("/usr/bin/uname", &["-m"], 1024)?;
        let sdk = command(
            "/usr/bin/xcrun",
            &["--sdk", "macosx", "--show-sdk-version"],
            1024,
        )?;
        let swift = command("/usr/bin/xcrun", &["swiftc", "--version"], 8192)?;
        let clang = command("/usr/bin/xcrun", &["clang", "--version"], 8192)?;
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
        let rust = command(&rustc, &["--version", "--verbose"], 8192)?;
        let codesign = raw_digest(&read(Path::new("/usr/bin/codesign"), 67_108_864)?);
        let uid = command("/usr/bin/id", &["-u"], 1024)?.parse::<u32>()?;
        let gid = command("/usr/bin/id", &["-g"], 1024)?.parse::<u32>()?;
        let mut groups = command("/usr/bin/id", &["-G"], 8192)?
            .split_whitespace()
            .map(str::parse::<u32>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        groups.sort_unstable();
        groups.dedup();
        need(
            uid != 0 && groups.len() <= 128,
            "macos_identity_unavailable",
        )?;
        let value = json!({
            "target":{
                "os":"macos",
                "version":version,
                "build":build,
                "arch":arch,
                "sdk":sdk,
                "swift":swift,
                "clang":clang,
                "rust":rust,
                "codesign":codesign
            },
            "identity":{"uid":uid,"gid":gid,"groups":groups}
        });
        validate_measured(&value)?;
        Ok(value)
    }
}

fn validate_measured(value: &Value) -> Result<()> {
    keys(value, &["target", "identity"])?;
    validate_target(&value["target"])?;
    keys(&value["identity"], &["uid", "gid", "groups"])?;
    let uid = uint32(&value["identity"]["uid"], "macos_identity_unavailable")?;
    let gid = uint32(&value["identity"]["gid"], "macos_identity_unavailable")?;
    need(uid != 0, "macos_identity_unavailable")?;
    let groups = value["identity"]["groups"]
        .as_array()
        .ok_or("macos_identity_unavailable")?;
    need(
        !groups.is_empty() && groups.len() <= 128,
        "macos_identity_unavailable",
    )?;
    let mut previous = None;
    for group in groups {
        let current = uint32(group, "macos_identity_unavailable")?;
        need(
            previous.is_none_or(|old| old < current),
            "macos_identity_unavailable",
        )?;
        previous = Some(current);
    }
    need(
        groups
            .iter()
            .any(|group| group.as_u64() == Some(gid.into())),
        "macos_identity_unavailable",
    )
}

fn validate_file_identity(value: &Value) -> Result<()> {
    keys(value, &["device", "inode", "mode", "sha256"])?;
    for field in ["device", "inode", "mode"] {
        need(
            value[field].as_u64().is_some(),
            "macos_service_identity_invalid",
        )?;
    }
    validate(&value["sha256"], "digest")?;
    Ok(())
}

fn validate_service(value: &Value) -> Result<()> {
    keys(
        value,
        &[
            "protocol",
            "mode",
            "generation",
            "binary_path",
            "binary_identity",
            "requirement_sha256",
            "cdhash",
            "expected_uid",
            "expected_gid",
            "keychain",
        ],
    )?;
    need(
        value["protocol"] == "climax.m11-xpc/1" && value["mode"] == "anonymous_xpc_task_fixture",
        "macos_service_identity_invalid",
    )?;
    validate(&value["generation"], "generation")?;
    validate(&value["binary_path"], "os_text")?;
    need(
        Path::new(text(
            &value["binary_path"],
            "macos_service_identity_invalid",
        )?)
        .is_absolute(),
        "macos_service_identity_invalid",
    )?;
    validate_file_identity(&value["binary_identity"])?;
    validate(&value["requirement_sha256"], "digest")?;
    validate_cdhash(&value["cdhash"])?;
    let uid = uint32(&value["expected_uid"], "macos_service_identity_invalid")?;
    let _gid = uint32(&value["expected_gid"], "macos_service_identity_invalid")?;
    need(uid != 0, "macos_service_identity_invalid")?;
    keys(
        &value["keychain"],
        &[
            "kind",
            "path",
            "device",
            "inode",
            "path_digest",
            "item_label_digest",
            "generation",
        ],
    )?;
    need(
        value["keychain"]["kind"] == "task_owned_private_keychain",
        "macos_keychain_identity_invalid",
    )?;
    validate(&value["keychain"]["path"], "os_text")?;
    need(
        Path::new(text(
            &value["keychain"]["path"],
            "macos_keychain_identity_invalid",
        )?)
        .is_absolute(),
        "macos_keychain_identity_invalid",
    )?;
    need(
        value["keychain"]["device"].as_u64().is_some()
            && value["keychain"]["inode"].as_u64().is_some(),
        "macos_keychain_identity_invalid",
    )?;
    validate(&value["keychain"]["path_digest"], "digest")?;
    validate(&value["keychain"]["item_label_digest"], "digest")?;
    validate(&value["keychain"]["generation"], "generation")?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn current_file_identity(path: &Path, limit: usize, owner: u32) -> Result<Value> {
    need(path.is_absolute(), "macos_service_identity_changed")?;
    let canonical = fs::canonicalize(path)?;
    need(canonical == path, "macos_service_identity_changed")?;
    let metadata = fs::symlink_metadata(path)?;
    need(
        metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.nlink() == 1
            && metadata.uid() == owner
            && metadata.mode() & 0o6000 == 0
            && metadata.len() <= limit as u64,
        "macos_service_identity_changed",
    )?;
    Ok(json!({
        "device":metadata.dev(),
        "inode":metadata.ino(),
        "mode":metadata.mode(),
        "sha256":raw_digest(&read(path,limit)?)
    }))
}

/// Provisioned through the trusted native bootstrap, separately from candidate
/// plan/request/authorization bytes. The complete value is committed by the M01
/// profile digest; retained status remains decodable when current readiness is lost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installation {
    value: Value,
}

impl Installation {
    pub fn capture(
        profile: &str,
        run_as: Value,
        components: Value,
        service: Value,
    ) -> Result<Self> {
        Self::decode(&json!({
            "schema":"climax.macos-installation/1",
            "policy":policy(profile)?,
            "run_as":run_as,
            "components":components,
            "service":service,
            "measured":measure()?
        }))
    }

    pub fn decode(value: &Value) -> Result<Self> {
        keys(
            value,
            &[
                "schema",
                "policy",
                "run_as",
                "components",
                "service",
                "measured",
            ],
        )?;
        need(
            value["schema"] == "climax.macos-installation/1",
            "macos_unsupported_version",
        )?;
        let profile = text(&value["policy"]["profile"], "macos_unknown_profile")?;
        need(
            value["policy"] == policy(profile)?,
            "macos_policy_substitution",
        )?;
        keys(&value["run_as"], &["ref", "generation"])?;
        validate(&value["run_as"]["ref"], "id")?;
        validate(&value["run_as"]["generation"], "generation")?;
        let components = value["components"]
            .as_object()
            .ok_or("macos_components_invalid")?;
        need(
            components.len() == 6
                && ["broker", "supervisor", "helper", "pi", "ingress", "legacy"]
                    .iter()
                    .all(|name| components.contains_key(*name)),
            "macos_components_invalid",
        )?;
        validate(&value["components"]["broker"], "component")?;
        validate(&value["components"]["supervisor"], "component")?;
        need(
            value["components"]["helper"].is_null(),
            "macos_helper_profile_disabled",
        )?;
        validate_service(&value["service"])?;
        validate_measured(&value["measured"])?;
        Ok(Self {
            value: value.clone(),
        })
    }

    pub fn value(&self) -> &Value {
        &self.value
    }

    pub fn profile(&self) -> Result<Value> {
        Ok(json!({
            "ref":self.value["policy"]["profile"],
            "generation":"1",
            "policy_digest":raw_digest(&canonical(&self.value)?)
        }))
    }

    pub fn preflight(&self) -> Result<()> {
        need(
            self.value["policy"]["enabled"] == true,
            "macos_profile_disabled",
        )?;
        let qualification = qualification()?;
        need(
            qualification["status"] == "qualified"
                && qualification["profile"] == self.value["policy"]["profile"],
            "macos_unqualified_target",
        )?;
        let current = measure()?;
        need(
            current["target"] == qualification["target"],
            "macos_unqualified_target",
        )?;
        need(
            current == self.value["measured"],
            "macos_installed_identity_changed",
        )?;
        let identity = &current["identity"];
        let uid = identity["uid"]
            .as_u64()
            .ok_or("macos_identity_unavailable")?;
        need(uid != 0, "macos_identity_switch_unavailable")?;
        need(
            self.value["run_as"]["ref"] == format!("uid-{uid}"),
            "macos_run_as_mismatch",
        )?;
        let service = &self.value["service"];
        need(
            service["expected_uid"] == identity["uid"]
                && service["expected_gid"] == identity["gid"]
                && service["binary_identity"]["sha256"]
                    == qualification["service"]["binary_sha256"]
                && service["requirement_sha256"] == qualification["service"]["requirement_sha256"]
                && service["cdhash"] == qualification["service"]["cdhash"],
            "macos_service_identity_changed",
        )?;
        #[cfg(target_os = "macos")]
        {
            let path = Path::new(text(
                &service["binary_path"],
                "macos_service_identity_invalid",
            )?);
            need(
                current_file_identity(path, 67_108_864, uid as u32)? == service["binary_identity"],
                "macos_service_identity_changed",
            )?;
            let keychain = &service["keychain"];
            let keychain_path =
                Path::new(text(&keychain["path"], "macos_keychain_identity_invalid")?);
            let metadata = fs::symlink_metadata(keychain_path)?;
            need(
                fs::canonicalize(keychain_path)? == keychain_path
                    && metadata.is_file()
                    && !metadata.file_type().is_symlink()
                    && metadata.nlink() == 1
                    && metadata.uid() == uid as u32
                    && metadata.mode() & 0o077 == 0
                    && metadata.dev() == keychain["device"].as_u64().unwrap()
                    && metadata.ino() == keychain["inode"].as_u64().unwrap()
                    && raw_digest(keychain_path.as_os_str().as_encoded_bytes())
                        == keychain["path_digest"],
                "macos_keychain_identity_changed",
            )?;
        }
        Ok(())
    }

    /// Structural commitment only. It does not mint authority or consume T1.
    pub fn bind(&self, plan: &Record) -> Result<()> {
        need(plan.definition() == "plan", "macos_plan_required")?;
        let value = plan.value();
        let bounds = &value["bounds"];
        let profile = self.profile()?;
        need(
            value["identity"]["profile"] == profile
                && bounds["profile_digest"] == profile["policy_digest"]
                && value["identity"]["run_as"] == self.value["run_as"]
                && bounds["run_as"] == self.value["run_as"]["ref"],
            "macos_profile_binding_mismatch",
        )?;
        need(
            value["owner"]["runtime"] == "climax-target",
            "macos_backend_mismatch",
        )?;
        need(
            value["components"] == self.value["components"],
            "macos_component_binding_mismatch",
        )?;
        if matches!(
            self.value["policy"]["profile"].as_str(),
            Some(HOST_USER) | Some(HOST_USER_INTEL)
        ) {
            let root = Path::new(text(
                &value["invocation"]["cwd"]["path"],
                "macos_unsupported_bounds",
            )?);
            let service_path = Path::new(text(
                &self.value["service"]["binary_path"],
                "macos_service_identity_invalid",
            )?);
            let keychain_path = Path::new(text(
                &self.value["service"]["keychain"]["path"],
                "macos_keychain_identity_invalid",
            )?);
            need(
                bounds["native_privilege"] == "host_user"
                    && bounds["trust"] == "trusted_host"
                    && value["components"]["helper"].is_null()
                    && value["identity"]["workspace"].is_null()
                    && bounds["scope"]
                        == json!({"kind":"host","host_ref":value["identity"]["host_ref"]})
                    && bounds["filesystem"] == json!(["climax-macos-host-dac-v1"])
                    && bounds["network"] == json!([])
                    && root.is_absolute()
                    && service_path.starts_with(root)
                    && keychain_path.starts_with(root),
                "macos_unsupported_bounds",
            )?;
        }
        Ok(())
    }
}

pub fn reserved(profile: &str) -> bool {
    profile.starts_with("climax-macos-native-") || profile == APPLE_CONTAINER
}

/// The M09 simulator is not a native macOS helper/service and cannot manufacture
/// M11 verification or receipt evidence from a macOS label.
pub fn helper_profile(profile: &str) -> Result<()> {
    need(!reserved(profile), "macos_helper_profile_disabled")
}

pub fn report() -> Result<Value> {
    let measured = measure();
    let mut profiles = Vec::new();
    for name in [
        HOST_USER,
        HOST_USER_INTEL,
        SERVICE_USER,
        ADMIN,
        APPLE_CONTAINER,
    ] {
        let mut value = policy(name)?;
        value["supported_on_current_target"] = json!(false);
        let failure = if value["enabled"] == true {
            match &measured {
                Ok(_) => "installation_and_service_binding_required",
                Err(_) => "macos_native_target_required",
            }
        } else {
            value["reason"].as_str().unwrap_or("macos_profile_disabled")
        };
        value["current_failure"] = json!(failure);
        profiles.push(value);
    }
    let (measured, failure) = match measured {
        Ok(value) => (value, Value::Null),
        Err(error) => (Value::Null, json!(error.to_string())),
    };
    Ok(json!({
        "schema":"climax.macos-support/1",
        "qualification":qualification()?,
        "measured":measured,
        "inventory_failure":failure,
        "profiles":profiles
    }))
}
